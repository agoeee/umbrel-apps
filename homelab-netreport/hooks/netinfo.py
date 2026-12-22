"""Who does this address, domain or device belong to?

Everything here is answered on this machine. Owner and location come from the free
DB-IP Lite databases (CC BY 4.0, https://db-ip.com), downloaded once a month. The
addresses being looked up are never sent anywhere.
"""

import functools
import gzip
import ipaddress
import mmap
import os
import re
import shutil
import struct
import threading
import time
import traceback
import urllib.error
import urllib.request

DB_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
KINDS = ("asn", "city")
MAX_BYTES = 600_000_000  # refuse anything absurdly large


# ---------------------------------------------------------------- MMDB reader

class MMDB:
    """Minimal reader for the MaxMind DB file format, version 2."""

    MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path):
        with open(path, "rb") as f:
            self.buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        at = self.buf.rfind(self.MARKER)
        if at < 0:
            raise ValueError("not an MMDB file")
        self.base = at + len(self.MARKER)
        meta, _ = self._decode(self.base)
        self.nodes = meta["node_count"]
        self.bits = meta["record_size"]
        self.version = meta["ip_version"]
        if self.bits not in (24, 28, 32):
            raise ValueError("unsupported record size")
        self.tree = self.nodes * self.bits // 4
        self.base = self.tree + 16
        self.v4_root = 0
        if self.version == 6:
            for _ in range(96):
                if self.v4_root >= self.nodes:
                    break
                self.v4_root = self._child(self.v4_root, 0)

    def _child(self, node, bit):
        at = node * self.bits // 4
        b = self.buf
        if self.bits == 24:
            at += bit * 3
            return int.from_bytes(b[at:at + 3], "big")
        if self.bits == 32:
            at += bit * 4
            return int.from_bytes(b[at:at + 4], "big")
        if bit:
            return ((b[at + 3] & 0x0F) << 24) | int.from_bytes(b[at + 4:at + 7], "big")
        return ((b[at + 3] & 0xF0) << 20) | int.from_bytes(b[at:at + 3], "big")

    def _decode(self, at):
        b = self.buf
        ctrl = b[at]
        at += 1
        kind = ctrl >> 5
        if kind == 1:  # pointer
            size = (ctrl >> 3) & 3
            raw = int.from_bytes(b[at:at + size + 1], "big")
            if size < 3:
                raw += (ctrl & 7) << (8 * (size + 1))
            target = raw + (0, 2048, 526336, 0)[size]
            return self._decode(self.base + target)[0], at + size + 1
        if kind == 0:
            kind = 7 + b[at]
            at += 1
        size = ctrl & 0x1F
        if size >= 29:
            n = size - 28
            size = (29, 285, 65821)[n - 1] + int.from_bytes(b[at:at + n], "big")
            at += n
        if kind == 7:  # map
            out = {}
            for _ in range(size):
                k, at = self._decode(at)
                out[k], at = self._decode(at)
            return out, at
        if kind == 11:  # array
            out = []
            for _ in range(size):
                v, at = self._decode(at)
                out.append(v)
            return out, at
        if kind == 14:  # boolean: the size is the value
            return bool(size), at
        raw = b[at:at + size]
        at += size
        if kind == 2:
            return raw.decode("utf-8", "replace"), at
        if kind == 3:
            return struct.unpack(">d", raw)[0], at
        if kind == 15:
            return struct.unpack(">f", raw)[0], at
        if kind == 8:
            return int.from_bytes(raw.rjust(4, b"\0"), "big", signed=True), at
        if kind == 4:
            return bytes(raw), at
        return int.from_bytes(raw, "big"), at  # uint16/32/64/128

    def get(self, ip):
        a = ipaddress.ip_address(ip)
        if a.version == 6 and self.version == 4:
            return None
        node = self.v4_root if a.version == 4 else 0
        n = int(a)
        for i in range(a.max_prefixlen - 1, -1, -1):
            if node >= self.nodes:
                break
            node = self._child(node, (n >> i) & 1)
        if node <= self.nodes:
            return None
        return self._decode(self.tree + node - self.nodes)[0]


# ---------------------------------------------------------------- keeping the databases current

READERS = {}
GEO = {"month": "", "error": "", "busy": False}


def _months(now):
    t = time.gmtime(now)
    prev = (t.tm_year, t.tm_mon - 1) if t.tm_mon > 1 else (t.tm_year - 1, 12)
    return [f"{t.tm_year}-{t.tm_mon:02d}", f"{prev[0]}-{prev[1]:02d}"]


def _files(folder, kind):
    try:
        return sorted(f for f in os.listdir(folder) if re.fullmatch(kind + r"-\d{4}-\d\d\.mmdb", f))
    except FileNotFoundError:
        return []


def load(folder):
    """Open the newest databases already on disk."""
    for kind in KINDS:
        for name in reversed(_files(folder, kind)):
            try:
                READERS[kind] = MMDB(os.path.join(folder, name))
                GEO["month"] = name[len(kind) + 1:-5]
                break
            except (OSError, ValueError, KeyError, IndexError):
                traceback.print_exc()
    ip_info.cache_clear()


def _download(folder, kind, month):
    final = os.path.join(folder, f"{kind}-{month}.mmdb")
    tmp = final + ".part"
    req = urllib.request.Request(DB_URL.format(kind=kind, month=month), headers={"User-Agent": "netreport"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, gzip.GzipFile(fileobj=resp) as gz, open(tmp, "wb") as out:
            total = 0
            while chunk := gz.read(1 << 20):
                total += len(chunk)
                if total > MAX_BYTES:
                    raise ValueError("database is unexpectedly large")
                out.write(chunk)
        check = MMDB(tmp)
        ok = check.get("8.8.8.8")
        check.buf.close()
        if not ok:
            raise ValueError("database has no entry for a known address")
        os.replace(tmp, final)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def update(folder, now=None):
    """Fetch this month's databases, or last month's if the new ones are not out yet."""
    os.makedirs(folder, exist_ok=True)
    GEO["busy"] = True
    GEO["error"] = ""
    try:
        for kind in KINDS:
            have = _files(folder, kind)
            for month in _months(now or time.time()):
                if have and have[-1] >= f"{kind}-{month}.mmdb":
                    break
                if shutil.disk_usage(folder).free < 1_000_000_000:
                    raise OSError("less than 1 GB of free space, so the location database was not downloaded")
                try:
                    _download(folder, kind, month)
                    break
                except urllib.error.HTTPError as e:
                    if e.code != 404:
                        raise
        load(folder)
        for kind in KINDS:
            for old in _files(folder, kind)[:-1]:
                try:
                    os.remove(os.path.join(folder, old))
                except OSError:
                    pass
        if len(READERS) < len(KINDS):
            GEO["error"] = "the database was not found at db-ip.com"
    except Exception as e:  # never take the report down over this
        GEO["error"] = f"{type(e).__name__}: {e}"
        traceback.print_exc()
    finally:
        GEO["busy"] = False


def start(folder):
    load(folder)

    def loop():
        while True:
            update(folder)
            time.sleep(3600 if GEO["error"] else 86400)

    threading.Thread(target=loop, daemon=True).start()


# ---------------------------------------------------------------- internet addresses

NO_INFO = {"owner": "", "asn": 0, "city": "", "region": "", "country": ""}


@functools.lru_cache(maxsize=50000)
def ip_info(ip):
    """{'owner', 'asn', 'city', 'region', 'country'} for an internet address; blanks when unknown."""
    out = dict(NO_INFO)
    try:
        if not ipaddress.ip_address(ip).is_global:
            return out
    except ValueError:
        return out
    try:
        if "asn" in READERS:
            r = READERS["asn"].get(ip) or {}
            out["owner"] = r.get("autonomous_system_organization") or ""
            out["asn"] = r.get("autonomous_system_number") or 0
        if "city" in READERS:
            r = READERS["city"].get(ip) or {}
            en = lambda d: ((d or {}).get("names") or {}).get("en") or ""
            out["city"] = en(r.get("city"))
            out["region"] = en((r.get("subdivisions") or [{}])[0])
            out["country"] = en(r.get("country")) or (r.get("country") or {}).get("iso_code") or ""
    except (ValueError, IndexError, KeyError, struct.error, RecursionError):
        traceback.print_exc()
    return out


def place(info):
    parts = []
    for p in (info["city"], info["region"], info["country"]):
        if p and p not in parts:
            parts.append(p)
    return ", ".join(parts)


# ---------------------------------------------------------------- domains

ADS, TRACK = "advertising", "tracking and analytics"

# (owner, what it is for, domains). The longest matching ending wins.
_DOMAINS = [
    ("Google", ADS, "doubleclick.net googlesyndication.com googleadservices.com ads.google.com adtrafficquality.google admob.com 2mdn.net"),
    ("Google", TRACK, "google-analytics.com googletagmanager.com app-measurement.com crashlytics.com googletagservices.com"),
    ("Google", "Google services", "google.com gstatic.com googleapis.com googleusercontent.com 1e100.net gvt1.com gvt2.com withgoogle.com android.com"),
    ("Google", "YouTube video", "youtube.com ytimg.com googlevideo.com youtu.be"),
    ("Microsoft", "Windows and Microsoft services", "microsoft.com windows.com windowsupdate.com live.com office.com office.net office365.com msftncsi.com msftconnecttest.com microsoftonline.com azure.com azureedge.net windows.net msedge.net skype.com"),
    ("Microsoft", "MSN news and Bing search", "msn.com bing.com bing.net"),
    ("Microsoft", TRACK, "clarity.ms events.data.microsoft.com telemetry.microsoft.com"),
    ("Microsoft", ADS, "bat.bing.com ads.msn.com adnxs.com adnxs-simple.com"),
    ("Microsoft", "GitHub code hosting", "github.com githubusercontent.com github.io githubassets.com"),
    ("Microsoft", "VS Code editor", "vscode-cdn.net visualstudio.com"),
    ("LinkedIn (Microsoft)", "LinkedIn", "linkedin.com licdn.com"),
    ("Amazon", ADS, "amazon-adsystem.com"),
    ("Amazon", "Amazon Web Services: hosting used by many companies", "amazonaws.com cloudfront.net awsstatic.com aws.dev awsglobalaccelerator.com"),
    ("Amazon", "shopping, Alexa and Fire TV", "amazon.com amazonalexa.com media-amazon.com ssl-images-amazon.com firetvcaptiveportal.com a2z.com amazonvideo.com aiv-cdn.net primevideo.com amcs-tachyon.com"),
    ("Ring (Amazon)", "doorbells and cameras", "ring.com ring.devices.a2z.com"),
    ("Apple", "iPhone, iPad and Mac services", "apple.com icloud.com apple-dns.net mzstatic.com aaplimg.com icloud-content.com cdn-apple.com me.com"),
    ("Meta", "Facebook, Instagram and WhatsApp", "facebook.com fbcdn.net instagram.com cdninstagram.com whatsapp.net whatsapp.com facebook.net messenger.com"),
    ("Netflix", "video streaming", "netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net netflix.net"),
    ("Netflix", TRACK, "logs.netflix.com ichnaea.netflix.com"),
    ("Roku", "Roku TVs and players", "roku.com rokucdn.com rokutime.com"),
    ("Roku", "ads and usage tracking", "logs.roku.com ads.roku.com scribe.logs.roku.com ravm.tv"),
    ("Hisense", "smart TV services", "hisense.com hismarttv.com vidaahub.com vidaa.com"),
    ("Samsung", ADS, "samsungads.com samsungadhub.com"),
    ("Samsung", "TV and phone services", "samsung.com samsungcloud.com samsungcloudsolution.com samsungcloudsolution.net samsungelectronics.com smartthings.com"),
    ("Disney", "Disney+, Hulu and ESPN", "disneyplus.com disney-plus.net dssott.com bamgrid.com hulu.com hulustream.com huluim.com espn.com go.com"),
    ("Spotify", "music streaming", "spotify.com scdn.co spotifycdn.com"),
    ("Plex", "your Plex server and apps", "plex.tv plex.direct plexapp.com"),
    ("Paramount", "video streaming", "paramountplus.com cbsivideo.com pluto.tv"),
    ("Warner Bros. Discovery", "Max video streaming", "max.com hbomax.com hbo.com"),
    ("NBCUniversal", "Peacock video streaming", "peacocktv.com nbcuni.com"),
    ("Tubi (Fox)", "video streaming", "tubi.tv tubi.io"),
    ("Sony", "PlayStation", "playstation.net playstation.com sonyentertainmentnetwork.com"),
    ("Nintendo", "game console services", "nintendo.net nintendo.com"),
    ("Valve", "Steam games", "steampowered.com steamcommunity.com steamstatic.com steamcontent.com steamserver.net"),
    ("Discord", "chat", "discord.com discord.gg discordapp.com discordapp.net discord.media"),
    ("TikTok (ByteDance)", "social video", "tiktok.com tiktokcdn.com tiktokv.com byteoversea.com ibytedtos.com tiktokcdn-us.com"),
    ("Reddit", "social media", "reddit.com redd.it redditmedia.com redditstatic.com"),
    ("X (Twitter)", "social media", "twitter.com x.com twimg.com t.co"),
    ("Snap", "Snapchat", "snapchat.com sc-cdn.net snapkit.com"),
    ("Pinterest", "social media", "pinterest.com pinimg.com"),
    ("Zoom", "video calls", "zoom.us zoom.com"),
    ("Slack (Salesforce)", "chat", "slack.com slack-edge.com"),
    ("Dropbox", "file storage", "dropbox.com dropboxapi.com dropboxusercontent.com"),
    ("Anthropic", "Claude AI", "anthropic.com claude.ai claudeusercontent.com claude.com"),
    ("OpenAI", "ChatGPT", "openai.com chatgpt.com oaistatic.com oaiusercontent.com"),
    ("Cloudflare", "web hosting and DNS used by many sites", "cloudflare.com cloudflare-dns.com cloudflare.net one.one.one.one cloudflareinsights.com cdnjs.com cloudflareclient.com"),
    ("Akamai", "content delivery used by many companies", "akamai.net akamaized.net akamaiedge.net akamaihd.net edgekey.net edgesuite.net akadns.net akamai.com"),
    ("Fastly", "content delivery used by many companies", "fastly.net fastlylb.net fastly.com fastly-edge.com"),
    ("Let's Encrypt", "security certificates", "letsencrypt.org lencr.org"),
    ("DigiCert", "security certificates", "digicert.com digicert.cn"),
    ("Sectigo", "security certificates", "sectigo.com comodoca.com usertrust.com"),
    ("Mozilla", "Firefox browser", "mozilla.org mozilla.com mozilla.net firefox.com"),
    ("Brave", "web browser", "brave.com bravesoftware.com"),
    ("Docker", "server software downloads", "docker.io docker.com"),
    ("Canonical", "Ubuntu Linux updates", "ubuntu.com canonical.com snapcraft.io"),
    ("Debian", "Linux updates", "debian.org"),
    ("Umbrel", "your Umbrel server", "umbrel.com getumbrel.com"),
    ("OPNsense", "your firewall's updates", "opnsense.org"),
    ("NTP Pool", "clock setting", "ntp.org"),
    ("Tailscale", "private networking (VPN)", "tailscale.com tailscale.io"),
    ("NETGEAR", "Orbi Wi-Fi", "netgear.com arlo.com ntgr.com"),
    ("Ookla", "Speedtest", "speedtest.net ookla.com ooklaserver.net"),
    ("Rain Bird", "sprinkler controller", "rainbird.com"),
    ("ecobee", "smart thermostat", "ecobee.com"),
    ("Sleep Number", "smart bed", "sleepnumber.com sleepiq.com"),
    ("Yoto", "children's audio player", "yotoplay.com yoto.io"),
    ("Amcrest", "security cameras", "amcrest.com amcrestcloud.com amcrestview.com"),
    ("Dahua", "security camera connections (makes cameras sold under many brands)", "easy4ip.com easy4ipcloud.com dahuasecurity.com dahuaddns.com"),
    ("Tuya", "smart-home gadgets of many brands", "tuya.com tuyaus.com tuyacloud.com tuyaeu.com"),
    ("TP-Link", "routers and smart plugs", "tplinkcloud.com tp-link.com tplinkra.com"),
    ("Espressif", "chips in smart-home gadgets", "espressif.com espressif.cn"),
    ("HP", "printers", "hp.com hpconnected.com hpeprint.com hpsmart.com"),
    ("Dell", "computer support and updates", "dell.com dellsupportcenter.com"),
    ("Intel", "computer drivers", "intel.com"),
    ("NVIDIA", "graphics drivers", "nvidia.com nvidiagrid.net"),
    ("Yahoo", "news and mail", "yahoo.com yimg.com"),
    ("Yahoo", ADS, "ads.yahoo.com advertising.com adtech.de"),
    ("Coupert", "coupon browser extension", "coupert.com"),
    ("Honey (PayPal)", "coupon browser extension", "joinhoney.com"),
    ("Shopify", "online stores", "shopify.com shopifycdn.com"),
    ("Wikipedia", "encyclopedia", "wikipedia.org wikimedia.org"),
    # advertising companies
    ("The Trade Desk", ADS, "adsrvr.org"),
    ("Criteo", ADS, "criteo.com criteo.net"),
    ("Taboola", ADS, "taboola.com taboolasyndication.com"),
    ("Outbrain", ADS, "outbrain.com outbrainimg.com zemanta.com"),
    ("Magnite", ADS, "rubiconproject.com spotxchange.com spotx.tv tremorhub.com springserve.com"),
    ("PubMatic", ADS, "pubmatic.com"),
    ("OpenX", ADS, "openx.net openx.com"),
    ("Index Exchange", ADS, "casalemedia.com indexww.com"),
    ("Sharethrough", ADS, "sharethrough.com"),
    ("Seedtag", ADS, "seedtag.com"),
    ("Equativ (Smart AdServer)", ADS, "smartadserver.com sascdn.com"),
    ("LKQD", "video advertising", "lkqd.net"),
    ("Rise", ADS, "yellowblue.io"),
    ("GumGum", ADS, "gumgum.com"),
    ("Adyoulike", ADS, "omnitagjs.com"),
    ("OneTag", ADS, "onetag-sys.com"),
    ("TripleLift", ADS, "3lift.com"),
    ("Media.net", ADS, "media.net"),
    ("Sovrn", ADS, "lijit.com sovrn.com"),
    ("FreeWheel (Comcast)", "TV advertising", "fwmrm.net stickyadstv.com freewheel.tv"),
    ("Innovid", "TV advertising", "innovid.com"),
    ("Unity", "in-app advertising", "unityads.unity3d.com"),
    ("AppLovin", "in-app advertising", "applovin.com applvn.com"),
    ("Teads", ADS, "teads.tv"),
    ("33Across", ADS, "33across.com"),
    ("Sonobi", ADS, "sonobi.com"),
    # tracking companies
    ("LiveRamp", TRACK, "rlcdn.com liveramp.com"),
    ("Comscore", "audience measurement", "scorecardresearch.com comscore.com"),
    ("Nielsen", "audience measurement", "imrworldwide.com nielsen.com"),
    ("Oracle Moat", "ad measurement", "moatads.com moatpixel.com"),
    ("DoubleVerify", "ad measurement", "doubleverify.com dvtps.com"),
    ("Integral Ad Science", "ad measurement", "adsafeprotected.com"),
    ("Adobe", TRACK, "demdex.net omtrdc.net 2o7.net everesttech.net"),
    ("Adobe", "Adobe software", "adobe.com adobe.io typekit.net"),
    ("Quantcast", TRACK, "quantserve.com quantcount.com"),
    ("Lotame", TRACK, "crwdcntrl.net"),
    ("Samba TV", "tracks what smart TVs show", "samba.tv"),
    ("Alphonso (LG Ads)", "tracks what smart TVs show", "alphonso.tv"),
    ("Branch", TRACK, "branch.io app.link"),
    ("AppsFlyer", TRACK, "appsflyer.com appsflyersdk.com"),
    ("Adjust", TRACK, "adjust.com"),
    ("Segment (Twilio)", TRACK, "segment.io segment.com"),
    ("Mixpanel", TRACK, "mixpanel.com"),
    ("Amplitude", TRACK, "amplitude.com"),
    ("Hotjar", TRACK, "hotjar.com hotjar.io"),
    ("New Relic", "app performance monitoring", "newrelic.com nr-data.net"),
    ("Sentry", "app crash reports", "sentry.io sentry-cdn.com"),
    ("Datadog", "app performance monitoring", "datadoghq.com browser-intake-datadoghq.com"),
    ("Conviva", "video quality monitoring", "conviva.com"),
]
DOMAINS = {d: (owner, use) for owner, use, ds in _DOMAINS for d in ds.split()}
LOCAL_ENDINGS = ("internal", "local", "lan", "home", "arpa", "localdomain")


def domain_info(name):
    """(owner, what it is for), or ('', '') when it is not in the built-in list."""
    labels = name.lower().rstrip(".").split(".")
    if labels[-1] in LOCAL_ENDINGS or len(labels) == 1:
        return "Your home network", "a name used inside the house"
    for i in range(len(labels) - 1):
        hit = DOMAINS.get(".".join(labels[i:]))
        if hit:
            return hit
    return "", ""


# ---------------------------------------------------------------- devices

# (text in the manufacturer's name, what the device probably is)
VENDORS = [
    ("roku", "Roku TV or streaming player"), ("hisense", "Hisense smart TV"), ("ring", "Ring doorbell or camera"),
    ("amazon", "Amazon device, such as an Echo, Fire TV or Kindle"), ("amcrest", "Amcrest security camera"),
    ("dahua", "security camera"), ("hikvision", "security camera"), ("reolink", "security camera"), ("wyze", "Wyze camera or smart-home device"),
    ("ecobee", "ecobee thermostat"), ("nest", "Google Nest device"), ("rain bird", "Rain Bird sprinkler controller"),
    ("sleep number", "Sleep Number bed"), ("netgear", "NETGEAR router or Wi-Fi point"), ("ubiquiti", "network equipment"),
    ("tp-link", "TP-Link network or smart-home device"), ("espressif", "small smart-home or hobby gadget (Espressif chip)"),
    ("tuya", "smart-home gadget"), ("raspberry", "Raspberry Pi"), ("hewlett", "HP computer or printer"), ("hp inc", "HP computer or printer"),
    ("brother", "Brother printer"), ("canon", "Canon printer or camera"), ("epson", "Epson printer"),
    ("micro-star", "computer with an MSI motherboard"), ("asus", "ASUS computer or router"), ("giga-byte", "computer with a Gigabyte motherboard"),
    ("asrock", "computer with an ASRock motherboard"), ("dell", "Dell computer"), ("lenovo", "Lenovo computer"),
    ("intel", "computer with an Intel network card"), ("realtek", "computer or gadget with a Realtek network chip"),
    ("apple", "Apple device"), ("samsung", "Samsung phone, TV or appliance"), ("lg electronics", "LG TV or appliance"),
    ("sony", "Sony TV or PlayStation"), ("nintendo", "Nintendo console"), ("google", "Google device, such as a Chromecast or Nest"),
    ("sonos", "Sonos speaker"), ("vizio", "Vizio TV"), ("synology", "Synology storage server"), ("philips", "Philips lights or appliance"),
    ("signify", "Philips Hue lights"), ("microsoft", "Microsoft computer or Xbox"),
]


# (what the device probably is, names that such a device looks up). Clues, not proof: a phone app can use these too.
CLUES = [
    ("Yoto children's audio player", "yotoplay.com"), ("Sleep Number bed", "sleepiq.com"), ("ecobee thermostat", "ecobee.com"),
    ("Rain Bird sprinkler controller", "rainbird.com"), ("PlayStation", "playstation.net"), ("Nintendo console", "nintendo.net"),
    ("smart-home gadget that uses Tuya", "tuyaus.com tuyacloud.com tuyaeu.com"), ("Tesla car or charger", "teslamotors.com tesla.services"),
    ("HP printer", "hpeprint.com hpconnected.com"), ("Echo or Fire TV", "amazonalexa.com firetvcaptiveportal.com device-metrics-us.amazon.com"),
    ("Roku TV or player", "rokutime.com scribe.logs.roku.com"), ("Ring doorbell or camera", "ring.devices.a2z.com"),
    ("Samsung TV", "samsungcloudsolution.com samsungcloudsolution.net"), ("Samsung phone or tablet", "samsungdm.com samsungcloud.com"),
    ("iPhone, iPad, Mac or other Apple device", "push.apple.com ls.apple.com icloud.com captive.apple.com"),
    ("Android phone, tablet or TV", "connectivitycheck.gstatic.com mtalk.google.com android.clients.google.com android.googleapis.com"),
    ("Windows computer", "msftconnecttest.com windowsupdate.com delivery.mp.microsoft.com settings-win.data.microsoft.com"),
    ("Ubuntu Linux computer", "connectivity-check.ubuntu.com ntp.ubuntu.com"),
]


def looks_like(names):
    """Guesses from the names a device looks up, most telling first."""
    names = [n.lower().rstrip(".") for n in names]
    return [kind for kind, ends in CLUES if any(n == e or n.endswith("." + e) for e in ends.split() for n in names)]


def is_private_mac(mac):
    try:
        return bool(int(mac[:2], 16) & 2)
    except ValueError:
        return False


def device_kind(vendor, mac):
    v = (vendor or "").lower()
    for text, kind in VENDORS:
        if re.search(r"\b" + re.escape(text), v):
            return kind
    if not v and is_private_mac(mac or ""):
        return "probably a phone, tablet or laptop (it hides its real hardware address)"
    return ""
