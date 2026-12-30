"""Network Report for OPNsense - a plain-English, read-only report for a home network.

Runs inside an Umbrel app. Python standard library only.
It reads (never changes) OPNsense through its API with a read-only key, keeps a
60-day history in SQLite under /data, and serves one report page on port 8080.
Optionally it reads the play history from Tautulli, to put names to Plex visitors.
"""

import hashlib
import html
import http.client
import ipaddress
import json
import os
import re
import socket
import struct
import sqlite3
import ssl
import threading
import time
import traceback
import urllib.parse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import netinfo
import plugins

VERSION = "0.10.0"  # keep the same as version in umbrel-app.yml
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "netreport.sqlite")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
GEO_DIR = os.path.join(DATA_DIR, "geo")
LIVE_JS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "live.js")
LISTEN_PORT = int(os.environ.get("PORT", "8080"))
POLL_SECONDS = int(os.environ.get("POLL_SECONDS", "60"))
KEEP_DAYS = 60
PLUGIN_SECONDS = 300  # how often to ask the firewall about its plugins
MOST_ROWS = 200  # the longest a "top" table gets; the page shows the first few and a button for the rest
PLAY_DAYS = 365  # Plex plays are kept longer, so someone who rarely watches is still recognized

DEFAULT_CONFIG = {
    "url": "https://192.168.1.1",
    "key": "",
    "secret": "",
    "fingerprint": "",
    "wan_if": "em0",
    "lan_if": "igc0",
    "plex_ip": "",
    "plex_port_outside": "32400",
    "plex_port_inside": "32400",
    "names": "",
    "tautulli_url": "",
    "tautulli_key": "",
    "backup_url": "",
    "backup_token": "",
}

# Plain-English names for the ports that scanners and malware look for.
PORTS = {
    21: ("FTP file sharing", "old file-transfer service, often scanned for weak passwords"),
    22: ("SSH remote login", "attackers try common passwords to take over servers"),
    23: ("Telnet", "old remote login, a favorite of botnets that hijack cameras and routers"),
    25: ("Email sending (SMTP)", "spammers look for servers that will relay their email"),
    53: ("DNS", "name lookups; outsiders probe for servers they can abuse in attacks"),
    80: ("Web (HTTP)", "looking for web servers or admin pages"),
    81: ("Web (alt)", "often camera and router admin pages"),
    110: ("Email (POP3)", "old mail service"),
    123: ("Time (NTP)", "probed for servers that can be abused in attacks"),
    135: ("Windows RPC", "Windows service, a common worm target"),
    137: ("Windows NetBIOS", "Windows file sharing, should never face the internet"),
    139: ("Windows NetBIOS", "Windows file sharing, should never face the internet"),
    143: ("Email (IMAP)", "mail service"),
    443: ("Secure web (HTTPS)", "looking for web servers or VPN logins"),
    445: ("Windows file sharing (SMB)", "the port ransomware like WannaCry spread through"),
    1433: ("Microsoft SQL database", "attackers hunting for exposed databases"),
    1723: ("PPTP VPN", "old VPN type with known weaknesses"),
    1900: ("UPnP", "device discovery, abused to reconfigure routers"),
    2323: ("Telnet (alt)", "botnets hijacking cameras and routers"),
    3306: ("MySQL database", "attackers hunting for exposed databases"),
    3389: ("Windows Remote Desktop", "attackers look for PCs they can log in to remotely"),
    5060: ("Internet phone (SIP)", "used to make fraudulent phone calls"),
    5432: ("PostgreSQL database", "attackers hunting for exposed databases"),
    5555: ("Android debugging (ADB)", "used to take over Android TV boxes and phones"),
    5900: ("VNC remote screen", "remote desktop access"),
    6379: ("Redis database", "attackers hunting for exposed databases"),
    7547: ("ISP router management (TR-069)", "botnets attacking home routers"),
    8000: ("Web (alt)", "admin pages and cameras"),
    8080: ("Web proxy / admin (alt)", "admin pages, cameras and proxies"),
    8443: ("Secure web (alt)", "admin pages and VPN logins"),
    8888: ("Web (alt)", "admin pages"),
    9200: ("Elasticsearch", "attackers hunting for exposed databases"),
    27017: ("MongoDB database", "attackers hunting for exposed databases"),
    32400: ("Plex (standard port)", "people scanning for Plex servers"),
}

# Outbound ports that a normal home device rarely needs. Seeing one is "worth a look".
RISKY_OUTBOUND = {
    23: "Telnet (unencrypted remote login)",
    25: "sending email directly, which is common for spam-sending malware",
    135: "Windows RPC to the internet",
    139: "Windows file sharing to the internet",
    445: "Windows file sharing to the internet",
    1080: "a SOCKS proxy",
    1433: "a remote SQL database",
    3389: "Windows Remote Desktop to the internet",
    4444: "a port often used by hacking tools",
    5900: "VNC remote screen to the internet",
    6667: "IRC chat, which old botnets use for control",
    9050: "the Tor network",
    9001: "the Tor network",
}
DNS_PORTS = {53: "plain DNS", 853: "encrypted DNS (DoT)"}

LOCK = threading.Lock()
STATUS = {"last_run": 0, "last_ok": 0, "errors": {}, "running": False}


# ---------------------------------------------------------------- config / db

def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH) as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    return cfg


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS fw (digest TEXT PRIMARY KEY, ts INT, kind TEXT, src TEXT, dst TEXT,
    sport INT, dport INT, proto TEXT, label TEXT);
CREATE INDEX IF NOT EXISTS fw_kind_ts ON fw(kind, ts);
CREATE TABLE IF NOT EXISTS dns_blocked (hour INT, client TEXT, domain TEXT, list TEXT, count INT,
    PRIMARY KEY (hour, client, domain));
CREATE TABLE IF NOT EXISTS dns_daily (day INT, client TEXT, domain TEXT, count INT,
    PRIMARY KEY (day, client, domain));
CREATE TABLE IF NOT EXISTS dns_client (hour INT, client TEXT, total INT, blocked INT,
    PRIMARY KEY (hour, client));
CREATE TABLE IF NOT EXISTS flows (hour INT, src TEXT, dst TEXT, bytes INT, PRIMARY KEY (hour, src, dst));
CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, name TEXT, vendor TEXT,
    reserved INT, first_seen INT, last_seen INT);
CREATE TABLE IF NOT EXISTS rdns (ip TEXT PRIMARY KEY, name TEXT, ts INT);
CREATE TABLE IF NOT EXISTS plays (id INTEGER PRIMARY KEY, ts INT, user TEXT, ip TEXT, player TEXT, platform TEXT);
CREATE INDEX IF NOT EXISTS plays_ip ON plays(ip);
CREATE TABLE IF NOT EXISTS backups (sha TEXT PRIMARY KEY, ts INT);
CREATE TABLE IF NOT EXISTS cleared (item TEXT PRIMARY KEY, seen INT, ts INT);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    with db() as conn:
        conn.executescript(SCHEMA)
        # 0.1.0 stored the first part of an address ("192") as the name when there was no name.
        conn.execute("UPDATE devices SET name='' WHERE name<>'' AND name NOT GLOB '*[^0-9]*'")
        conn.execute("UPDATE rdns SET name='' WHERE name=ip")


def meta_get(conn, k, default=None):
    row = conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return row["v"] if row else default


def meta_set(conn, k, v):
    conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", (k, str(v)))


# ---------------------------------------------------------------- OPNsense API

class ApiError(Exception):
    pass


def cert_fingerprint(url):
    """SHA-256 of the certificate OPNsense presents (trust on first use)."""
    u = urllib.parse.urlparse(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((u.hostname, u.port or 443), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=u.hostname) as s:
            der = s.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest()


def api_get(cfg, path, timeout=60):
    """GET an OPNsense API path. The certificate must match the pinned fingerprint."""
    u = urllib.parse.urlparse(cfg["url"])
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # self-signed; we pin the fingerprint instead
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        if cfg.get("fingerprint") and hashlib.sha256(der).hexdigest() != cfg["fingerprint"]:
            raise ApiError("OPNsense's certificate changed. If you replaced it, re-run setup.")
        token = b64encode(f'{cfg["key"]}:{cfg["secret"]}'.encode()).decode()
        conn.request("GET", path, headers={"Authorization": "Basic " + token, "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status in (401, 403):
            raise ApiError(f"permission denied ({resp.status})")
        if resp.status != 200:
            raise ApiError(f"HTTP {resp.status}")
        data = json.loads(body or b"null")
        if isinstance(data, dict) and data.get("errorMessage"):
            raise ApiError(data["errorMessage"])
        return data
    finally:
        conn.close()


def tautulli_history(cfg, after, length, timeout=30):
    """Play history from Tautulli. This is the only thing the app ever asks it for.

    Tautulli has no read-only keys, so the key goes in a header (never in the address, where it could
    end up in logs), and is not sent unencrypted to an address outside the home. Redirects are not followed.
    """
    u = urllib.parse.urlparse(cfg["tautulli_url"])
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ApiError("the address must look like http://192.168.1.10:8181")
    host = socket.gethostbyname(u.hostname)
    if u.scheme == "http" and is_public(host):
        raise ApiError("the address must be on your home network, or start with https://")
    if u.scheme == "https":
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, u.port or 80, timeout=timeout)
    query = urllib.parse.urlencode({"cmd": "get_history", "grouping": 0, "include_activity": 0, "after": after,
                                    "order_column": "date", "order_dir": "desc", "start": 0, "length": length})
    try:
        conn.request("GET", u.path.rstrip("/") + "/api/v2?" + query, headers={"X-Api-Key": cfg["tautulli_key"], "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status in (401, 403):
            raise ApiError("it did not accept the API key (this needs Tautulli 2.18 or newer)")
        if resp.status != 200:
            raise ApiError(f"HTTP {resp.status}")
        answer = json.loads(body)["response"]
        if answer.get("result") != "success":
            raise ApiError(answer.get("message") or "it returned an error")
        return answer["data"]["data"]
    except (KeyError, TypeError, ValueError, http.client.HTTPException):
        raise ApiError("the answer did not look like Tautulli; check the address")
    finally:
        conn.close()


# ---------------------------------------------------------------- helpers

def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global
    except ValueError:
        return False


def reverse_name(ip):
    """Reverse DNS. Alpine returns the address itself when there is no name, so treat that as no name."""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""
    try:
        ipaddress.ip_address(name)
        return ""
    except ValueError:
        return name


def firewall_name(server, ip, port=53):
    """Ask the firewall's own DNS what it calls a home address. This app's usual DNS may not be the firewall."""
    qid = os.urandom(2)
    q = b"".join(bytes([len(x)]) + x.encode() for x in ipaddress.ip_address(ip).reverse_pointer.split(".")) + b"\0"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.connect((server, port))
            s.send(qid + b"\x01\0\0\x01\0\0\0\0\0\0" + q + b"\0\x0c\0\x01")
            data = s.recv(4096)
        if data[:2] != qid or data[3] & 15:
            return ""
        pos = 12 + len(q) + 4
        for _ in range(struct.unpack(">H", data[6:8])[0]):
            pos = _dns_name(data, pos)[1]
            kind, _, _, size = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if kind == 12:
                return re.sub(r"[^A-Za-z0-9_. -]", "", _dns_name(data, pos)[0])[:80]
            pos += size
    except (OSError, ValueError, IndexError, struct.error):
        pass
    return ""


def _dns_name(data, pos):
    """(name, position after it), following the compression pointers DNS uses."""
    out, end = [], None
    for _ in range(64):
        n = data[pos]
        if n & 192:
            end = end or pos + 2
            pos = (n & 63) << 8 | data[pos + 1]
        elif n:
            out.append(data[pos + 1:pos + 1 + n].decode("ascii", "ignore"))
            pos += 1 + n
        else:
            return ".".join(out), end or pos + 1
    raise ValueError("bad name")


def to_int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


MAC = re.compile("[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def parse_names(text):
    """Lines like '192.168.1.20 Office printer' or 'a0:b1:c2:d3:e4:f5 Phone' -> {address: name}. Also returns the lines that make no sense."""
    names, bad = {}, []
    for line in (text or "").splitlines():
        parts = line.replace(",", " ").replace("\t", " ").split(None, 1)
        if not parts:
            continue
        try:
            mac = parts[0].lower().replace("-", ":")
            names[mac if MAC.fullmatch(mac) else str(ipaddress.ip_address(parts[0]))] = parts[1].strip()[:60]
        except (ValueError, IndexError):
            bad.append(line.strip()[:60])
    return names, bad


def hour_of(ts):
    return int(ts) // 3600 * 3600


def day_of(ts, offset):
    return (int(ts) + offset) // 86400 * 86400 - offset


# ---------------------------------------------------------------- collector

def optional_api(cfg, path, label):
    """For data the report can do without. A read-only user usually is not allowed these; that is fine."""
    try:
        return api_get(cfg, path)
    except ApiError as e:
        if "permission denied" not in str(e):
            STATUS["errors"][label] = str(e)
        return None


def collect_devices(cfg, conn, now, full=True):
    """full also asks for reservations and leases, and for names of every unnamed device. Otherwise only who is
    connected now, and names for devices never seen before, so a new device shows up within a minute."""
    rows = {}
    known = {d["mac"]: d for d in conn.execute("SELECT mac, reserved FROM devices")}
    hosts = full and optional_api(cfg, "/api/dnsmasq/settings/search_host?rowCount=1000", "Device names (DHCP reservations)")
    for h in (hosts or {}).get("rows", []):
        mac = (h.get("hwaddr") or "").lower()
        if mac:
            rows[mac] = {"ip": h.get("ip", ""), "name": h.get("host") or h.get("descr") or "", "vendor": "", "reserved": 1}
    leases = full and optional_api(cfg, "/api/dnsmasq/leases/search?rowCount=1000", "Devices (DHCP leases)")
    if leases:
        leases = leases.get("rows", [])
        for l in leases:
            mac = (l.get("hwaddr") or "").lower()
            if not mac:
                continue
            r = rows.setdefault(mac, {"ip": "", "name": "", "vendor": "", "reserved": 0})
            r["ip"] = l.get("address") or r["ip"]
            r["name"] = r["name"] or l.get("hostname") or ""
            r["vendor"] = l.get("mac_info") or r["vendor"]
    try:
        for a in api_get(cfg, "/api/diagnostics/interface/get_arp") or []:
            if a.get("intf") != cfg["lan_if"]:
                continue
            mac = (a.get("mac") or "").lower()
            if not mac:
                continue
            r = rows.setdefault(mac, {"ip": "", "name": "", "vendor": "", "reserved": 0})
            r["here"] = True
            r["ip"] = a.get("ip") or r["ip"]
            r["vendor"] = r["vendor"] or a.get("manufacturer") or ""
            r["name"] = r["name"] or (a.get("hostname") or "").split(".")[0]
    except ApiError as e:
        STATUS["errors"]["Devices (needs: Diagnostics: ARP Table)"] = str(e)
        for r in rows.values():
            r["here"] = True  # cannot tell who is connected, so go by the leases

    # Names for devices the API did not name: ask the firewall's DNS (e.g. 192.168.1.20 -> nas.internal).
    def ptr(ip):
        return ((cfg.get("firewall_ip") and firewall_name(cfg["firewall_ip"], ip)) or reverse_name(ip)).split(".")[0]

    unnamed = [r for mac, r in rows.items() if r["ip"] and not r["name"] and (full or mac not in known)]
    if unnamed:
        socket.setdefaulttimeout(3)
        with ThreadPoolExecutor(8) as pool:
            for r, name in zip(unnamed, pool.map(ptr, [r["ip"] for r in unnamed])):
                if name and name != r["ip"]:
                    r["name"] = name
    for mac, r in rows.items():
        if not full and mac in known:
            r["reserved"] = known[mac]["reserved"]
        conn.execute(
            """INSERT INTO devices(mac, ip, name, vendor, reserved, first_seen, last_seen) VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip,
                 name=CASE WHEN excluded.name<>'' THEN excluded.name ELSE devices.name END,
                 vendor=CASE WHEN excluded.vendor<>'' THEN excluded.vendor ELSE devices.vendor END,
                 reserved=excluded.reserved, last_seen=MAX(devices.last_seen, excluded.last_seen)""",
            (mac, r["ip"], r["name"], r["vendor"], r["reserved"], now, now if r.get("here") else 0))


def classify_fw(cfg, r):
    """Decide whether a firewall log line is worth keeping, and as what."""
    iface, action, direction = r.get("interface"), r.get("action"), r.get("dir")
    src, dst = r.get("src", ""), r.get("dst", "")
    dport = to_int(r.get("dstport"))
    if action == "block" and direction == "out" and (r.get("label") or "").startswith("CrowdSec"):
        return "cs_out"
    if iface == cfg["wan_if"] and direction == "in":
        if action == "block":
            return "wan_block"
        if action == "pass":
            to_plex = dst == cfg["plex_ip"] or str(dport) == str(cfg["plex_port_outside"]) \
                or "plex" in (r.get("label") or "").lower()
            return "plex" if to_plex else "wan_pass"
    if iface == cfg["lan_if"] and direction == "in" and action == "pass" and is_public(dst):
        if dport in DNS_PORTS and src != cfg.get("firewall_ip"):
            return "dns_bypass"
        if dport in RISKY_OUTBOUND:
            return "lan_risky"
    return None


def lan_sources(cfg, log):
    """Who at home opened what: (address, port) -> [(time, device)]. By the time CrowdSec blocks something on its way
    out, the firewall has already put its own address on it, so this is how to tell which device it was."""
    found = {}
    for r in log:
        if r.get("interface") == cfg["lan_if"] and r.get("dir") == "in" and r.get("action") == "pass":
            try:
                ts = datetime.fromisoformat(r.get("__timestamp__") or "").timestamp()
            except ValueError:
                continue
            found.setdefault((r.get("dst", ""), to_int(r.get("dstport"))), []).append((ts, r.get("src", "")))
    return found


def collect_firewall(cfg, conn):
    try:
        log = api_get(cfg, "/api/diagnostics/firewall/log?limit=5000") or []
    except ApiError as e:
        STATUS["errors"]["Firewall log (needs: Diagnostics: Logs: Firewall: Live View)"] = str(e)
        return
    offset, opened = None, None
    for r in log:
        kind = classify_fw(cfg, r)
        stamp = r.get("__timestamp__")
        if not stamp:
            continue
        try:
            dt = datetime.fromisoformat(stamp)
        except ValueError:
            continue
        if offset is None and dt.utcoffset() is not None:
            offset = int(dt.utcoffset().total_seconds())
        if not kind:
            continue
        src = r.get("src", "")
        if kind == "cs_out" and (is_public(src) or src == cfg.get("firewall_ip")):
            opened = lan_sources(cfg, log) if opened is None else opened
            at = dt.timestamp()
            near = {who for ts, who in opened.get((r.get("dst", ""), to_int(r.get("dstport"))), []) if -2 <= at - ts <= 120}
            src = near.pop() if len(near) == 1 else "-"  # two devices, or none: do not guess
        conn.execute(
            "INSERT OR IGNORE INTO fw(digest, ts, kind, src, dst, sport, dport, proto, label) VALUES (?,?,?,?,?,?,?,?,?)",
            (r.get("__digest__") or hashlib.sha1(json.dumps(r, sort_keys=True).encode()).hexdigest(),
             int(dt.timestamp()), kind, src, r.get("dst", ""), to_int(r.get("srcport")),
             to_int(r.get("dstport")), (r.get("protoname") or "").upper(), r.get("label") or ""))
    if offset is not None:
        meta_set(conn, "utc_offset", offset)


def collect_dns(cfg, conn):
    try:
        data = api_get(cfg, "/api/unbound/overview/search_queries?rowCount=5000")
    except ApiError as e:
        STATUS["errors"]["DNS lookups (needs: Status: DNS Overview)"] = str(e)
        return
    offset = to_int(meta_get(conn, "utc_offset", 0))
    last = to_int(meta_get(conn, "dns_last_time", 0))
    newest = last
    for r in data.get("rows", []):
        t = to_int(r.get("time"))
        if t <= last:
            continue
        newest = max(newest, t)
        client = r.get("client") or "?"
        domain = (r.get("domain") or "").rstrip(".").lower()
        if client in ("localhost", "127.0.0.1", "::1") or not domain:
            continue
        blocked = 1 if r.get("action") == "Block" else 0
        h = hour_of(t)
        conn.execute("""INSERT INTO dns_client(hour, client, total, blocked) VALUES (?,?,1,?)
                        ON CONFLICT(hour, client) DO UPDATE SET total=total+1, blocked=blocked+excluded.blocked""",
                     (h, client, blocked))
        if blocked:
            conn.execute("""INSERT INTO dns_blocked(hour, client, domain, list, count) VALUES (?,?,?,?,1)
                            ON CONFLICT(hour, client, domain) DO UPDATE SET count=count+1""",
                         (h, client, domain, r.get("blocklist") or ""))
        elif not (domain.endswith(".arpa") or domain.endswith(".internal") or domain.endswith(".local")):
            conn.execute("""INSERT INTO dns_daily(day, client, domain, count) VALUES (?,?,?,1)
                            ON CONFLICT(day, client, domain) DO UPDATE SET count=count+1""",
                         (day_of(t, offset), client, domain))
    meta_set(conn, "dns_last_time", newest)


def collect_flows(cfg, conn, now):
    """Once per hour, store the previous hour's traffic per (home device, internet address)."""
    done = to_int(meta_get(conn, "flows_done_hour", 0))
    target = hour_of(now) - 3600
    if done >= target:
        return
    start = max(target - 3 * 3600, done + 3600) if done else target
    for h in range(start, target + 1, 3600):
        try:
            rows = api_get(cfg, f"/api/diagnostics/networkinsight/top/FlowSourceAddrDetails/{h}/{h + 3600}/src_addr,dst_addr/octets//500/")
        except ApiError as e:
            STATUS["errors"]["Traffic totals (needs: Diagnostics: Network Insight)"] = str(e)
            return
        for r in rows or []:
            src, dst = r.get("src_addr") or "", r.get("dst_addr") or ""
            if not src or not dst or is_public(src) or not is_public(dst):
                continue  # keep home -> internet; the reverse rows mirror these
            conn.execute("INSERT OR REPLACE INTO flows(hour, src, dst, bytes) VALUES (?,?,?,?)",
                         (h, src, dst, to_int(r.get("total"))))
        meta_set(conn, "flows_done_hour", h)


def collect_plays(cfg, conn, now):
    """Who played something on Plex, from which address and on what. Titles are deliberately not stored."""
    known = to_int(meta_get(conn, "plays_at", 0))
    if not (cfg["tautulli_url"] and cfg["tautulli_key"]) or now - known < 300:
        return
    back = now - known + 2 * 86400 if known else PLAY_DAYS * 86400
    after = datetime.fromtimestamp(now - back, timezone.utc).strftime("%Y-%m-%d")
    try:
        rows = tautulli_history(cfg, after, 20000)
    except (ApiError, OSError) as e:
        STATUS["errors"]["Plex names (Tautulli)"] = str(e)
        return
    for r in rows:
        ts, user = to_int(r.get("stopped")) or to_int(r.get("started")) or to_int(r.get("date")), r.get("friendly_name") or r.get("user")
        if r.get("row_id") and ts and user:
            conn.execute("INSERT OR REPLACE INTO plays(id, ts, user, ip, player, platform) VALUES (?,?,?,?,?,?)",
                         (to_int(r["row_id"]), ts, str(user)[:80], str(r.get("ip_address") or ""), str(r.get("player") or "")[:80], str(r.get("platform") or "")[:40]))
    meta_set(conn, "plays_at", now)


def collect_plugins(cfg, conn, now):
    """CrowdSec and Tailscale are optional: without the plugin, or without permission, their tab explains what to do."""
    if now - to_int(meta_get(conn, "plugins_at", 0)) < PLUGIN_SECONDS:
        return
    for name, read in (("crowdsec", plugins.crowdsec), ("tailscale", plugins.tailscale)):
        try:
            state = dict(read(lambda path: api_get(cfg, path, timeout=30)), ts=now)
        except (ApiError, plugins.PluginError, OSError, ValueError, TypeError, http.client.HTTPException) as e:
            why = str(e) or type(e).__name__
            off = "permission" if "permission denied" in why else "missing" if why == "HTTP 404" else ""
            state = dict(off=off) if off else dict(plugin_state(conn, name), error=why)
        meta_set(conn, "plugin_" + name, json.dumps(state))
    if cfg["backup_url"] and cfg["backup_token"]:
        try:
            sha = plugins.newest_backup(cfg["backup_url"], cfg["backup_token"])
            state = dict(sha=sha, ts=now)
            if sha:
                if not conn.execute("SELECT 1 FROM backups").fetchone():
                    meta_set(conn, "backup_first", sha)  # already there when we started, so its real time is unknown
                conn.execute("INSERT OR IGNORE INTO backups(sha, ts) VALUES (?,?)", (sha, now))
        except (plugins.PluginError, OSError) as e:
            state = dict(plugin_state(conn, "backup"), error=str(e))
        meta_set(conn, "plugin_backup", json.dumps(state))
    meta_set(conn, "plugins_at", now)


def plugin_state(conn, name):
    try:
        return json.loads(meta_get(conn, "plugin_" + name, "{}"))
    except ValueError:
        return {}


def lookup_names(conn, now):
    """Reverse-DNS a few of the most relevant internet addresses so people see names, not numbers."""
    since = now - 7 * 86400
    ips = [r[0] for r in conn.execute(
        """SELECT ip FROM (
             SELECT src AS ip, COUNT(*) n FROM fw WHERE kind IN ('plex','wan_pass') AND ts>? GROUP BY src
             UNION ALL SELECT src, COUNT(*) FROM fw WHERE kind='wan_block' AND ts>? GROUP BY src
             UNION ALL SELECT dst, SUM(bytes)/1000000 FROM flows WHERE hour>? GROUP BY dst
             UNION ALL SELECT dst, COUNT(*) FROM fw WHERE kind IN ('dns_bypass','lan_risky','cs_out') AND ts>? GROUP BY dst)
           WHERE ip NOT IN (SELECT ip FROM rdns WHERE ts>?)
           GROUP BY ip ORDER BY MAX(n) DESC LIMIT 60""", (since, since, since, since, now - 7 * 86400))]

    def one(ip):
        return ip, reverse_name(ip)

    socket.setdefaulttimeout(3)
    with ThreadPoolExecutor(8) as pool:
        for ip, name in pool.map(one, ips):
            conn.execute("INSERT OR REPLACE INTO rdns(ip, name, ts) VALUES (?,?,?)", (ip, name, now))


def prune(conn, now):
    cut = now - KEEP_DAYS * 86400
    conn.execute("DELETE FROM fw WHERE ts<?", (cut,))
    for t, col in (("dns_blocked", "hour"), ("dns_daily", "day"), ("dns_client", "hour"), ("flows", "hour")):
        conn.execute(f"DELETE FROM {t} WHERE {col}<?", (cut,))
    conn.execute("DELETE FROM rdns WHERE ts<?", (cut,))
    conn.execute("DELETE FROM backups WHERE ts<? AND ts<(SELECT MAX(ts) FROM backups)", (cut,))
    conn.execute("DELETE FROM cleared WHERE seen<?", (cut,))
    conn.execute("DELETE FROM plays WHERE ts<?", (now - PLAY_DAYS * 86400,))


def collect_once():
    cfg = load_config()
    if not cfg["key"]:
        return
    with LOCK:
        STATUS["running"] = True
        STATUS["errors"] = {}
        now = int(time.time())
        try:
            u = urllib.parse.urlparse(cfg["url"])
            cfg["firewall_ip"] = socket.gethostbyname(u.hostname)
        except OSError:
            cfg["firewall_ip"] = ""
        try:
            with db() as conn:
                collect_firewall(cfg, conn)
                collect_dns(cfg, conn)
                full = now - to_int(meta_get(conn, "devices_at", 0)) > 600
                collect_devices(cfg, conn, now, full)
                if full:
                    meta_set(conn, "devices_at", now)
                collect_flows(cfg, conn, now)
                collect_plays(cfg, conn, now)
                conn.commit()  # the plugins can take a while to answer; do not hold up "Clear" meanwhile
                collect_plugins(cfg, conn, now)
                if now - to_int(meta_get(conn, "rdns_at", 0)) > 900:
                    lookup_names(conn, now)
                    meta_set(conn, "rdns_at", now)
                if now - to_int(meta_get(conn, "pruned_at", 0)) > 86400:
                    prune(conn, now)
                    meta_set(conn, "pruned_at", now)
            if not STATUS["errors"]:
                STATUS["last_ok"] = now
        except ApiError as e:
            STATUS["errors"]["OPNsense"] = str(e)
        except Exception as e:  # keep the collector alive, show the problem on the page
            STATUS["errors"]["Collector"] = f"{type(e).__name__}: {e}"
            traceback.print_exc()
        finally:
            STATUS["last_run"] = now
            STATUS["running"] = False


def collector_loop():
    while True:
        collect_once()
        time.sleep(POLL_SECONDS)


# ---------------------------------------------------------------- report data

PERIODS = {"24h": (86400, "the last 24 hours"), "7d": (7 * 86400, "the last 7 days"), "30d": (30 * 86400, "the last 30 days"),
           "60d": (60 * 86400, "the last 60 days")}


BY_CROWDSEC = "label LIKE 'CrowdSec%'"  # its firewall rules are named "CrowdSec (IPv4) in" and so on


def build_trends(conn, period, now, offset, first_run):
    """Totals per hour (24h) or per day, oldest first, with empty hours and days filled in as zero."""
    secs = PERIODS[period][0]
    size = 3600 if secs <= 86400 else 86400
    current = (now + offset) // size * size - offset
    starts = [current - i * size for i in range(secs // size - 1, -1, -1)]
    starts = [b for b in starts if b + size > first_run] or [current]

    def series(table, col, value, where="1=1"):
        got = {r["b"]: r["n"] or 0 for r in conn.execute(
            f"SELECT (({col} + ?) / ?) * ? - ? b, {value} n FROM {table} WHERE {where} AND {col}>=? GROUP BY b",
            (offset, size, size, offset, starts[0]))}
        return [got.get(b, 0) for b in starts]

    flows_done = to_int(meta_get(conn, "flows_done_hour", 0))
    flow_starts = [b for b in starts if b <= flows_done]
    return dict(size=size, starts=starts, current=current,
                blocked=series("fw", "ts", "COUNT(*)", "kind='wan_block'"),
                plex=series("fw", "ts", "COUNT(*)", "kind='plex'"),
                cs_in=series("fw", "ts", "COUNT(*)", f"kind='wan_block' AND {BY_CROWDSEC}"),
                cs_out=series("fw", "ts", "COUNT(*)", "kind='cs_out'"),
                dns_blocked=series("dns_client", "hour", "SUM(blocked)"),
                dns_allowed=series("dns_client", "hour", "SUM(total-blocked)"),
                flow_starts=flow_starts, data=series("flows", "hour", "SUM(bytes)")[:len(flow_starts)])


def build_report(period):
    cfg = load_config()
    period = period if period in PERIODS else "24h"
    secs, label = PERIODS[period]
    now = int(time.time())
    since = now - secs
    with db() as conn:
        offset = to_int(meta_get(conn, "utc_offset", 0))
        names = {}
        labels = parse_names(cfg.get("names"))[0]
        firewall = urllib.parse.urlparse(cfg["url"]).hostname
        unnamed = []
        for d in conn.execute("SELECT * FROM devices ORDER BY last_seen"):
            if d["ip"]:
                d = dict(d)
                d["labeled"] = d["mac"] in labels or d["ip"] in labels
                d["name"] = labels.get(d["mac"]) or labels.get(d["ip"]) or ("" if d["name"] == "*" else d["name"]) or ("OPNsense firewall" if d["ip"] == firewall else "")
                names[d["ip"]] = d
                if not d["name"] and d["last_seen"] > since:
                    unnamed.append(d)
        for ip, label_ in labels.items():
            if MAC.fullmatch(ip):
                continue
            names.setdefault(ip, {"ip": ip, "name": label_, "vendor": "", "mac": "", "reserved": 1, "first_seen": 0, "last_seen": 0})
        rdns = {r["ip"]: r["name"] for r in conn.execute("SELECT ip, name FROM rdns")}
        q = lambda sql, *a: conn.execute(sql, a).fetchall()

        wan_total = q("SELECT COUNT(*) n, COUNT(DISTINCT src) s FROM fw WHERE kind='wan_block' AND ts>?", since)[0]
        top_ports = q("""SELECT dport, GROUP_CONCAT(DISTINCT proto) proto, COUNT(*) n, COUNT(DISTINCT src) s FROM fw
                         WHERE kind='wan_block' AND ts>? GROUP BY dport ORDER BY n DESC LIMIT ?""", since, MOST_ROWS)
        top_sources = q("""SELECT src, COUNT(*) n, COUNT(DISTINCT dport) p, MIN(ts) first, MAX(ts) last FROM fw
                           WHERE kind='wan_block' AND ts>? GROUP BY src ORDER BY n DESC LIMIT ?""", since, MOST_ROWS)

        plex_visitors = q("""SELECT src, COUNT(*) n, MIN(ts) first, MAX(ts) last FROM fw WHERE kind='plex' AND ts>?
                             GROUP BY src ORDER BY last DESC""", since)
        plex_bytes = {r["dst"]: r["b"] for r in q(
            "SELECT dst, SUM(bytes) b FROM flows WHERE src=? AND hour>=? GROUP BY dst", cfg["plex_ip"], hour_of(since))}
        # who: address -> people who played something from it, most recent first (over PLAY_DAYS, not just this period)
        who = {}
        for x in q("""SELECT ip, user, COUNT(*) n, MAX(ts) last, GROUP_CONCAT(DISTINCT player) players FROM plays
                      GROUP BY ip, user ORDER BY last DESC"""):
            who.setdefault(x["ip"], []).append(x)
        people = {}
        for x in q("SELECT user, ip, player, COUNT(*) n, MAX(ts) last FROM plays WHERE ts>? GROUP BY user, ip, player ORDER BY last DESC", since):
            m = people.setdefault(x["user"], dict(n=0, last=x["last"], players=[], home=0, away=set()))
            m["n"] += x["n"]
            if x["player"] and x["player"] not in m["players"]:
                m["players"].append(x["player"])
            if is_public(x["ip"]):
                m["away"].add(x["ip"])
            else:
                m["home"] += x["n"]
        # "Worth a look" counts only what happened after an item was cleared, so one that happens again comes back.
        cleared = {x["item"]: x for x in q("SELECT * FROM cleared WHERE seen>? ORDER BY ts DESC, item", since)}
        after = lambda item: f"ts > COALESCE((SELECT seen FROM cleared WHERE item={item}), 0)"
        other_in = q(f"""SELECT src, dst, dport, proto, label, COUNT(*) n, MAX(ts) last FROM fw WHERE kind='wan_pass' AND ts>?
                        AND {after("'in|'||src||'|'||dst||'|'||dport")} GROUP BY src, dst, dport ORDER BY n DESC LIMIT 20""", since)

        dns_tot = q("SELECT COALESCE(SUM(total),0) t, COALESCE(SUM(blocked),0) b FROM dns_client WHERE hour>=?", hour_of(since))[0]
        top_blocked = q("""SELECT domain, SUM(count) n, COUNT(DISTINCT client) c FROM dns_blocked WHERE hour>=?
                           GROUP BY domain ORDER BY n DESC LIMIT ?""", hour_of(since), MOST_ROWS)
        blocked_by_dev = q("""SELECT client, SUM(blocked) b, SUM(total) t FROM dns_client WHERE hour>=?
                              GROUP BY client HAVING b>0 ORDER BY b DESC LIMIT ?""", hour_of(since), MOST_ROWS)
        dev_top_blocked = {}
        for r in q("""SELECT client, domain, SUM(count) n FROM dns_blocked WHERE hour>=? GROUP BY client, domain
                      ORDER BY n DESC""", hour_of(since)):
            dev_top_blocked.setdefault(r["client"], [])
            if len(dev_top_blocked[r["client"]]) < 3:
                dev_top_blocked[r["client"]].append(r["domain"])

        out_by_dev = q("""SELECT src, SUM(bytes) b, COUNT(DISTINCT dst) d FROM flows WHERE hour>=?
                          GROUP BY src ORDER BY b DESC LIMIT ?""", hour_of(since), MOST_ROWS)
        out_dest = {}
        for r in q("SELECT src, dst, SUM(bytes) b FROM flows WHERE hour>=? GROUP BY src, dst ORDER BY b DESC", hour_of(since)):
            out_dest.setdefault(r["src"], [])
            if len(out_dest[r["src"]]) < 3:
                out_dest[r["src"]].append((r["dst"], r["b"]))
        top_domains = {}
        for r in q("""SELECT client, domain, SUM(count) n FROM dns_daily WHERE day>=? GROUP BY client, domain
                      ORDER BY n DESC""", day_of(since, offset)):
            top_domains.setdefault(r["client"], [])
            if len(top_domains[r["client"]]) < 3:
                top_domains[r["client"]].append(r["domain"])

        bypass = q(f"""SELECT src, dst, dport, COUNT(*) n, MAX(ts) last FROM fw WHERE kind='dns_bypass' AND ts>?
                      AND {after("'dns|'||src")} GROUP BY src, dst, dport ORDER BY n DESC LIMIT 15""", since)
        risky = q(f"""SELECT src, dst, dport, COUNT(*) n, MAX(ts) last FROM fw WHERE kind='lan_risky' AND ts>?
                     AND {after("'out|'||src||'|'||dst||'|'||dport")} GROUP BY src, dst, dport ORDER BY n DESC LIMIT 15""", since)
        cs = dict(
            total=q(f"SELECT COUNT(*) n, COUNT(DISTINCT src) s FROM fw WHERE kind='wan_block' AND {BY_CROWDSEC} AND ts>?", since)[0],
            sources=q(f"""SELECT src, COUNT(*) n, COUNT(DISTINCT dport) p, MAX(ts) last FROM fw WHERE kind='wan_block' AND {BY_CROWDSEC}
                          AND ts>? GROUP BY src ORDER BY n DESC LIMIT ?""", since, MOST_ROWS),
            out=q("""SELECT src, dst, GROUP_CONCAT(DISTINCT dport) ports, COUNT(*) n, MAX(ts) last FROM fw WHERE kind='cs_out' AND ts>?
                     GROUP BY src, dst ORDER BY n DESC LIMIT ?""", since, MOST_ROWS),
            look=q(f"""SELECT src, COUNT(*) n, COUNT(DISTINCT dst) d, MAX(ts) last FROM fw WHERE kind='cs_out' AND ts>? AND {after("'bad|'||src")}
                       GROUP BY src ORDER BY n DESC""", since),
            plex=q(f"""SELECT src, COUNT(*) n, MAX(ts) last FROM fw WHERE kind='wan_block' AND {BY_CROWDSEC} AND ts>? AND dport=?
                       GROUP BY src ORDER BY last DESC""", since, to_int(cfg["plex_port_outside"])),
            ever=bool(q(f"SELECT 1 FROM fw WHERE kind IN ('wan_block','cs_out') AND {BY_CROWDSEC} LIMIT 1")))
        # Only people who have played something from that address, so not every scanner that tries the Plex port
        cs["viewers"] = [x for x in cs["plex"] if x["src"] in who and x["last"] > (cleared[f'viewer|{x["src"]}']["seen"] if f'viewer|{x["src"]}' in cleared else 0)]
        plug = {k: plugin_state(conn, k) for k in ("crowdsec", "tailscale", "backup")}
        backups = q("SELECT * FROM backups ORDER BY ts DESC LIMIT ?", MOST_ROWS)
        backup_first = meta_get(conn, "backup_first", "")
        # Which devices did these at all, cleared or not: device -> last time
        skipped_dns = {x["src"]: x["last"] for x in q("SELECT src, MAX(ts) last FROM fw WHERE kind='dns_bypass' AND ts>? GROUP BY src", since)}
        used_risky = {x["src"] for x in q("SELECT DISTINCT src FROM fw WHERE kind='lan_risky' AND ts>?", since)}
        new_devs = q("""SELECT * FROM devices WHERE first_seen>? AND reserved=0 ORDER BY first_seen DESC""",
                     max(since, to_int(meta_get(conn, "first_run", now)) + 3600))
        new_devs = [d for d in new_devs if f'new|{d["mac"]}' not in cleared and not (d["mac"] in labels or d["ip"] in labels)]  # naming one means you know it
        first_run = to_int(meta_get(conn, "first_run", now))
        for d in unnamed:
            # Traffic is known by address. If another device has this address now, it is not this one's traffic.
            d["current"] = names[d["ip"]]["mac"] == d["mac"]
            d["is_new"] = d["first_seen"] > max(since, first_run + 3600)
            d["domains"], d["owners"] = [], {}
            if d["current"]:
                d["domains"] = [x["domain"] for x in q("""SELECT domain, SUM(count) n FROM (
                    SELECT domain, count FROM dns_daily WHERE client=? AND day>=? UNION ALL SELECT domain, count FROM dns_blocked WHERE client=? AND hour>=?)
                    GROUP BY domain ORDER BY n DESC""", d["ip"], day_of(since, offset), d["ip"], hour_of(since))]
                for x in q("SELECT dst, SUM(bytes) b FROM flows WHERE src=? AND hour>=? GROUP BY dst", d["ip"], hour_of(since)):
                    o = netinfo.ip_info(x["dst"])["owner"] or "Unknown owner"
                    d["owners"][o] = d["owners"].get(o, 0) + (x["b"] or 0)
        unnamed.sort(key=lambda d: (not d["is_new"], -(d["first_seen"] if d["is_new"] else 0), ipaddress.ip_address(d["ip"])))
        trends = build_trends(conn, period, now, offset, first_run)
        dev_dns = {r["client"]: r for r in q("SELECT client, SUM(total) t, SUM(blocked) b FROM dns_client WHERE hour>=? GROUP BY client", hour_of(since))}
        dev_bytes = {r["src"]: r["b"] for r in q("SELECT src, SUM(bytes) b FROM flows WHERE hour>=? GROUP BY src", hour_of(since))}
        out_by_ip = q("SELECT dst ip, SUM(bytes) n FROM flows WHERE hour>=? GROUP BY dst", hour_of(since))
        in_by_ip = q("SELECT src ip, COUNT(*) n FROM fw WHERE kind='wan_block' AND ts>? GROUP BY src", since)

    return dict(cs=cs, plug=plug, backups=backups, backup_first=backup_first, dev_dns=dev_dns, dev_bytes=dev_bytes, out_countries=by_country(out_by_ip), in_countries=by_country(in_by_ip),
                cfg=cfg, period=period, label=label, secs=secs, now=now, offset=offset, names=names, rdns=rdns,
                wan_total=wan_total, top_ports=top_ports, top_sources=top_sources, trends=trends,
                plex_visitors=plex_visitors, plex_bytes=plex_bytes, who=who, people=people, other_in=other_in, dns_tot=dns_tot,
                top_blocked=top_blocked, blocked_by_dev=blocked_by_dev, dev_top_blocked=dev_top_blocked,
                out_by_dev=out_by_dev, out_dest=out_dest, top_domains=top_domains, bypass=bypass, risky=risky,
                new_devs=new_devs, cleared=cleared, skipped_dns=skipped_dns, used_risky=used_risky, first_run=first_run, unnamed=unnamed)


def by_country(rows):
    """[(country, amount, addresses)] biggest first."""
    tot = {}
    for r in rows:
        c = netinfo.ip_info(r["ip"])["country"]
        if c:
            a = tot.setdefault(c, [0, 0])
            a[0] += r["n"] or 0
            a[1] += 1
    return sorted(((c, a[0], a[1]) for c, a in tot.items()), key=lambda x: -x[1])


# ---------------------------------------------------------------- HTML

E = html.escape


def link(path, period, text, **args):
    """text must already be escaped."""
    return f'<a href="{path}?{E(urllib.parse.urlencode({**args, "period": period}))}">{text}</a>'


def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1000


def fmt_time(ts, offset, with_date=True):
    dt = datetime.fromtimestamp(int(ts), timezone(timedelta(seconds=offset)))
    s = dt.strftime("%b %d, %I:%M %p" if with_date else "%I:%M %p")
    return s.replace(" 0", " ")


def ago(ts, now):
    d = now - int(ts)
    if d < 90:
        return "just now"
    if d < 5400:
        return f"{d // 60} min ago"
    if d < 129600:
        return f"{round(d / 3600)} hours ago"
    return f"{round(d / 86400)} days ago"


def dev_title(r, ip):
    """Plain-text name for a home device."""
    d = r["names"].get(ip)
    if d and d["name"]:
        return d["name"]
    if d:
        kind = netinfo.device_kind(d["vendor"], d["mac"])
        if kind:
            return kind[0].upper() + kind[1:]
        if d["vendor"]:
            return d["vendor"] + " device"
    return ip


def dev_name(r, ip):
    title = dev_title(r, ip)
    tail = f' <span class="muted">{E(ip)}</span>' if title != ip else ""
    return link("/device", r["period"], f"<b>{E(title)}</b>", ip=ip) + tail


def dev_link(r, ip):
    return link("/device", r["period"], E(dev_title(r, ip)), ip=ip)


def owner_name(ip):
    return netinfo.ip_info(ip)["owner"]


def net_name(r, ip):
    n = r["rdns"].get(ip)
    return link("/ip", r["period"], E(ip), addr=ip) + (f'<br><span class="muted">{E(n)}</span>' if n else "")


def net_cells(r, ip):
    """Address, owner and location, as three table cells."""
    i = netinfo.ip_info(ip)
    where = netinfo.place(i)
    return [net_name(r, ip), named(i["owner"]), Cell(E(where), where, i["country"]) if where else UNKNOWN]


def net_inline(r, ip):
    """One line: owner and country, falling back to the name or number."""
    i = netinfo.ip_info(ip)
    text = i["owner"] or r["rdns"].get(ip) or ip
    return link("/ip", r["period"], E(text), addr=ip) + (f' <span class="muted">{E(i["country"])}</span>' if i["country"] else "")


def person(r, user):
    return link("/person", r["period"], f"<b>{E(user)}</b>", name=user)


def short_list(items, most=3):
    more = f' <span class="muted">+{len(items) - most} more</span>' if len(items) > most else ""
    return E(", ".join(items[:most])) + more


def who_cell(r, ip):
    """The people who have played something from an internet address."""
    found = r["who"].get(ip)
    if found:
        return '<div class="who">' + "<br>".join(f'{person(r, x["user"])}<br><span class="muted">{short_list((x["players"] or "").split(","))}; played {ago(x["last"], r["now"])}</span>'
                           for x in found[:3]) + "</div>"
    if owner_name(ip).lower().startswith("amazon"):
        return '<span class="muted">Probably Plex itself, checking your server</span>'
    return '<span class="muted">No match: nothing played from here</span>'


def dom_cells(r, name):
    owner, use = netinfo.domain_info(name)
    who = f'{E(owner)}<br><span class="muted">{E(use)}</span>' if owner else '<span class="muted">not in the built-in list; open it for more</span>'
    return [link("/domain", r["period"], f"<b>{E(name)}</b>", name=name), Cell(who, owner, owner or "Not in the list")]


def dom_inline(r, names):
    out = []
    for n in names:
        owner = netinfo.domain_info(n)[0]
        out.append(link("/domain", r["period"], E(n), name=n) + (f' <span class="muted">{E(owner)}</span>' if owner else ""))
    return "<br>".join(out)


def port_cell(port, proto=""):
    p = PORTS.get(int(port or 0))
    return Cell(port_desc(port, proto), p[0] if p else f"Port {port}")


def port_desc(port, proto=""):
    p = PORTS.get(int(port or 0))
    if p:
        return f"<b>{E(p[0])}</b> <span class='muted'>port {port}</span><br><span class='muted'>{E(p[1])}</span>"
    return f"<b>Port {E(str(port))}</b> {E(proto)}<br><span class='muted'>not a well-known service; usually random scanning</span>"


class Cell(str):
    """Table cell HTML that knows how to be sorted (value) and which drop-down filter choice it belongs to (pick).
    An empty value always sorts last."""
    def __new__(cls, text, value=None, pick=None, right=False):
        self = super().__new__(cls, text)
        self.value, self.pick, self.right = value, pick, right
        return self


class Col(str):
    """Table heading. pick names a drop-down filter for the column; sort=False is for columns with no useful order.
    On a phone a row is folded to its first cell. show="lead" also puts this column on the right of it, show="sub" below it."""
    def __new__(cls, text, pick="", sort=True, show=""):
        self = super().__new__(cls, text)
        self.pick, self.sort, self.show = pick, sort, show
        return self


UNKNOWN = Cell('<span class="muted">unknown</span>', "", "Unknown")


def named(text):
    """A cell with plain text that is also its filter choice."""
    return Cell(E(text), text, text) if text else UNKNOWN


def num(n):
    return Cell(f"{n:,}", n, right=True)


def size(n):
    return Cell(fmt_bytes(n) if n else '<span class="muted">-</span>', n or 0, right=True)


def times(n):
    return "once" if n == 1 else f"{n:,} times"


def since_cell(ts, now):
    return Cell(ago(ts, now), ts)


def table(headers, rows, empty, tools=True):
    """live.js adds sorting to every table, and a search box and filters to the longer ones unless tools is False."""
    if not rows:
        return f'<p class="empty">{empty}</p>'
    th = ""
    for i, h in enumerate(headers):
        first = rows[0][i]
        attrs = ' class="num"' if getattr(first, "right", False) else ""
        attrs += ' data-n' if isinstance(getattr(first, "value", None), (int, float)) else ""
        attrs += f' data-pick="{E(h.pick)}"' if getattr(h, "pick", "") else ""
        attrs += f' data-show="{h.show}"' if getattr(h, "show", "") else ""
        attrs += ' data-nosort' if not h or not getattr(h, "sort", True) else ""
        th += f"<th{attrs}>{h}</th>"

    def td(h, c):
        attrs = ' class="num"' if getattr(c, "right", False) else ""
        attrs += f' data-label="{E(h)}"' if h else ""
        for name in ("value", "pick"):
            v = getattr(c, name, None)
            attrs += f' data-{name}="{E(str(v))}"' if v is not None else ""
        return f"<td{attrs}>{c}</td>"

    trs = "".join("<tr>" + "".join(td(h, c) for h, c in zip(headers, row)) + "</tr>" for row in rows)
    kind = "" if tools else " data-plain"
    kind += " data-capped" if len(rows) >= MOST_ROWS else ""
    return f'<div class="tbl"><table{kind}><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table></div>'


CSS = """
:root{--bg:#f3f5f8;--card:#fff;--ink:#17202c;--muted:#5d6877;--line:#e2e6ec;--accent:#2f6fde;--warn:#b55d00;--ok:#1f8a4c;--s1:#257de0;--s2:#f47230}
@media (prefers-color-scheme:dark){:root{--bg:#0e1218;--card:#171d26;--ink:#e8ebf0;--muted:#96a3b4;--line:#27303c;--accent:#6c9cff;--warn:#f0a34a;--ok:#4cc47f;--s1:#338ced;--s2:#e76624}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:0 0 16px}
h1{font-size:26px;line-height:1.2;margin:0;letter-spacing:-.01em;overflow-wrap:anywhere}h2{font-size:18px;margin:0 0 4px}h3,h4{font-size:15px;margin:16px 0 4px}h4{margin-top:22px}
.sub{color:var(--muted);margin:2px 0 0}.why{color:var(--muted);margin:0 0 10px}
.why{color:var(--muted);margin:0 0 12px}.tbl{border:1px solid var(--line);border-radius:10px;overflow-x:auto;margin:8px 0}
table{width:100%;border-collapse:collapse;font-size:14px}th{text-align:left;color:var(--muted);font-size:13px;font-weight:600;background:var(--bg);border-bottom:1px solid var(--line);padding:8px 10px;white-space:nowrap}
td{border-bottom:1px solid var(--line);padding:10px;vertical-align:top}tbody tr:last-child td,tbody tr.end td{border-bottom:0}tbody tr:hover{background:color-mix(in srgb,var(--accent) 6%,transparent)}
td.num,th.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
th button{all:unset;cursor:pointer;display:inline-flex;gap:5px;align-items:center;border-radius:4px}th button:hover,th[aria-sort] button{color:var(--ink)}th button:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
th button::after{content:"\\2195";opacity:.4;font-size:12px}th[aria-sort=ascending] button::after{content:"\\2191";opacity:1;color:var(--accent)}th[aria-sort=descending] button::after{content:"\\2193";opacity:1;color:var(--accent)}
.tools{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:12px 0 8px}.tools input,.tools select{width:auto;min-width:0;height:36px;padding:0 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:14px system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.tools input{flex:1 1 180px;max-width:300px}.tools select{max-width:190px;cursor:pointer}.tools .on{border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}
.tools button,.more{margin:0;padding:0 12px;height:36px;border:1px solid var(--line);background:var(--card);color:var(--ink);font-size:14px}.tools .bysort{display:none}.count{color:var(--muted);font-size:13px;margin-left:auto}
.more{display:block;width:100%;color:var(--accent);margin:0 0 12px}.none{padding:18px 12px;margin:0;text-align:center}
.muted{color:var(--muted);font-size:13px}.empty{color:var(--muted);font-style:italic}
.okmsg{border-left:4px solid var(--ok);padding:8px 12px;margin:8px 0;background:color-mix(in srgb,var(--ok) 8%,transparent);border-radius:6px}
.charts{overflow:visible}.charts>.chart{margin:0}.pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,360px),1fr));gap:4px 32px}.chart{margin:14px 0 6px;min-width:0}.chart h3{margin:0}.chart .why{margin:0 0 8px;font-size:13px}
.s1{background:var(--s1)}.s2{background:var(--s2)}.key{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;font-size:13px;color:var(--muted)}
.plot{position:relative;height:150px;margin:14px 14px 28px 52px}.tick{position:absolute;left:0;right:0;border-top:1px solid var(--line)}
.tick span{position:absolute;right:100%;top:-9px;margin-right:8px;font-size:12px;line-height:17px;color:var(--muted);white-space:nowrap;font-variant-numeric:tabular-nums}
.cols{position:absolute;inset:0;display:flex}.col{position:relative;flex:1;min-width:0;display:flex;flex-direction:column;justify-content:flex-end;align-items:center}
.col>i{display:block;width:calc(100% - 2px);max-width:24px;min-height:1px}.col>i:first-child{border-radius:4px 4px 0 0}.col>i+i{border-top:2px solid var(--card)}
.col:hover{background:color-mix(in srgb,var(--muted) 14%,transparent)}
.col>em{position:absolute;top:100%;left:50%;transform:translateX(-50%);margin-top:5px;font-style:normal;font-size:12px;line-height:17px;color:var(--muted);white-space:nowrap}
.tip{display:none;position:absolute;z-index:5;bottom:calc(100% + 6px);left:0;padding:7px 10px;font-size:13px;line-height:1.45;white-space:nowrap;background:var(--card);border:1px solid var(--line);border-radius:8px;box-shadow:0 4px 14px rgba(0,0,0,.18);pointer-events:none}
.tip.r{left:auto;right:0}.tip.m{left:50%;transform:translateX(-50%)}.tip span{display:block}.col:hover .tip{display:block}
details summary{cursor:pointer;color:var(--muted);font-size:13px}details table{margin-top:6px}
.hbars{display:grid;grid-template-columns:minmax(0,38%) 1fr;gap:7px 12px;align-items:center;margin:8px 0 18px;font-size:14px}.hl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hb{display:flex;align-items:center;gap:8px}.hb i{height:14px;min-width:2px;border-radius:0 4px 4px 0}.hb span{white-space:nowrap}
@media (max-width:480px){.col>em.alt{display:none}}
@media (forced-colors:active){.s1,.s2{forced-color-adjust:none}}
.err{border:1px solid var(--warn);color:var(--warn);border-radius:8px;padding:10px 14px;margin:12px 0}
form label{display:block;margin:12px 0 4px;font-weight:600}input{width:100%;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);font:inherit}
button{margin-top:16px;padding:8px 18px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;cursor:pointer}
.ver{font-size:13px;font-weight:500;color:var(--muted);border:1px solid var(--line);border-radius:6px;padding:2px 7px;vertical-align:middle}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
textarea{width:100%;min-height:140px;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);font:14px/1.5 ui-monospace,Consolas,monospace}
dl{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:6px 18px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:0 28px}
.who{min-width:150px}.fact{white-space:nowrap}[hidden]{display:none!important}
.tag{display:inline-block;margin:4px 4px 0 0;padding:1px 7px;border:1px solid var(--ok);border-radius:6px;font-size:12px;color:var(--ok)}.tag.off{border-color:var(--line);color:var(--muted)}.tag.new{border-color:var(--warn);color:var(--warn)}
footer{color:var(--muted);font-size:13px;margin-top:8px}footer a{color:var(--muted)}

.plain{max-width:760px;margin:0 auto;padding:24px 16px 60px}.plain .card{margin-top:16px}.back{display:inline-block;margin-bottom:6px}
.app{display:grid;grid-template-columns:216px minmax(0,1fr);max-width:1440px;margin:0 auto}.content{padding:24px 28px 40px;min-width:0}#stale{grid-column:1/-1;margin:12px 28px 0}
.menu{position:sticky;top:0;align-self:start;height:100vh;padding:26px 12px 20px;display:flex;flex-direction:column;gap:3px;border-right:1px solid var(--line)}
.brand{font-weight:700;padding:0 12px 16px}.brand span{color:var(--muted);font-weight:400;font-size:13px}
.menu a{display:flex;align-items:center;gap:11px;padding:9px 12px;border-radius:10px;color:var(--muted);font-weight:550;text-decoration:none}.menu a:hover{color:var(--ink);background:color-mix(in srgb,var(--muted) 10%,transparent)}
.menu a.on{color:var(--accent);background:color-mix(in srgb,var(--accent) 13%,transparent)}.menu .gear{margin-top:auto}
svg{width:21px;height:21px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.badge{display:inline-block;min-width:22px;padding:0 6px;border-radius:11px;font-size:12px;line-height:20px;font-weight:650;text-align:center;vertical-align:2px;color:var(--muted);background:color-mix(in srgb,var(--muted) 18%,transparent)}.badge.warn{color:var(--warn);background:color-mix(in srgb,var(--warn) 17%,transparent)}.menu .badge{margin-left:auto}
.top{display:flex;justify-content:space-between;align-items:flex-end;gap:12px 20px;flex-wrap:wrap;margin-bottom:18px}.gear.small{display:none}
.periods,.segbar{display:inline-flex;gap:2px;padding:3px;border-radius:11px;background:color-mix(in srgb,var(--muted) 14%,transparent)}
.periods a,.segbar button{all:unset;box-sizing:border-box;cursor:pointer;padding:6px 14px;border-radius:8px;color:var(--muted);font-size:14px;font-weight:550;white-space:nowrap}
.periods a:hover,.segbar button:hover{color:var(--ink)}.periods a.on,.segbar button[aria-pressed=true]{background:var(--card);color:var(--ink);box-shadow:0 1px 3px rgba(0,0,0,.16)}
.periods a:focus-visible,.segbar button:focus-visible,.fold button:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.segbar{max-width:100%;overflow-x:auto;scrollbar-width:none;margin-bottom:14px}.js>.seg>h3{display:none}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:16px}
.tile{display:flex;flex-direction:column;min-width:0;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px;color:var(--ink)}.tile:hover{border-color:var(--accent);text-decoration:none}
.tile .t{font-weight:550;font-size:14px}.tile .n{font-size:28px;line-height:1.3;font-weight:700;letter-spacing:-.02em}.tile .muted{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.spark{display:flex;align-items:flex-end;gap:2px;height:32px;margin-top:auto;padding-top:10px}.spark i{flex:1;min-width:0;min-height:1px;border-radius:2px 2px 0 0;opacity:.8}
.home{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:16px}.head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:4px}.head h2{margin:0}
.line{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid var(--line)}.line .tag{margin:0}.go{display:inline-block;margin-top:10px;font-weight:550}
.group{margin-top:16px}.group h3{margin:0}.group .why{font-size:13px;margin:0 0 4px}
.flag{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:9px 0 9px 12px;border-bottom:1px solid var(--line);box-shadow:inset 3px 0 0 -0px var(--warn)}.flag>div{min-width:0;overflow-wrap:anywhere}.flag.off{box-shadow:none;padding-left:0}.again{color:var(--warn)}
.clear{flex:none}.clear button{margin:0;padding:6px 12px;border:1px solid var(--line);background:var(--card);color:var(--ink);font-size:13px}.clear button:hover{border-color:var(--accent)}
.group details,.card>details{margin-top:8px}.help{margin:-4px 0 12px}.help p{margin:4px 0 0;color:var(--muted);max-width:75ch}
.split{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:0 32px}.aside .chart{margin-top:0}
.filters,.unfold{display:none}.note{margin:0 0 12px}.gear svg{display:block}
@media (max-width:1100px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.home,.split{grid-template-columns:minmax(0,1fr);gap:0}.aside{order:-1}}
@media (max-width:820px){
.app{display:block}.content{padding:16px 14px calc(84px + env(safe-area-inset-bottom))}#stale{margin:12px 14px 0}
.menu{position:fixed;z-index:9;top:auto;bottom:0;left:0;right:0;height:auto;flex-direction:row;gap:0;padding:5px 4px calc(5px + env(safe-area-inset-bottom));background:var(--card);border:0;border-top:1px solid var(--line)}
.brand,.menu .gear{display:none}.menu a{position:relative;flex:1 1 0;min-width:0;flex-direction:column;gap:2px;padding:6px 0;font-size:11px;line-height:15px}.menu a.on{background:none}
.menu .badge{position:absolute;top:0;left:50%;margin-left:6px;min-width:18px;padding:0 5px;font-size:10.5px;line-height:16px;background:var(--line);color:var(--ink)}.menu .badge.warn{background:var(--warn);color:var(--card)}
.top{position:relative;margin-bottom:14px}.top>div:first-child{padding-right:48px}h1{font-size:23px}.gear.small{display:block;position:absolute;top:0;right:0;padding:10px;margin:-6px -4px 0 0;color:var(--muted)}
.periods{display:flex;width:100%}.periods a{flex:1;text-align:center;padding:8px 0}.segbar{display:flex}.segbar button{flex:1 0 auto;text-align:center;padding:9px 8px;font-size:13.5px}
.tiles{gap:10px;margin-bottom:12px}.tile{padding:12px}.tile .t{font-size:13px}.tile .n{font-size:23px}.spark{height:26px;padding-top:8px}
.card{padding:16px 14px;margin-bottom:12px}.aside{display:none}.clear button{min-height:40px;padding:6px 14px}}
@media (max-width:640px){
.tools input{flex:1 1 0;max-width:none}.tools input,.tools select{height:42px;font-size:16px}.tools button{height:42px}.tools .filters{display:block}
.tools select{flex:1 1 100%;max-width:none}.tools:not(.open) select,.tools:not(.open) .bysort{display:none}.tools.open .bysort{display:block}.tools.open select.bysort{flex:1 1 60%}.count{margin:0;flex-basis:100%}.more{height:44px;margin-top:10px}
.tbl:not(details .tbl){border:0;border-radius:0;overflow:visible}
.tbl:not(details .tbl) :is(table,tbody){display:block}.tbl:not(details .tbl) thead{display:none}
.tbl:not(details .tbl) tr{position:relative;display:grid;grid-template-columns:1fr 1fr;gap:10px 14px;border-bottom:1px solid var(--line);padding:12px 0}
.tbl:not(details .tbl) td{display:block;border:0;padding:0;text-align:left;white-space:normal;min-width:0;overflow-wrap:anywhere}
.tbl:not(details .tbl) td:first-child{grid-column:1/-1;font-size:15px}
.tbl:not(details .tbl) td:not(:first-child)[data-label]::before{content:attr(data-label);display:block;color:var(--muted);font-size:12px}
.tbl:not(details .tbl) .fact{white-space:normal}
.tbl:not(details .tbl) .fold tr{padding-right:30px;cursor:pointer}
.tbl:not(details .tbl) .fold tr:not(.open){grid-template-columns:minmax(0,1fr) auto;gap:1px 12px}
.tbl:not(details .tbl) .fold tr:not(.open) td{display:none}
.tbl:not(details .tbl) .fold tr:not(.open) td:first-child{display:block;grid-area:1/1}
.tbl:not(details .tbl) .fold tr:not(.open) td.lead{display:block;grid-area:1/2;font-weight:600;font-variant-numeric:tabular-nums;text-align:right;max-width:42vw}
.tbl:not(details .tbl) .fold tr:not(.open) td.sub2{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:1;overflow:hidden;grid-area:2/1/3/3;color:var(--muted);font-size:13px}
.tbl:not(details .tbl) .fold tr:not(.open) td:is(.lead,.sub2)[data-label]::before{content:none}
.fold tr:not(.open) td.lead br,.fold tr:not(.open) td.lead br+*{display:none}
.unfold{all:unset;display:block;position:absolute;right:-10px;top:2px;width:40px;height:44px;cursor:pointer;color:var(--muted);text-align:center;line-height:40px;font-size:20px}.fold .open .unfold{transform:rotate(90deg)}}
"""


def page(title, body, live=False):
    script, mark = ('<script src="/live.js" defer></script>', f' data-live data-version="{VERSION}" class="app"') if live else ("", ' class="plain"')
    if live:
        body = '<div id="stale" class="err" hidden>This page could not update just now, so it may be out of date. It keeps trying. If this stays, reload the page.</div>' + body
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{E(title)}</title><style>{CSS}</style>{script}</head><body><main{mark}>{body}</main></body></html>"""


def svg(path):
    return f'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="{path}"/></svg>'


# The sections of the report: name in the address -> (title, icon)
VIEWS = {
    "home": ("Home", svg("M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z")),
    "devices": ("Devices", svg("M3 5h13v9H3zM6 18h6M9 14v4M18 9h3v10h-4v-3")),
    "plex": ("Plex", svg("M4 5h16v14H4zM10 9l5 3-5 3z")),
    "firewall": ("Firewall", svg("M12 3l8 3v6c0 5-3.500 7.500-8 9-4.500-1.500-8-4-8-9V6zM9 12l2 2 4-4")),
    "ads": ("Ads", svg("M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM5.700 5.700l12.600 12.600")),
    "traffic": ("Traffic", svg("M8 20V5M4 9l4-4 4 4M16 4v15M12 15l4 4 4-4")),
    "plugins": ("Plugins", svg("M9 3v5M15 3v5M6 8h12v4a6 6 0 0 1-12 0zM12 18v3")),
}
GEAR = svg("M4 7h9M17 7h3M4 17h3M11 17h9M15 4.500v5M9 14.500v5")


def view_link(r, view, text, cls="", extra=""):
    """text must already be escaped."""
    return f'<a href="/?view={view}&amp;period={r["period"]}"{f" class={chr(34)}{cls}{chr(34)}" if cls else ""}{extra}>{text}</a>'


def frame(r, view, title, sub, body, home=True):
    """A page with the section menu: down the side on a computer, along the bottom on a phone."""
    counts = {"home": len(look(r)["shown"]), "devices": len(r["unnamed"]), "plugins": len(problems(r))}
    menu = ""
    for k, (name, icon) in VIEWS.items():
        n = counts.get(k)
        badge = f'<span class="badge{" warn" if k in ("home", "plugins") else ""}">{n}</span>' if n else ""
        menu += view_link(r, k, f"{icon}<span>{name}</span>{badge}", "on" if k == view else "", ' aria-current="page"' if k == view and home else "")
    if home:
        right = '<div class="periods" role="group" aria-label="Period">' + "".join(
            f'<a href="/?view={view}&amp;period={k}"{" class=on aria-current=true" if k == r["period"] else ""}>{k}</a>' for k in PERIODS) + "</div>"
        back = ""
    else:
        right, back = "", view_link(r, view, "&larr; Back", "back", " data-back")
    last = f'Updated {ago(STATUS["last_run"], r["now"])}' if STATUS["last_run"] else "Waiting for first update"
    foot = (f'<footer>{last}; refreshes every minute. Read-only: it cannot change your firewall. Keeps {KEEP_DAYS} days.'
            f'<br>{geo_note()}</footer>')
    return page(title, f'<nav class="menu" aria-label="Sections"><div class="brand">Network Report <span>v{VERSION}</span></div>{menu}'
                f'<a class="gear" href="/setup">{GEAR}<span>Settings</span></a></nav>'
                f'<div class="content"><header class="top"><div>{back}<h1>{E(title)}</h1><p class="sub">{sub}</p></div>{right}'
                f'<a class="gear small" href="/setup" aria-label="Settings">{GEAR}</a></header>{body}{foot}</div>', live=True)


def intro(short, more=""):
    """One line about a section, with the longer explanation folded away."""
    return f'<p class="why">{short}</p>' + (f'<details class="help"><summary>How to read this</summary><p>{more}</p></details>' if more else "")


def tabs(*parts):
    """parts is [(name, html)]. live.js shows one at a time; without it they follow each other."""
    return '<div class="segs">' + "".join(f'<div class="seg" id="{E(name.replace(" ", "-"))}" data-seg="{E(name)}"><h3>{E(name)}</h3>{html_}</div>' for name, html_ in parts) + "</div>"


def split(main, side):
    """A table with its chart beside it. A phone leaves the chart out: the table has the same numbers."""
    return f'<div class="split"><div>{main}</div><div class="aside">{side}</div></div>' if side else main


def spark(values, cls="s1"):
    top = max(values, default=0)
    return f'<div class="spark" aria-hidden="true">' + "".join(f'<i class="{cls}" style="height:{100 * v / top:.1f}%"></i>' for v in values) + "</div>" if top else '<div class="spark"></div>'


# ---------------------------------------------------------------- charts (plain HTML and CSS, no scripts)

def nice_ticks(top):
    """Round axis values from 0 to at least top, in at most five steps."""
    step = 1
    while step * 4 < top:
        step = step * 5 // 2 if str(step)[0] == "2" else step * 2
    return [i * step for i in range(-(-max(top, 1) // step) + 1)]


def short_num(n):
    if n < 10000:
        return f"{n:,}"
    return f"{n / 1000:g}K" if n < 1000000 else f"{n / 1000000:g}M"


def short_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000:
            return f"{n:g} {unit}"
        n /= 1000
    return f"{n:g} TB"


def time_chart(r, title, why, starts, series, fmt=lambda n: f"{n:,}", tick=short_num, empty="Nothing in this period."):
    """Columns over time. series is [(name, css class, values)], stacked from the bottom up."""
    t, off = r["trends"], r["offset"]
    hourly = t["size"] == 3600
    head = f'<figure class="chart"><figcaption><h3>{title}</h3><p class="why">{why}</p></figcaption>'
    totals = [sum(v) for v in zip(*(s[2] for s in series))]
    if not any(totals):
        return head + f'<p class="empty">{empty}</p></figure>'

    def when(b, full=True):
        dt = datetime.fromtimestamp(b, timezone(timedelta(seconds=off)))
        if hourly:
            hour = dt.strftime("%I %p").lstrip("0")
            return f'{dt.strftime("%b")} {dt.day}, {hour}' if full else hour
        return (dt.strftime("%a, ") if full else "") + f'{dt.strftime("%b")} {dt.day}'

    ticks = nice_ticks(max(totals))
    top = ticks[-1]
    grid = "".join(f'<div class="tick" style="bottom:{100 * x / top:.2f}%"><span>{tick(x)}</span></div>' for x in ticks)
    n = len(starts)
    every = next(k for k in (1, 2, 3, 4, 6, 7, 10, 14) if n / k <= 7)
    cols, rows = [], []
    for i, b in enumerate(starts):
        parts = [(name, cls, vals[i]) for name, cls, vals in series]
        so_far = " (so far)" if b == t["current"] else ""
        fills = "".join(f'<i class="{cls}" style="height:{100 * v / top:.2f}%"></i>' for _, cls, v in reversed(parts) if v)
        lines = "".join(f'<span><i class="key {cls}"></i>{name} <b>{fmt(v)}</b></span>' for name, cls, v in parts)
        label = f'<em{" class=alt" if (n - 1 - i) // every % 2 else ""}>{when(b, False)}</em>' if (n - 1 - i) % every == 0 else ""
        side = " r" if i >= n * 2 / 3 else " m" if i >= n / 3 else ""
        cols.append(f'<div class="col">{fills}{label}<div class="tip{side}"><b>{when(b)}{so_far}</b>{lines}</div></div>')
        rows.append([Cell(when(b) + so_far, b)] + [Cell(fmt(v), v, right=True) for _, _, v in parts])
    legend = ""
    if len(series) > 1:
        legend = '<div class="legend">' + "".join(f'<span><i class="key {cls}"></i>{name}</span>' for name, cls, _ in series) + "</div>"
    return (head + legend + f'<div class="plot">{grid}<div class="cols">{"".join(cols)}</div></div>'
            f'<details><summary>Show the numbers</summary>'
            + table(["Hour" if hourly else "Day"] + [s[0] for s in series], rows[::-1], "", tools=False) + "</details></figure>")


def bar_chart(title, rows, fmt=lambda n: f"{n:,}", cls="s1"):
    """Sideways bars, biggest first. rows is [(label html, value)]. The table below each one has the detail."""
    rows = [x for x in rows if x[1]][:8]
    if len(rows) < 2:
        return ""
    top = max(v for _, v in rows)
    body = "".join(f'<div class="hl">{label}</div><div class="hb"><i class="{cls}" style="width:calc((100% - 74px) * {v / top:.4f})"></i><span>{fmt(v)}</span></div>'
                   for label, v in rows)
    return f'<figure class="chart"><figcaption><h3>{title}</h3></figcaption><div class="hbars">{body}</div></figure>'


def trend(r, which):
    t = r["trends"]
    each = "hour" if t["size"] == 3600 else "day"
    if which == "firewall":
        fig = time_chart(r, f"Blocked attempts per {each}", "Mostly automated scanning; a steady level is normal.", t["starts"], [("Blocked", "s1", t["blocked"])])
    elif which == "ads":
        fig = time_chart(r, f"Name lookups per {each}", "Every site or service your devices asked for.",
                         t["starts"], [("Allowed", "s1", t["dns_allowed"]), ("Ads and trackers blocked", "s2", t["dns_blocked"])])
    elif which == "crowdsec":
        fig = time_chart(r, f"Blocked by CrowdSec per {each}", "Traffic to and from addresses on its list.",
                         t["starts"], [("Coming in", "s1", t["cs_in"]), ("Going out", "s2", t["cs_out"])], empty="Nothing blocked by CrowdSec in this period.")
    elif which == "traffic":
        fig = time_chart(r, f"Internet data per {each}", "Sent and received by all devices. Added after each hour ends.",
                         t["flow_starts"], [("Data", "s1", t["data"])], fmt_bytes, short_bytes, "No traffic totals yet. These fill in once an hour.")
    else:
        fig = time_chart(r, f"Remote connections per {each}", "One person streaming can open many connections.",
                         t["starts"], [("Connections", "s1", t["plex"])], empty="No one connected to Plex from the internet in this period.")
    return f'<section class="card charts">{fig}</section>'


TOR_PORTS = {p for p, what in RISKY_OUTBOUND.items() if what == "the Tor network"}


def umbrel_tor(r, x):
    """umbrelOS always runs its own Tor helper, so Tor from the Umbrel is expected. From anything else it is not.
    The Umbrel is known by its name, so this only works when the firewall or the names in Settings call it that."""
    return x["dport"] in TOR_PORTS and "umbrel" in ((r["names"].get(x["src"]) or {}).get("name") or "").lower()


def render_unnamed(r):
    now, off = r["now"], r["offset"]
    skips, risky = r["skipped_dns"], r["used_risky"]
    rows = []
    for d in r["unnamed"]:
        ip, mac = d["ip"], d["mac"]
        kind = netinfo.device_kind(d["vendor"], mac)
        guess = kind[0].upper() + kind[1:] if kind else (d["vendor"] + " device" if d["vendor"] else "Unknown device")
        tags = '<span class="tag new">New</span>' if d["is_new"] else ""
        tags += '<span class="tag">Connected now</span>' if now - d["last_seen"] < 300 else '<span class="tag off">Not connected</span>'
        hard = E(d["vendor"]) or ("Maker hidden" if netinfo.is_private_mac(mac) else "Maker unknown")
        if netinfo.is_private_mac(mac):
            hard += '<br><span class="muted">Uses a made-up address for privacy. Normal for phones, tablets and newer laptops</span>'
        like = netinfo.looks_like(d["domains"])[:2]
        clues = f'<b>Acts like:</b> {E("; ".join(like))}<br>' if like else ""
        clues += dom_inline(r, d["domains"][:4]) or '<span class="muted">No name lookups seen</span>'
        top = sorted(d["owners"].items(), key=lambda kv: -kv[1])[:3]
        talks = "<br>".join(f'{E(o)} <span class="muted">{fmt_bytes(b)}</span>' for o, b in top) or '<span class="muted">No traffic totals yet</span>'
        dns = r["dev_dns"].get(ip) if d["current"] else None
        did = [f'{fmt_bytes(r["dev_bytes"].get(ip, 0) if d["current"] else 0)} of data', f'{dns["t"] if dns else 0:,} lookups, {dns["b"] if dns else 0:,} blocked']
        if d["current"] and ip in risky:
            did.append("<b>Used a risky port</b>")
        if d["current"] and ip in skips:
            did.append("Skips your ad blocking")
        online = "Connected now" if now - d["last_seen"] < 300 else "Not connected"
        maker = d["vendor"] or ("Maker hidden" if netinfo.is_private_mac(mac) else "Maker unknown")
        rows.append([Cell(f'<div class="who">{link("/device", r["period"], f"<b>{E(guess)}</b>", ip=ip)}<br>{tags}</div>', guess, online),
                     Cell(f'{E(ip)}<br><span class="muted">{E(mac)}</span><br>{hard}', ip, maker), clues, talks,
                     Cell(f'<div class="fact">{"<br>".join(did)}</div>', r["dev_bytes"].get(ip, 0) if d["current"] else 0),
                     Cell(f'<div class="fact">First {fmt_time(d["first_seen"], off)}<br><span class="muted">Last {ago(d["last_seen"], now)}</span></div>', d["first_seen"]),
                     f'<a href="/setup?{E(urllib.parse.urlencode({"add": mac}))}#names" class="fact">Name it</a>'])
    return (intro("Devices with no name yet, newest first.", 'A new device appears here within a minute or two, and leaves the list once it has a name. '
                  '"Acts like" is a guess from the names it looks up. To work out which is which, turn a device\'s Wi-Fi off, wait about 20 minutes, and see which one stops being connected.')
            + table([Col("Probably", "Status"), Col("Address and maker", "Maker", show="sub"), Col("Clues", sort=False), Col("Talks to most", sort=False), "Activity", "Seen", Col("", show="lead")], rows,
                    "Every device seen in this period has a name."))


ITEM = re.compile(r"(\d{1,12})\|((?:in|out)\|[0-9a-f:.]+\|[0-9a-f:.]+\|\d{1,5}|(?:dns|viewer)\|[0-9a-f:.]+|bad\|(?:-|[0-9a-f:.]+)|new\|[0-9a-f:]{17})")


def clear_form(r, action, items, text):
    """items is [(name in the cleared table, time of the last event it covers)]."""
    hidden = "".join(f'<input type="hidden" name="item" value="{seen}|{E(item)}">' for item, seen in items)
    return (f'<form method="post" action="/{action}" class="clear"><input type="hidden" name="period" value="{r["period"]}">'
            f'{hidden}<button type="submit">{text}</button></form>')


def home_dev(r, ip):
    return "<b>Something at home</b>" if ip == "-" else dev_name(r, ip)


def cleared_text(r, item):
    kind, *a = item.split("|")
    if kind == "in":
        return f"Let in from the internet: {net_inline(r, a[0])} → {E(a[1])} port {a[2]}"
    if kind == "out":
        return f"{dev_name(r, a[0])} connected to {net_inline(r, a[1])} on port {a[2]}"
    if kind == "dns":
        return f"{dev_name(r, a[0])} asked an outside DNS server"
    if kind == "bad":
        return f"{home_dev(r, a[0])} tried to reach an address on CrowdSec's list"
    if kind == "viewer":
        return f"CrowdSec blocked {net_inline(r, a[0])}, which has used your Plex"
    ip = next((ip for ip, d in r["names"].items() if d["mac"] == a[0]), "")
    return "New device joined: " + (f'{dev_name(r, ip)} <span class="muted">({E(a[0])})</span>' if ip else E(a[0]))


def look(r):
    """What is worth a look: {'groups': [(title, advice, [row html])], 'shown': [(item, seen)], 'tor': [...]}. Worked out once per page."""
    if "look" in r:
        return r["look"]
    now, off, shown = r["now"], r["offset"], []

    def row(item, seen, text, detail):
        shown.append((item, seen))
        if item in r["cleared"]:
            detail += f' <b class="again">Happened again since you cleared it {ago(r["cleared"][item]["ts"], now)}.</b>'
        return f'<div class="flag"><div>{text}<div class="muted">{detail}</div></div>{clear_form(r, "clear", [(item, seen)], "Clear")}</div>'

    came_in = [row(f'in|{x["src"]}|{x["dst"]}|{x["dport"]}', x["last"], f'{net_inline(r, x["src"])} &rarr; {E(x["dst"])} port {x["dport"]}',
                   f'{times(x["n"]).capitalize()}, last {ago(x["last"], now)}. Rule: {E(x["label"] or "unknown")}.') for x in r["other_in"]]
    risky = [row(f'out|{x["src"]}|{x["dst"]}|{x["dport"]}', x["last"], f'{dev_name(r, x["src"])} &rarr; {net_inline(r, x["dst"])}',
                 f'Port {x["dport"]}: {E(RISKY_OUTBOUND.get(x["dport"], ""))}. {times(x["n"]).capitalize()}, last {ago(x["last"], now)}.')
             for x in r["risky"] if not umbrel_tor(r, x)]
    by_src = {}
    for x in r["bypass"]:
        by_src.setdefault(x["src"], []).append(x)
    skips = []
    for src, xs in by_src.items():
        servers = ", ".join(f"{owner_name(ip)} {ip}".strip() for ip in sorted({x["dst"] for x in xs}))
        skips.append(row(f"dns|{src}", r["skipped_dns"][src], dev_name(r, src),
                         f'Asked {E(servers)}, {times(sum(x["n"] for x in xs))}, last {ago(max(x["last"] for x in xs), now)}.'))
    new = [row(f'new|{d["mac"]}', d["first_seen"], dev_name(r, d["ip"]), f'{E(d["mac"])}, first seen {fmt_time(d["first_seen"], off)}.') for d in r["new_devs"]]
    bad = [row(f'bad|{x["src"]}', x["last"], home_dev(r, x["src"]),
               f'{times(x["n"]).capitalize()}, {x["d"]} address{"es" if x["d"] > 1 else ""}, last {ago(x["last"], now)}. CrowdSec blocked it. {view_link(r, "plugins", "See where to")}') for x in r["cs"]["look"]]
    viewers = [row(f'viewer|{x["src"]}', x["last"], ", ".join(person(r, w["user"]) for w in r["who"][x["src"]][:3]),
                   f'{net_inline(r, x["src"])} was stopped {times(x["n"])}, last {ago(x["last"], now)}.') for x in r["cs"]["viewers"]]
    groups = [("Plex viewers blocked by CrowdSec", "Someone who has watched from this address cannot reach Plex now. Often a VPN or a shared phone network. To let them in, run cscli decisions delete --ip and the address in the OPNsense shell.", viewers),
              ("Tried to reach a known bad address", "CrowdSec stopped these. One device doing this over and over deserves a check. Bitcoin, Tor and torrent apps do it normally, because they contact many strangers.", bad),
              ("Let in from the internet, other than Plex", "If you did not set up a port forward for this, look at the rule in OPNsense.", came_in),
              ("Risky connections going out", "Unusual for a home device; worth checking what it is doing.", risky),
              ("New devices", "If you do not recognize one, change your Wi-Fi password.", new),
              ("Skipping your ad blocking", "They asked an outside DNS server instead of your firewall. Usually harmless: common for TVs, streaming boxes and servers.", skips)]
    r["look"] = dict(groups=[g for g in groups if g[2]], shown=shown, tor=[x for x in r["risky"] if umbrel_tor(r, x)])
    return r["look"]


def render_look(r, few=2):
    now, found = r["now"], look(r)
    shown, tor = found["shown"], found["tor"]
    gone = [x for k, x in r["cleared"].items() if k not in dict(shown)]
    out = []
    for title, advice, rows in found["groups"]:
        most = few if len(rows) > few + 1 else len(rows)
        out.append(f'<div class="group"><h3>{title} <span class="ver">{len(rows)}</span></h3><p class="why">{advice}</p>' + "".join(rows[:most])
                   + (f'<details data-key="{E(title)}"><summary>Show {len(rows) - most} more</summary>{"".join(rows[most:])}</details>' if rows[most:] else "") + "</div>")
    if not shown:
        out.append('<div class="okmsg">' + ("Nothing new since you cleared this list." if gone else
                   "All clear: no unexpected incoming connections, no risky outgoing connections, and no new devices.") + "</div>")
    for src in dict.fromkeys(x["src"] for x in tor):
        xs = [x for x in tor if x["src"] == src]
        out.append(f'<details class="okmsg" data-key="tor {E(src)}"><summary>{E(dev_title(r, src))} used Umbrel\'s built-in Tor. This is expected.</summary>'
                   f'{dev_name(r, src)} reached {len({x["dst"] for x in xs}):,} Tor servers, last {ago(max(x["last"] for x in xs), now)}. '
                   'umbrelOS runs this itself, for apps that can use it. Not counted as something to look at.</details>')
    if gone:
        out.append(f'<details data-key="cleared"><summary>Show cleared items ({len(gone)})</summary>' + "".join(
            f'<div class="flag off"><div>{cleared_text(r, x["item"])} <span class="muted">(last {ago(x["seen"], now)}, cleared {ago(x["ts"], now)})</span></div>'
            f'{clear_form(r, "restore", [(x["item"], x["seen"])], "Put back")}</div>' for x in gone) + "</details>")
    return ('<section class="card" id="look"><div class="head"><h2>Worth a look' + (f' <span class="badge warn">{len(shown)}</span>' if shown else "") + "</h2>"
            + (clear_form(r, "clear", shown, "Clear all") if len(shown) > 1 else "") + "</div>"
            + ('<p class="why">Unusual, not necessarily bad. A cleared item comes back only if it happens again.</p>' if shown else "") + "".join(out) + "</section>")


def view_home(r):
    wt, dt, t = r["wan_total"], r["dns_tot"], r["trends"]
    busiest = f'busiest: {E(dev_title(r, r["out_by_dev"][0]["src"]))}' if r["out_by_dev"] else "fills in once an hour"
    share = f'{100 * dt["b"] / dt["t"]:.0f}% of {short_num(dt["t"]) if dt["t"] < 10000 else f"{round(dt['t'], -3):,}"} lookups' if dt["t"] else "no lookups yet"

    def tile(view, name, n, sub, values, cls="s1"):
        return view_link(r, view, f'<span class="t">{name}</span><span class="n">{n}</span><span class="muted">{sub}</span>{spark(values, cls)}', "tile")

    tiles = ('<div class="tiles">'
             + tile("firewall", "Attempts blocked", f'{wt["n"]:,}', f'from {wt["s"]:,} addresses', t["blocked"])
             + tile("ads", "Ads and trackers blocked", f'{dt["b"]:,}', share, t["dns_blocked"], "s2")
             + tile("traffic", "Internet data", fmt_bytes(sum(b or 0 for b in r["dev_bytes"].values())), busiest, t["data"])
             + tile("plex", "Reached your Plex", len(r["plex_visitors"]), "internet addresses", t["plex"]) + "</div>")

    side = ""
    if r["unnamed"]:
        n = len(r["unnamed"])
        rows = "".join(f'<div class="line"><div>{dev_name(r, d["ip"])}</div>{"<span class=" + chr(34) + "tag new" + chr(34) + ">New</span>" if d["is_new"] else ""}</div>' for d in r["unnamed"][:4])
        side += (f'<section class="card"><div class="head"><h2>Unidentified devices <span class="badge">{n}</span></h2></div>{rows}'
                 + f'<a class="go" href="/?view=devices&amp;period={r["period"]}#Unidentified">Identify them &rarr;</a>' + "</section>")
    side += plugin_card(r)
    bars = bar_chart("", [(dev_link(r, x["src"]), x["b"]) for x in r["out_by_dev"][:6]], fmt_bytes)
    if bars:
        side += f'<section class="card"><h2>Busiest devices</h2>{bars}{view_link(r, "traffic", "See where it went &rarr;", "go")}</section>'
    return tiles + f'<div class="home"><div>{render_look(r)}</div><div>{side}</div></div>'


def view_devices(r):
    now = r["now"]
    devs = []
    for ip, d in sorted(r["names"].items(), key=lambda kv: ipaddress.ip_address(kv[0])):
        dns = r["dev_dns"].get(ip)
        kind = netinfo.device_kind(d["vendor"], d["mac"])
        devs.append([dev_name(r, ip), named(kind), named(d["vendor"]), size(r["dev_bytes"].get(ip)),
                     Cell(f'{dns["t"]:,} <span class="muted">({dns["b"]:,} blocked)</span>' if dns else '<span class="muted">-</span>', dns["t"] if dns else 0, right=True),
                     Cell(ago(d["last_seen"], now) if d["last_seen"] else '<span class="muted">not seen yet</span>', d["last_seen"] or 0)])
    everything = (intro("Click a device to see which companies it talks to and where they are.",
                        '"What it is" is a guess from the manufacturer. You can name devices yourself in <a href="/setup#names">Settings</a>.')
                  + table(["Device", Col("What it is", "Type", show="sub"), Col("Manufacturer", "Maker"), Col("Internet data", show="lead"), "Name lookups", "Last seen"], devs, "No devices found yet."))
    parts = [("All devices", everything), ("Unidentified", render_unnamed(r))]
    return f'<section class="card">{tabs(*parts)}</section>'


def view_plex(r):
    cfg, now, off = r["cfg"], r["now"], r["offset"]
    with_names = bool(cfg["tautulli_url"] and cfg["tautulli_key"])
    rows = []
    for v in r["plex_visitors"]:
        rows.append([*([Cell(who_cell(r, v["src"]), ", ".join(x["user"] for x in r["who"].get(v["src"], [])))] if with_names else []), *net_cells(r, v["src"]), num(v["n"]), Cell(fmt_time(v["first"], off), v["first"]),
                     Cell(f'{fmt_time(v["last"], off)}<br><span class="muted">{ago(v["last"], now)}</span>', v["last"]),
                     size(r["plex_bytes"].get(v["src"]))])
    provider = Col("Internet provider", "Provider", show="" if with_names else "sub")
    access = (intro(f'Every internet address that connected to Plex through your firewall (outside port {E(cfg["plex_port_outside"])}).',
                    'Each person streaming usually shows up as one or two addresses: their home internet, or their phone network. '
                    'If you see far more addresses than people you share with, check <b>Plex &rarr; Settings &rarr; Manage Library Access</b>.'
                    + (' Names come from who has <b>played</b> something from that address in the past year, so a person who only browsed, or whose address changed, shows no match.'
                       if with_names else ' To see names here, connect Tautulli in <a href="/setup">Settings</a>.'))
              + table((["Who"] if with_names else []) + [Col("Address", show="sub" if with_names else ""), provider, PLACE, "Connections", "First seen", "Last seen", Col("Data exchanged", show="lead")], rows,
                      "No one connected to Plex from the internet in this period."))
    if not with_names:
        return trend(r, "plex") + f'<section class="card"><h2>Remote access</h2>{access}</section>'
    users = []
    for user, m in r["people"].items():
        places = (["home"] if m["home"] else []) + ([f'{len(m["away"])} internet address{"es" if len(m["away"]) > 1 else ""}'] if m["away"] else [])
        users.append([person(r, user), short_list(m["players"], 4), E(" and ".join(places)), num(m["n"]), since_cell(m["last"], now)])
    people = (intro("Everyone who played something in this period, from Tautulli. Click a person for all their devices and addresses.",
                    "Many devices at many addresses can mean a login is being shared, or just someone who travels.")
              + table(["Person", Col("Devices", show="sub"), "From", Col("Plays", show="lead"), "Last played"], users, "No one played anything in this period."))
    return f'<section class="card">{tabs(("Who watches", people), ("Remote access", access))}</section>' + trend(r, "plex")


def view_firewall(r):
    now = r["now"]
    ports = [[port_cell(p["dport"], p["proto"]), num(p["n"]), num(p["s"])] for p in r["top_ports"]]
    srcs = [[*net_cells(r, s["src"]), num(s["n"]), num(s["p"]), since_cell(s["last"], now)] for s in r["top_sources"]]
    lead = Col("Attempts", show="lead")
    return trend(r, "firewall") + '<section class="card">' + tabs(
        ("Looking for", intro("What scanners were hoping to find open.", "Automated scanners knock on every address on the internet all day, looking for anything left open. "
                              "All of these were blocked. Nothing to do here; it shows the firewall doing its job.")
         + split(table(["Service", lead, "Addresses"], ports, "Nothing blocked in this period."),
                 bar_chart("Most-wanted services", [(E(PORTS[p["dport"]][0]) if p["dport"] in PORTS else f'Port {p["dport"]}', p["n"]) for p in r["top_ports"]]))),
        ("Who knocked", intro("The addresses that tried the most. All were blocked.")
         + table(["Address", Col("Owner of the address", "Owner", show="sub"), PLACE, lead, "Ports tried", "Last"], srcs, "Nothing blocked in this period.")),
        ("Countries", intro("Where the computer is, not who is behind it.", "Attackers usually rent or hijack computers in other countries.")
         + split(table(["Country", lead, "Addresses"], [[E(c), num(n), num(k)] for c, n, k in r["in_countries"]], NO_GEO),
                 bar_chart("Countries it came from", [(E(c), n) for c, n, _ in r["in_countries"]])))) + "</section>"


def view_ads(r):
    tb = [[*dom_cells(r, x["domain"]), num(x["n"]), num(x["c"])] for x in r["top_blocked"]]
    bd = []
    for x in r["blocked_by_dev"]:
        pct = 100 * x["b"] / x["t"] if x["t"] else 0
        bd.append([dev_name(r, x["client"]), num(x["b"]), Cell(f"{pct:.0f}%", round(pct, 3), right=True),
                   dom_inline(r, r["dev_top_blocked"].get(x["client"], []))])
    return trend(r, "ads") + '<section class="card">' + tabs(
        ("By device", intro("Which devices tried to reach advertisers and trackers.", 'The firewall answered "nothing there", so nothing was sent. '
                            "A device with a high share of blocked lookups (smart TVs often are) is mostly phoning home to advertisers.")
         + split(table(["Device", Col("Blocked", show="lead"), "Share of its lookups", Col("Mostly", sort=False)], bd, "Nothing blocked yet."),
                 bar_chart("Devices with the most blocked", [(dev_link(r, x["client"]), x["b"]) for x in r["blocked_by_dev"]], cls="s2"))),
        ("Most blocked", intro("The advertising and tracking names blocked most often.")
         + table(["Tracker / ad domain", BELONGS, Col("Times blocked", show="lead"), "Devices"], tb, "Nothing blocked yet."))) + "</section>"


def view_traffic(r):
    ob = []
    for x in r["out_by_dev"]:
        dests = "<br>".join(f'{net_inline(r, ip)} <span class="muted">{fmt_bytes(b)}</span>' for ip, b in r["out_dest"].get(x["src"], []))
        doms = dom_inline(r, r["top_domains"].get(x["src"], []))
        ob.append([dev_name(r, x["src"]), size(x["b"]), num(x["d"]), dests, doms])
    return trend(r, "traffic") + '<section class="card">' + tabs(
        ("By device", intro("Which devices used the internet the most, sent and received.",
                            "Look for a device that has no reason to be busy, like a camera or printer near the top.")
         + table(["Device", Col("Data", show="lead"), "Internet addresses", Col("Biggest destinations", sort=False), Col("Most looked-up names", sort=False)], ob,
                 "No traffic totals yet. These fill in once an hour.")),
        ("By country", intro("Where the servers are, approximately. Big companies use servers all over the world.")
         + split(table(["Country", Col("Data", show="lead"), "Addresses"], [[E(c), size(n), num(k)] for c, n, k in r["out_countries"]], NO_GEO),
                 bar_chart("Data by country", [(E(c), n) for c, n, _ in r["out_countries"]], fmt_bytes)))) + "</section>"


# ---------------------------------------------------------------- plugins

def problems(r):
    """[(plugin, what is wrong)] for things that need fixing, as plain text."""
    if "problems" in r:
        return r["problems"]
    now, out = r["now"], []
    cs, ts, bk = (r["plug"][k] for k in ("crowdsec", "tailscale", "backup"))
    if cs.get("error"):
        out.append(("CrowdSec", f'could not be read: {cs["error"]}'))
    elif cs.get("ts"):
        live = [b for b in cs["bouncers"] if b["valid"] and cs["ts"] - b["seen"] < plugins.BOUNCER_LATE]
        if not live:
            out.append(("CrowdSec", "its blocker has not checked in, so listed addresses may not be blocked. Restart CrowdSec in OPNsense."))
    if ts.get("error"):
        out.append(("Tailscale", ts["error"] if "not running" in ts["error"] else f'could not be read: {ts["error"]}'))
    elif ts.get("ts"):
        left = ts["me"]["expires"] - now
        if ts["state"] != "Running":
            out.append(("Tailscale", f'is not connected ({ts["state"]}). Sign the firewall in again from OPNsense.'))
        elif ts["me"]["expires"] and left < plugins.KEY_WARN:
            out.append(("Tailscale", "the firewall's sign-in has expired" if left < 0 else f"the firewall's sign-in expires in {max(1, left // 86400)} days. Renew it, or turn off key expiry for it in the Tailscale admin page."))
    if bk.get("error"):
        out.append(("Config backup", f'could not be checked: {bk["error"]}'))
    elif bk.get("ts") and not bk["sha"]:
        out.append(("Config backup", "the repository is empty, so nothing has been backed up yet"))
    r["problems"] = out
    return out


def plugin_lines(r):
    """[(name, tab, a few words, ok or None when not connected)]"""
    wrong = {name for name, _ in problems(r)}
    cs, ts, bk = (r["plug"][k] for k in ("crowdsec", "tailscale", "backup"))
    n, peers, last = r["cs"]["total"]["n"], ts.get("peers") or [], r["backups"][0] if r["backups"] else None
    logged = r["cs"]["ever"]
    lines = [("CrowdSec", "CrowdSec", f"{n:,} blocked" if logged else "running", logged or cs.get("ts")),
             ("Tailscale", "Tailscale", f'{sum(p["online"] for p in peers)} of {len(peers)} devices online', ts.get("ts")),
             ("Config backup", "Config-backup", f'last new one {ago(last["ts"], r["now"])}' if last and last["sha"] != r["backup_first"] else "nothing newer since you connected it", bk.get("ts"))]
    return [(name, tab, "needs attention", False) if name in wrong else (name, tab, words, True) if on else (name, tab, "not connected", None)
            for name, tab, words, on in lines]


def plugin_card(r):
    tag = {True: '<span class="tag">OK</span>', False: '<span class="tag new">Check</span>', None: '<span class="tag off">Off</span>'}
    rows = "".join(f'<div class="line"><div><a href="/?view=plugins&amp;period={r["period"]}#{tab}"><b>{name}</b></a> <span class="muted">{E(words)}</span></div>{tag[ok]}</div>'
                   for name, tab, words, ok in plugin_lines(r))
    return f'<section class="card"><h2>Plugins</h2>{rows}</section>'


def connect(r, name, privilege, state, warning):
    """What to do when a plugin's own data is not available."""
    if state.get("off") == "missing":
        return f'<p class="empty">OPNsense does not have the {name} plugin, or it is an older version.</p>'
    if state.get("off") != "permission":
        return "" if state.get("ts") else f'<p class="empty">Waiting for the first answer from {name}.</p>'
    return (f'<div class="okmsg"><b>Optional: show more from {name}.</b> In OPNsense, open <b>System &rarr; Access &rarr; Groups</b>, edit the report group and add the privilege <b>{privilege}</b>, '
            f'and also <b>System: Deny config write</b>. This page fills in within five minutes.<br><span class="muted">{warning}</span></div>')


def stale_note(r, state):
    return f'<p class="muted note">Last read {ago(state["ts"], r["now"])}.</p>' if state.get("ts") and r["now"] - state["ts"] > 3 * PLUGIN_SECONDS else ""


def tab_crowdsec(r):
    cs, c, now = r["plug"]["crowdsec"], r["cs"], r["now"]
    port = r["cfg"]["plex_port_outside"]
    head = intro("Addresses with a bad reputation, blocked in both directions.",
                 "CrowdSec shares a list of addresses caught attacking others. Most of these would have been blocked anyway, because nothing at home is open to them. "
                 "It matters most for what you do have open, such as Plex.")
    if not c["ever"]:
        head += '<div class="okmsg">No blocks recorded yet. They appear here only if <b>Enable log for rules</b> is ticked in OPNsense under <b>Services &rarr; CrowdSec &rarr; Settings</b>.</div>'
    pairs = [("Blocked coming in", f'{c["total"]["n"]:,} from {c["total"]["s"]:,} addresses'), ("Blocked going out", f'{sum(x["n"] for x in c["out"]):,}'),
             ("Tried your Plex port", f'{sum(x["n"] for x in c["plex"]):,} from {len(c["plex"]):,} addresses' + (f'; {len(c["viewers"])} known viewer' + ("s" if len(c["viewers"]) > 1 else "") if c["viewers"] else "; none are known viewers"))]
    if cs.get("ts"):
        pairs += [("Blocker", "<br>".join(f'{E(b["name"])}: {"checked in " + ago(b["seen"], now) if b["seen"] else "never checked in"}{"" if b["valid"] else ", revoked"}' for b in cs["bouncers"]) or "none")]
    out = head + facts(pairs) + stale_note(r, cs)
    out += "<h4>Stopped going out</h4>" + '<p class="why">A device at home tried to reach a listed address. "Something at home" means the firewall log did not show which one.</p>' + table(
        ["Device", Col("Address", show="sub"), Col("Owner of the address", "Owner"), PLACE, "Ports", Col("Times", show="lead"), "Last"],
        [[Cell(home_dev(r, x["src"]), dev_title(r, x["src"])), *net_cells(r, x["dst"]), E(x["ports"] or ""), num(x["n"]), since_cell(x["last"], now)] for x in c["out"]],
        "No device tried to reach a listed address.")
    out += "<h4>Stopped coming in</h4>" + table(
        ["Address", Col("Owner of the address", "Owner", show="sub"), PLACE, Col("Attempts", show="lead"), "Ports tried", "Last"],
        [[*net_cells(r, x["src"]), num(x["n"]), num(x["p"]), since_cell(x["last"], now)] for x in c["sources"]], "Nothing blocked by CrowdSec in this period.")

    def who(a):
        return net_name(r, a) if is_public(a) else E(a)

    if cs.get("ts"):
        out += "<h4>Attacks on the firewall itself</h4>" + '<p class="why">Found in the firewall\'s own logs. Usually empty, which is good.</p>' + table(
            ["Address", Col("Kind", "Kind", show="sub"), Col("When", show="lead")], [[who(a["who"]), named(a["reason"]), since_cell(a["ts"], now) if a["ts"] else UNKNOWN] for a in cs["alerts"]], "None found.")
        out += "<h4>Banned by your own firewall</h4>" + '<p class="why">Does not include the shared list, which has thousands of addresses.</p>' + table(
            ["Address", Col("Reason", "Reason", show="sub"), "Action", Col("Time left", sort=False, show="lead")], [[who(b["who"]), named(b["reason"]), named(b["action"]), E(b["left"])] for b in cs["bans"]], "No bans right now.")
    return out + connect(r, "CrowdSec", "CrowdSec", cs, "Adds bans, detected attacks and whether the blocker is running. OPNsense has no view-only privilege for CrowdSec: "
                         "this app only reads, but someone who stole its key could lift bans or stop CrowdSec.")


def tab_tailscale(r):
    ts, now = r["plug"]["tailscale"], r["now"]
    head = intro("Your private network for reaching home from anywhere.", "Direct means two devices talk straight to each other, which is fastest. Relayed goes through one of Tailscale's servers, still encrypted. "
                 "Data is what the firewall itself exchanged with that device since Tailscale last started.")
    if not ts.get("ts"):
        return head + connect(r, "Tailscale", "Tailscale", ts, "OPNsense has no view-only privilege for Tailscale: this app only reads the status, but someone who stole its key could read the plugin's "
                              "settings, including a saved sign-in key, or stop Tailscale. Skip this if you would rather not.")
    me = ts["me"]
    out = head + stale_note(r, ts) + facts([
        ("This firewall", f'{E(me["name"])} <span class="muted">{E(me["ip"])}</span>'), ("State", "Connected" if ts["state"] == "Running" else E(ts["state"])), ("Version", E(ts["version"])),
        ("Shares", E(", ".join(me["routes"])) or "no home networks"), ("Exit node", "Yes, devices can send all their internet traffic through home" if me["exit"] else "No"),
        ("Sign-in expires", fmt_date(me["expires"], r["offset"]) if me["expires"] else "Never")])
    if ts["health"]:
        out += '<div class="err">Tailscale says:<ul>' + "".join(f"<li>{E(h)}</li>" for h in ts["health"]) + "</ul></div>"
    rows = []
    for p in sorted(ts["peers"], key=lambda p: (not p["online"], p["name"].lower())):
        path = ("Direct" if p["direct"] else "Relayed") if p["active"] else ""
        rows.append([Cell(f'<b>{E(p["name"])}</b> <span class="muted">{E(p["ip"])}</span>', p["name"]), named(p["os"]), Cell(f'<span class="tag{"" if p["online"] else " off"}">{"Online" if p["online"] else "Offline"}</span>', p["online"] * 1, "Online" if p["online"] else "Offline"),
                     Cell("now", now) if p["online"] else since_cell(p["seen"], now) if p["seen"] else UNKNOWN, Cell(path or '<span class="muted">idle</span>', path), size(p["rx"] + p["tx"]),
                     Cell(fmt_date(p["expires"], r["offset"]) if p["expires"] else "never", p["expires"] or 9999999999)])
    return out + table(["Device", Col("System", "System", show="sub"), Col("Status", "Status", show="lead"), "Last seen", "Connection", "Data", "Sign-in expires"], rows, "No other devices on your Tailscale network.")


def tab_backup(r):
    bk, now, off = r["plug"]["backup"], r["now"], r["offset"]
    head = intro("Copies of your firewall's settings in your own Git repository.", "OPNsense saves every settings change and sends new ones once a night. If you changed nothing, there is nothing new to send, so a quiet week here is normal. "
                 "This app only checks the newest version number. It never downloads the backups, because they contain password hashes and keys.")
    if not r["cfg"]["backup_url"]:
        return head + ('<div class="okmsg"><b>Not connected.</b> In Gitea, open the backup repository, then <b>Settings &rarr; Deploy Keys &rarr; Generate HTTP Token</b>. Leave write access off. '
                       'Enter the repository address and the token in <a href="/setup#backup_url">Settings</a>.</div>')
    if not bk.get("ts"):
        return head + '<p class="empty">Not checked yet.</p>'
    last = r["backups"][0] if r["backups"] else None
    old = lambda b: b["sha"] == r["backup_first"]
    out = head + stale_note(r, bk) + facts([("Repository", E(r["cfg"]["backup_url"])), ("Last checked", ago(bk["ts"], now)),
                                            ("Newest backup", (f"already there on {fmt_time(last['ts'], off)}" if old(last) else f"arrived {ago(last['ts'], now)}") if last else "none")])
    rows = [[Cell(f'{"before " if old(b) else ""}{fmt_time(b["ts"], off)}', b["ts"]), Cell(f'<code>{E(b["sha"][:10])}</code>', b["sha"])] for b in r["backups"]]
    return out + "<h4>Backups seen</h4>" + '<p class="why">Several changes sent together show as one line. Gitea lists each change.</p>' + table(["Arrived", Col("Version", show="lead")], rows, "None yet.")


def fmt_date(ts, offset):
    d = datetime.fromtimestamp(ts, timezone(timedelta(seconds=offset)))
    return f'{d.strftime("%b")} {d.day}, {d.year}'


def view_plugins(r):
    wrong = "".join(f"<li><b>{name}:</b> {E(what)}</li>" for name, what in problems(r))
    return ((f'<div class="err">Needs attention<ul>{wrong}</ul></div>' if wrong else "") + trend(r, "crowdsec")
            + f'<section class="card">{tabs(("CrowdSec", tab_crowdsec(r)), ("Tailscale", tab_tailscale(r)), ("Config backup", tab_backup(r)))}</section>')


def render_report(r, view):
    """One section of the report. An unknown name shows Home."""
    now = r["now"]
    pages = {"home": (view_home, "What happened on your home network"), "devices": (view_devices, "Everything seen on your home network"),
             "plex": (view_plex, "Who reached your Plex server"), "firewall": (view_firewall, "What the internet tried, and was blocked"),
             "ads": (view_ads, "Ads and trackers blocked"), "traffic": (view_traffic, "What is leaving the house"), "plugins": (view_plugins, "Extra protection and tools on the firewall")}
    view = view if view in pages else "home"
    build, sub = pages[view]
    notes = ""
    if STATUS["errors"]:
        items = "".join(f"<li><b>{E(k)}:</b> {E(v)}</li>" for k, v in STATUS["errors"].items())
        notes += (f'<div class="err">Some information could not be read. Sections that use it may be empty.<ul>{items}</ul>'
                  f'"Permission denied" from OPNsense means the report user in OPNsense needs that permission added. <a href="/setup">Settings</a></div>')
    if now - r["first_run"] < r["secs"]:
        notes += f'<p class="muted note">Collecting since {fmt_time(r["first_run"], r["offset"])}. Totals cover only that time.</p>'
    if not netinfo.GEO["month"]:
        notes += f'<div class="err">Owners and locations are not available yet. {geo_note(credit=False)}</div>'
    return frame(r, view, VIEWS[view][0] if view != "home" else "Network Report", f'{sub}, {r["label"]}', notes + build(r))


PLACE = Col("Approximate location", "Country")
OWNER = Col("Owner", "Owner", show="sub")
BELONGS = Col("Belongs to", "Owner")
NO_GEO = "No location information yet."


def geo_note(credit=True):
    source = 'Owner and location: <a href="https://db-ip.com" rel="noreferrer">IP Geolocation by DB-IP</a>'
    g = netinfo.GEO
    if g["month"]:
        s = f'{source}, {E(g["month"])}. Looked up on this Umbrel; your addresses are not sent anywhere. Locations are estimates.'
    elif g["busy"]:
        s = "Downloading the owner and location database (about 60 MB). This happens once a month."
    else:
        s = "No owner and location database yet."
    s += f' Last download failed: {E(g["error"])}' if g["error"] else ""
    return s + (f"<br>Network Report version {VERSION}" if credit else "")


# ---------------------------------------------------------------- detail pages

def facts(pairs):
    return "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in pairs if v) + "</dl>"


def detail_page(r, view, title, sub, body):
    return frame(r, view, title, sub, body, home=False)


def card(title, why, body):
    return f'<section class="card"><h2>{title}</h2><p class="why">{why}</p>{body}</section>'


def render_device(r, ip):
    since, off, now = r["now"] - r["secs"], r["offset"], r["now"]
    d = r["names"].get(ip) or {"name": "", "vendor": "", "mac": "", "first_seen": 0, "last_seen": 0}
    with db() as conn:
        dests = conn.execute("SELECT dst, SUM(bytes) b FROM flows WHERE src=? AND hour>=? GROUP BY dst ORDER BY b DESC", (ip, hour_of(since))).fetchall()
        doms = conn.execute("SELECT domain, SUM(count) n FROM dns_daily WHERE client=? AND day>=? GROUP BY domain ORDER BY n DESC LIMIT ?",
                            (ip, day_of(since, off), MOST_ROWS)).fetchall()
        blocked = conn.execute("SELECT domain, SUM(count) n FROM dns_blocked WHERE client=? AND hour>=? GROUP BY domain ORDER BY n DESC LIMIT ?",
                               (ip, hour_of(since), MOST_ROWS)).fetchall()
        dns = conn.execute("""SELECT dst, SUM(1) n, MAX(ts) last FROM fw WHERE kind='dns_bypass' AND src=? AND ts>? GROUP BY dst ORDER BY n DESC""", (ip, since)).fetchall()
    owners = {}
    for x in dests:
        o = owners.setdefault(owner_name(x["dst"]) or "Unknown owner", [0, 0, set()])
        o[0] += x["b"] or 0
        o[1] += 1
        c = netinfo.ip_info(x["dst"])["country"]
        if c:
            o[2].add(c)
    own = [[f"<b>{E(k)}</b>", size(v[0]), num(v[1]), E(", ".join(sorted(v[2])[:4]))]
           for k, v in sorted(owners.items(), key=lambda kv: -kv[1][0])[:MOST_ROWS]]
    mac = d["mac"]
    body = card("About this device", "The type is a guess based on who made its network chip.", facts([
        ("What it is", E(netinfo.device_kind(d["vendor"], mac)) or "unknown"), ("Manufacturer", E(d["vendor"]) or "unknown"),
        ("Address", E(ip)), ("Hardware address", E(mac) + (" (private: made up by the device, so the maker is hidden)" if mac and netinfo.is_private_mac(mac) else "")),
        ("First seen", fmt_time(d["first_seen"], off) if d["first_seen"] else ""), ("Last seen", ago(d["last_seen"], now) if d["last_seen"] else ""),
        ("Location", "In your home, on your network")]))
    parts = [
        ("Companies", intro("Who owns the internet addresses this device exchanged data with.", "Hosting companies such as Amazon, Google, "
                            "Cloudflare and Akamai carry traffic for thousands of other services.")
         + table(["Owner", Col("Data", show="lead"), "Addresses", "Countries"], own, "No traffic totals for this device yet. These fill in once an hour.")),
        ("Destinations", intro("The addresses it sent the most data to and from.")
         + table(["Address", OWNER, PLACE, Col("Data", show="lead")], [[*net_cells(r, x["dst"]), size(x["b"])] for x in dests[:MOST_ROWS]], "Nothing yet.")),
        ("Lookups", intro("The websites and services it asked for. Lookups that skip your firewall do not show here.")
         + table(["Name", BELONGS, Col("Times", show="lead")], [[*dom_cells(r, x["domain"]), num(x["n"])] for x in doms], "Nothing yet.")),
        ("Blocked", intro("Ads and trackers your ad blocking stopped on this device.")
         + table(["Name", BELONGS, Col("Times", show="lead")], [[*dom_cells(r, x["domain"]), num(x["n"])] for x in blocked], "Nothing blocked in this period."))]
    if dns:
        parts.append(("Outside DNS", intro("This device sometimes asks these servers for names, which skips your ad blocking.")
                      + table(["Address", OWNER, PLACE, Col("Times", show="lead"), "Last"],
                              [[*net_cells(r, x["dst"]), num(x["n"]), since_cell(x["last"], now)] for x in dns], "")))
    body += f'<section class="card"><h2>What it does online</h2>{tabs(*parts)}</section>'
    title = dev_title(r, ip)
    return detail_page(r, "devices", title, f'{E(ip) + ", " if title != ip else ""}{r["label"]}', body)


def render_person(r, user):
    """Everything known about one Plex user. Returns None for a name that has never played anything."""
    now = r["now"]
    with db() as conn:
        ips = conn.execute("SELECT ip, COUNT(*) n, MAX(ts) last, GROUP_CONCAT(DISTINCT player) players FROM plays WHERE user=? GROUP BY ip ORDER BY last DESC", (user,)).fetchall()
        devs = conn.execute("SELECT player, platform, COUNT(*) n, MAX(ts) last, COUNT(DISTINCT ip) a FROM plays WHERE user=? GROUP BY player, platform ORDER BY last DESC", (user,)).fetchall()
    if not ips:
        return None
    seen = {v["src"]: v["last"] for v in r["plex_visitors"]}

    def where(ip):
        if is_public(ip):
            return net_cells(r, ip)
        return [dev_name(r, ip), Cell("", "", "Your home"), Cell("In your home", "In your home", "Your home")]

    body = card("Devices", "Each device they have played something on in the past year.",
                table(["Device", Col("Type", "Type"), "Plays", "Addresses", "Last played"],
                      [[f'<b>{E(x["player"]) or "unknown"}</b>', named(x["platform"]), num(x["n"]), num(x["a"]), since_cell(x["last"], now)] for x in devs], ""))
    body += card("Addresses", "Where they played from in the past year. Phones and some internet providers change address often. "
                 f'"Reached your Plex" is from your firewall, in {r["label"]}.',
                 table(["Address", Col("Internet provider", "Provider", show="sub"), PLACE, "Devices", Col("Plays", show="lead"), "Last played", "Reached your Plex"],
                       [[*where(x["ip"]), short_list((x["players"] or "").split(","), 4), num(x["n"]), since_cell(x["last"], now),
                         since_cell(seen[x["ip"]], now) if x["ip"] in seen else Cell('<span class="muted">-</span>', 0)] for x in ips], ""))
    return detail_page(r, "plex", user, "Plex user, from Tautulli", body)


def render_ip(r, ip):
    since, now = r["now"] - r["secs"], r["now"]
    i = netinfo.ip_info(ip)
    with db() as conn:
        used = conn.execute("SELECT src, SUM(bytes) b FROM flows WHERE dst=? AND hour>=? GROUP BY src ORDER BY b DESC LIMIT ?", (ip, hour_of(since), MOST_ROWS)).fetchall()
        fw = conn.execute("""SELECT kind, dport, proto, COUNT(*) n, MAX(ts) last FROM fw WHERE src=? AND ts>? AND kind IN ('wan_block','wan_pass','plex')
                             GROUP BY kind, dport, proto ORDER BY n DESC LIMIT ?""", (ip, since, MOST_ROWS)).fetchall()
    what = {"wan_block": "Blocked", "wan_pass": "Let in", "plex": "Let in (Plex)"}
    body = card("Who it belongs to", "The company that runs this address. For a person at home, that is their internet provider. "
                "Locations are estimates: often the right country and region, less often the right city.", facts([
                    ("Owner", E(i["owner"]) or "unknown"), ("Approximate location", E(netinfo.place(i)) or "unknown"),
                    ("Name", E(r["rdns"].get(ip) or "")), ("Network number", f'AS{i["asn"]}' if i["asn"] else "")]))
    if r["who"].get(ip):
        body += card("Plex users at this address", "People who played something from here in the past year.",
                     table(["Person", "Devices", "Plays", "Last played"],
                           [[person(r, x["user"]), short_list((x["players"] or "").split(","), 6), num(x["n"]), since_cell(x["last"], now)] for x in r["who"][ip]], ""))
    body += card("Your devices that used it", "Data sent and received.",
                 table(["Device", "Data"], [[dev_name(r, x["src"]), size(x["b"])] for x in used], "None in this period."))
    body += card("What it tried from the internet", "Connections this address started toward your home.",
                 table([Col("Result", "Result"), "Service", "Times", "Last"], [[named(what[x["kind"]]), port_cell(x["dport"], x["proto"]), num(x["n"]), since_cell(x["last"], now)] for x in fw],
                       "None in this period."))
    return detail_page(r, "firewall" if fw and not r["who"].get(ip) else "plex" if r["who"].get(ip) else "traffic", ip, f'{E(i["owner"]) or "Internet address"}, {r["label"]}', body)


def render_domain(r, name):
    """Returns None for a name this network never looked up, so the page cannot be used to look up arbitrary names."""
    since, off = r["now"] - r["secs"], r["offset"]
    with db() as conn:
        if not conn.execute("SELECT 1 FROM dns_daily WHERE domain=? UNION SELECT 1 FROM dns_blocked WHERE domain=?", (name, name)).fetchone():
            return None
        ok = {x["client"]: x["n"] for x in conn.execute("SELECT client, SUM(count) n FROM dns_daily WHERE domain=? AND day>=? GROUP BY client", (name, day_of(since, off)))}
        bl = {x["client"]: x["n"] for x in conn.execute("SELECT client, SUM(count) n FROM dns_blocked WHERE domain=? AND hour>=? GROUP BY client", (name, hour_of(since)))}
    owner, use = netinfo.domain_info(name)
    try:
        ips = sorted({a[4][0] for a in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        ips = []
    servers = [ip for ip in ips if is_public(ip)][:8]
    if servers:
        where = table(["Address", OWNER, PLACE], [net_cells(r, ip) for ip in servers], "")
    elif ips:
        where = '<p class="empty">Blocked by your ad blocking, or a home address, so there is no internet server to show.</p>'
    else:
        where = '<p class="empty">This name has no address right now.</p>'
    body = card("Who it belongs to", "From a built-in list of well-known services.", facts([
        ("Owner", E(owner) or "Not in the built-in list. The server owner below is the best clue."), ("Used for", E(use))]))
    body += card("Where its servers are", "The company here is often a hosting company, not the owner of the name. The nearest server is usually picked, so this can change.", where)
    rows = [[dev_name(r, c), num(ok.get(c, 0)), num(bl.get(c, 0))] for c in sorted(ok.keys() | bl.keys(), key=lambda c: -(ok.get(c, 0) + bl.get(c, 0)))]
    body += card("Your devices that asked for it", "How often each device looked it up.", table(["Device", "Allowed", "Blocked"], rows, "None in this period."))
    return detail_page(r, "ads" if bl else "traffic", name, f'{E(owner) or "Website or service"}, {r["label"]}', body)


# ---------------------------------------------------------------- widgets for the Umbrel home screen

STALE = 900  # seconds without a good reading before a widget says so instead of showing old numbers as current


def widget_trouble(cfg, now):
    """A few words on why there are no current numbers, or an empty string."""
    if not cfg["key"]:
        return "Not set up"
    with db() as conn:
        newest = max(to_int(meta_get(conn, "dns_last_time", 0)), conn.execute("SELECT COALESCE(MAX(ts),0) t FROM fw").fetchone()["t"])
    return "" if now - newest < STALE else "No new data"


def widget_status(r, trouble):
    dt, n = r["dns_tot"], len(look(r)["shown"])
    item = lambda title, text, subtext="": dict(title=title, text=str(text), subtext=subtext)
    if r["cfg"]["tautulli_url"] and r["cfg"]["tautulli_key"]:
        p = len(r["people"])
        plex = item("Plex", p, "viewer" if p == 1 else "viewers")
    else:
        p = len(r["plex_visitors"])
        plex = item("Plex", p, "remote")
    return dict(type="four-stats", refresh="1m", link="/?view=home", items=[
        item("Network", trouble) if trouble else item("Worth a look", n or "All clear", ("item" if n == 1 else "items") if n else ""),
        item("Ads blocked", f'{100 * dt["b"] / dt["t"]:.0f}%' if dt["t"] else "-"),
        item("Data, 24h", fmt_bytes(sum(b or 0 for b in r["dev_bytes"].values()))), plex])


def widget_look(r, trouble):
    """The most serious kinds first, in the order the report uses, one row per kind when there are several."""
    icons = {"viewer": "\U0001F3AC", "bad": "\U0001F6D1", "in": "\U0001F6A8", "out": "\u26A0\uFE0F", "new": "\U0001F195", "dns": "\U0001F440"}
    found = {}
    for item, _ in look(r)["shown"]:
        kind, *a = item.split("|")
        found.setdefault(kind, []).append(a)
    by_mac = {d["mac"]: ip for ip, d in r["names"].items()}

    def words(kind, xs):
        if kind == "viewer":
            return "Plex viewer blocked" if len(xs) == 1 else f"{len(xs)} Plex viewers blocked"
        if kind == "bad" and xs[0][0] == "-" and len(xs) == 1:
            return "Bad address blocked"
        if kind == "in":
            return f"Let in on port {xs[0][2]}" if len(xs) == 1 else f"{len(xs)} let in from the internet"
        homes = list(dict.fromkeys(dev_title(r, by_mac.get(":".join(a), "") or a[0]) if kind == "new" else dev_title(r, a[0]) for a in xs))
        if len(homes) == 1:
            return homes[0] + {"bad": ": bad address", "out": ": risky port", "new": ": new", "dns": ": skips ad blocking"}[kind]
        return f'{len(homes)} {dict(bad="tried bad addresses", out="risky devices", new="new devices", dns="skip ad blocking")[kind]}'

    rows = [dict(emoji=icons[k], text=words(k, found[k])) for k in ("viewer", "in", "bad", "out", "new", "dns") if k in found]
    if trouble:
        rows.insert(0, dict(emoji="\U0001F50C", text=trouble))
    n = sum(map(len, found.values()))
    return dict(type="list-emoji", refresh="1m", link="/?view=home#look", count=str(n), items=rows[:3] or [dict(emoji="\u2705", text="All clear")])


WIDGETS = {"/widgets/status": widget_status, "/widgets/look": widget_look}


def render_setup(cfg, msg="", ok=False):
    def field(k, label, typ="text", hint=""):
        val = "" if typ == "password" else cfg.get(k, "")
        ph = "(saved; leave blank to keep)" if typ == "password" and cfg.get(k) else ""
        return f'<label for="{k}">{label}</label><input id="{k}" name="{k}" type="{typ}" value="{E(str(val))}" placeholder="{ph}" autocomplete="off">' \
               + (f'<div class="muted">{hint}</div>' if hint else "")
    fp = f'<p class="muted">Pinned OPNsense certificate fingerprint (SHA-256): {E(cfg["fingerprint"])}</p>' if cfg.get("fingerprint") else ""
    note = f'<div class="{"okmsg" if ok else "err"}">{E(msg)}</div>' if msg else ""
    body = f"""<a class="back" href="/">&larr; Back to report</a><h1>Network Report settings <span class="ver">v{VERSION}</span></h1>
<p class="sub">Connect to OPNsense with a <b>read-only</b> API key. The key is kept only on this Umbrel.</p>{note}
<form method="post" action="/setup" class="card">
{field("url", "OPNsense address", hint="Usually https://192.168.1.1")}
{field("key", "API key")}
{field("secret", "API secret", "password")}
{field("plex_ip", "Plex server address", hint="The Plex server's address on your network")}
{field("plex_port_outside", "Plex outside port", hint="The port you set in Plex → Remote Access")}
{field("wan_if", "WAN interface name", hint="For example em0. See Interfaces, Assignments in OPNsense")}
{field("lan_if", "LAN interface name", hint="For example igc0. See Interfaces, Assignments in OPNsense")}
{field("tautulli_url", "Tautulli address (optional)", hint="Shows who is behind each Plex address. For example http://192.168.1.10:8181. Clear it to disconnect")}
{field("tautulli_key", "Tautulli API key", "password", "In Tautulli: Settings, Web Interface, API key. Tautulli has no read-only keys, so keep this one private. This app only reads the play history, and does not store what was watched")}
{field("backup_url", "Config backup repository (optional)", hint="Where OPNsense's Git backup goes. For example http://192.168.1.10:8085/me/opnsense.git. Clear it to disconnect")}
{field("backup_token", "Config backup token", "password", "In Gitea: the repository's Settings, Deploy Keys, Generate HTTP Token, without write access. This app only checks the newest version number and never downloads the backups")}
<label for="names">Device names</label>
<textarea id="names" name="names" spellcheck="false" placeholder="192.168.1.20 Office printer">{E(cfg.get("names", ""))}</textarea>
<div class="muted">One per line: the address, a space, then the name you want to see. A hardware address, like a0:b1:c2:d3:e4:f5, keeps working when the device gets a different network address.</div>
<button type="submit">Save and test</button></form>{fp}"""
    return page("Network Report settings", body)


# ---------------------------------------------------------------- web server

class Handler(BaseHTTPRequestHandler):
    server_version = "NetReport"

    def log_message(self, fmt, *args):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'self'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query)
        cfg = load_config()
        if u.path == "/health":
            return self.send(200, "ok", "text/plain")
        if u.path == "/live.js":
            with open(LIVE_JS, encoding="utf-8") as f:
                return self.send(200, f.read(), "text/javascript; charset=utf-8")
        if u.path in WIDGETS:
            try:
                data = WIDGETS[u.path](build_report("24h"), widget_trouble(cfg, int(time.time())))
                return self.send(200, json.dumps(data), "application/json")
            except Exception:
                traceback.print_exc()
                return self.send(500, "{}", "application/json")
        if u.path == "/setup" or (u.path == "/" and not cfg["key"]):
            mac = qs.get("add", [""])[0].strip().lower()
            if MAC.fullmatch(mac) and mac not in parse_names(cfg["names"])[0]:
                cfg["names"] = (cfg["names"].rstrip() + "\n" + mac + " ").lstrip()
                return self.send(200, render_setup(cfg, f"Type a name at the end of the last line under Device names, after {mac}, then click Save and test.", ok=True))
            return self.send(200, render_setup(cfg))
        if u.path in ("/", "/device", "/ip", "/domain", "/person") and cfg["key"]:
            try:
                arg = lambda k: qs.get(k, [""])[0].strip()
                r = build_report(arg("period"))
                if u.path == "/":
                    return self.send(200, render_report(r, arg("view")))
                if u.path in ("/domain", "/person"):
                    body = render_domain(r, arg("name").lower()) if u.path == "/domain" else render_person(r, arg("name"))
                    if body:
                        return self.send(200, body)
                else:
                    try:
                        ip = str(ipaddress.ip_address(arg("ip" if u.path == "/device" else "addr")))
                        return self.send(200, (render_device if u.path == "/device" else render_ip)(r, ip))
                    except ValueError:
                        pass
            except Exception as e:
                traceback.print_exc()
                return self.send(500, page("Error", f"<h1>Something went wrong</h1><p>{E(str(e))}</p>"))
        self.send(404, page("Not found", "<h1>Not found</h1>"))

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path not in ("/setup", "/clear", "/restore"):
            return self.send(404, "")
        length = min(int(self.headers.get("Content-Length") or 0), 60000)
        fields = urllib.parse.parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if path != "/setup":
            return self.clear(path, fields)
        form = {k: v[0].strip() for k, v in fields.items()}
        cfg = load_config()
        new = dict(cfg)
        for k in ("url", "key", "plex_ip", "plex_port_outside", "wan_if", "lan_if"):
            if form.get(k):
                new[k] = form[k]
        if form.get("secret"):
            new["secret"] = form["secret"]
        if "names" in form:
            new["names"] = form["names"].replace("\r\n", "\n")[:20000]
            bad = parse_names(new["names"])[1]
            if bad:
                return self.send(200, render_setup(new, "These device name lines need an address, a space, then a name: " + "; ".join(bad[:5])))
        if "tautulli_url" in form:
            new["tautulli_url"] = form["tautulli_url"].rstrip("/")
            if new["tautulli_url"] != cfg["tautulli_url"]:
                new["tautulli_key"] = ""  # never send a saved key to a different address
            if form.get("tautulli_key"):
                new["tautulli_key"] = form["tautulli_key"]
            if not new["tautulli_url"]:
                new["tautulli_key"] = ""
        if "backup_url" in form:
            new["backup_url"] = form["backup_url"].rstrip("/")
            if new["backup_url"] != cfg["backup_url"]:
                new["backup_token"] = ""  # never send a saved token to a different address
            if form.get("backup_token"):
                new["backup_token"] = form["backup_token"]
            if not new["backup_url"]:
                new["backup_token"] = ""
        new["url"] = new["url"].rstrip("/")
        if not new["url"].startswith("https://"):
            return self.send(200, render_setup(new, "The OPNsense address must start with https://"))
        try:
            if new["url"] != cfg.get("url") or not cfg.get("fingerprint"):
                new["fingerprint"] = cert_fingerprint(new["url"])
            api_get(new, "/api/diagnostics/interface/get_arp", timeout=15)
        except ApiError as e:
            return self.send(200, render_setup(new, f"OPNsense answered, but: {e}. Check the key, secret and the user's permissions."))
        except (OSError, ssl.SSLError) as e:
            return self.send(200, render_setup(new, f"Could not reach OPNsense at {new['url']}: {e}"))
        if new["tautulli_url"]:
            if not new["tautulli_key"]:
                return self.send(200, render_setup(new, "Enter the Tautulli API key too, or clear the Tautulli address."))
            try:
                tautulli_history(new, datetime.now(timezone.utc).strftime("%Y-%m-%d"), 1, timeout=15)
            except (ApiError, OSError) as e:
                new["tautulli_key"] = cfg["tautulli_key"] if new["tautulli_url"] == cfg["tautulli_url"] else ""
                return self.send(200, render_setup(new, f"Nothing was saved. Could not read from Tautulli: {e}"))
        if new["backup_url"]:
            if not new["backup_token"]:
                return self.send(200, render_setup(new, "Enter the config backup token too, or clear the repository address."))
            try:
                plugins.newest_backup(new["backup_url"], new["backup_token"])
            except (plugins.PluginError, OSError, ValueError) as e:
                new["backup_token"] = cfg["backup_token"] if new["backup_url"] == cfg["backup_url"] else ""
                return self.send(200, render_setup(new, f"Nothing was saved. Could not check the config backup: {e}"))
        save_config(new)
        with db() as conn:
            meta_set(conn, "plugins_at", 0)
            if new["backup_url"] != cfg["backup_url"]:
                conn.execute("DELETE FROM backups")
                meta_set(conn, "plugin_backup", "{}")
            if new["tautulli_url"] != cfg["tautulli_url"]:
                conn.execute("DELETE FROM plays")
                meta_set(conn, "plays_at", 0)
            if not meta_get(conn, "first_run"):
                meta_set(conn, "first_run", int(time.time()))
        threading.Thread(target=collect_once, daemon=True).start()
        self.send(303, "", extra={"Location": "/"})

    def clear(self, path, fields):
        """Hide "Worth a look" items, or put them back. Only the marks change; the history stays."""
        now = int(time.time())
        found = [m.groups() for m in map(ITEM.fullmatch, fields.get("item", [])) if m]
        with db() as conn:
            for seen, item in found:
                if path == "/clear":
                    conn.execute("""INSERT INTO cleared(item, seen, ts) VALUES (?,?,?)
                                    ON CONFLICT(item) DO UPDATE SET seen=MAX(seen, excluded.seen), ts=excluded.ts""", (item, int(seen), now))
                else:
                    conn.execute("DELETE FROM cleared WHERE item=?", (item,))
        period = fields.get("period", [""])[0]
        self.send(303, "", extra={"Location": f"/?period={period if period in PERIODS else '24h'}#look"})


def main():
    init_db()
    with db() as conn:
        if load_config()["key"] and not meta_get(conn, "first_run"):
            meta_set(conn, "first_run", int(time.time()))
    threading.Thread(target=collector_loop, daemon=True).start()
    netinfo.start(GEO_DIR)
    print(f"Network Report listening on :{LISTEN_PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
