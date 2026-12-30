"""What Network Report shows about OPNsense plugins: CrowdSec, Tailscale and the Git config backup.

Only turns answers into small dictionaries. Everything here reads; nothing sends a change.
"""

import http.client
import ipaddress
import re
import socket
import urllib.parse
from base64 import b64encode
from datetime import datetime, timezone

KEY_WARN = 14 * 86400  # warn this long before the router's Tailscale key expires
BOUNCER_LATE = 900  # CrowdSec's blocker asks for news every few seconds, so this long without is a problem


class PluginError(Exception):
    pass


def when(s):
    """Seconds since 1970 from a time like 2026-12-30T10:00:00.123456789Z. 0 if there is none (Go writes year 1)."""
    m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)? ?(Z|[+-]\d\d:?\d\d)?", str(s or ""))
    if not m or m[1] < "1971":
        return 0
    zone = "+00:00" if m[3] in (None, "Z") else m[3] if ":" in m[3] else m[3][:3] + ":" + m[3][3:]
    try:
        return int(datetime.fromisoformat(f"{m[1]}T{m[2]}{zone}").astimezone(timezone.utc).timestamp())
    except (ValueError, OverflowError):
        return 0


def text(v, most=120):
    return str(v if v is not None else "")[:most]


def rows(answer):
    """The plugin answers {"message": ...} both for an empty list and for a failure, so that counts as empty."""
    found = answer.get("rows") if isinstance(answer, dict) else None
    return [x for x in found if isinstance(x, dict)] if isinstance(found, list) else []


def address(v):
    """'Ip:1.2.3.4' -> '1.2.3.4'. Ranges, countries and the like stay as they are."""
    v = text(v)
    return v[3:] if v.lower().startswith("ip:") else v


def crowdsec(get):
    bouncers = rows(get("/api/crowdsec/bouncers/search"))
    alerts = [x for x in rows(get("/api/crowdsec/alerts/search")) if not text(x.get("reason")).startswith("update :")]
    bans = rows(get("/api/crowdsec/decisions/search"))
    return dict(
        bouncers=[dict(name=text(b.get("name")), valid=bool(b.get("valid")), seen=when(b.get("last_seen")), version=text(b.get("version"), 60)) for b in bouncers[:20]],
        alerts=sorted((dict(who=address(a.get("value")), reason=text(a.get("reason")), ts=when(a.get("created"))) for a in alerts), key=lambda a: -a["ts"])[:200],
        bans=[dict(who=address(d.get("scope_value")), reason=text(d.get("reason")), action=text(d.get("action"), 30), left=text(d.get("expiration"), 30),
                   source=text(d.get("source"), 40)) for d in bans[:200]])


def tailscale(get):
    s = get("/api/tailscale/status/status")
    if not isinstance(s, dict) or s.get("error") or not s.get("BackendState"):
        raise PluginError("Tailscale is not running on the firewall")

    def node(n):
        if not isinstance(n, dict):
            n = {}
        dns = text(n.get("DNSName")).split(".")[0]
        ips = n.get("TailscaleIPs") if isinstance(n.get("TailscaleIPs"), list) else []
        return dict(name=dns or text(n.get("HostName")), os=text(n.get("OS"), 30), ip=text(ips[0], 50) if ips else "", online=bool(n.get("Online")),
                    seen=when(n.get("LastSeen")), rx=int(n.get("RxBytes") or 0), tx=int(n.get("TxBytes") or 0), direct=bool(n.get("CurAddr")),
                    relay=text(n.get("Relay"), 20), active=bool(n.get("Active")), exit=bool(n.get("ExitNodeOption")), expires=when(n.get("KeyExpiry")),
                    routes=[text(x, 50) for x in n.get("PrimaryRoutes") or []][:10])

    peers = s.get("Peer")
    return dict(state=text(s["BackendState"], 30), version=text(s.get("Version"), 40).split("-")[0], me=node(s.get("Self")),
                health=[text(h, 300) for h in s.get("Health") or []][:5],
                peers=[node(p) for p in (peers.values() if isinstance(peers, dict) else [])][:200])


def check_repo(url):
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or len(u.path.strip("/").split("/")) < 2:
        raise PluginError("the address must look like http://192.168.1.10:8085/me/opnsense.git, without a name or password in it")
    return u


def newest_backup(url, token, timeout=15):
    """The id of the newest commit in the backup repository, or an empty string if it has none.

    This asks only for the list of branches, the first step of a git fetch. The backups themselves, which hold
    password hashes and keys, are never downloaded. Redirects are not followed.
    """
    u = check_repo(url)
    host = socket.gethostbyname(u.hostname)
    if u.scheme == "http" and ipaddress.ip_address(host).is_global:
        raise PluginError("the address must be on your home network, or start with https://")
    if u.scheme == "https":
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, u.port or 80, timeout=timeout)
    path = u.path.rstrip("/")
    path += "" if path.endswith(".git") else ".git"
    try:
        conn.request("GET", path + "/info/refs?service=git-upload-pack",
                     headers={"Host": u.netloc, "Authorization": "Basic " + b64encode(f"git:{token}".encode()).decode()})
        resp = conn.getresponse()
        body = resp.read(1000000)
        if resp.status in (401, 403):
            raise PluginError("it did not accept the token")
        if resp.status == 404:
            raise PluginError("there is no such repository, or the token does not belong to it")
        if resp.status != 200 or b"service=git-upload-pack" not in body[:60]:
            raise PluginError(f"the answer did not look like a git server (HTTP {resp.status})")
    except http.client.HTTPException:
        raise PluginError("the answer did not look like a git server")
    finally:
        conn.close()
    # Each line starts with its length as four hex digits, directly before the id
    refs = {name.decode("ascii", "ignore"): sha.decode() for sha, name in re.findall(rb"[0-9a-f]{4}([0-9a-f]{64}|[0-9a-f]{40}) (HEAD|refs/heads/[^\0\n]+)", body)}
    return refs.get("refs/heads/master") or refs.get("HEAD") or next(iter(refs.values()), "")
