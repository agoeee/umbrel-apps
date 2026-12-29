"""Homelab Widgets: checks the other apps on this Umbrel once a minute and turns the result into two home screen widgets.
Read-only: it only ever sends GET requests to the apps. Standard library only."""
import html
import http.client
import json
import os
import threading
import time
import traceback
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.1.0"  # keep the same as version in umbrel-app.yml
CONFIG_PATH = os.path.join(os.environ.get("DATA_DIR", "/data/state"), "config.json")
LISTEN_PORT = int(os.environ.get("PORT", "8080"))
POLL_SECONDS = 60
STALE = 300  # seconds without a finished check before the widgets say so
E = html.escape

# name -> (host and port inside Umbrel's own app network, an address that answers without a login)
APPS = {
    "Frigate": ("frigate_web_1:5000", "/api/version"),
    "Immich": ("immich_server_1:2283", "/api/server/ping"),
    "MeshDeck": ("agoeee-meshdeck_web_1:8080", "/api/v1/info"),
    "Network Report": ("homelab-netreport_web_1:8080", "/health"),
    "Ollama": ("ollama_ollama_1:11434", "/"),
    "Open WebUI": ("open-webui_web_1:8080", "/health"),
    "Seerr": ("jellyseerr_server_1:5055", "/api/v1/status"),
    "Sure": ("sure_web_1:3000", "/up"),
    "Tailscale": (os.environ.get("GATEWAY_IP", "") + ":18240", "/"),
}
KEYS = {"Seerr": ("X-Api-Key", "Shows requests waiting for approval. In Seerr: Settings, General, API Key."),
        "Immich": ("x-api-key", "Shows how many photos and videos you have. In Immich, as an administrator: Account Settings, API Keys, New API Key. "
                                "Give it only the server.statistics permission.")}

STATE = {"at": 0, "up": {}, "facts": {}, "notes": {}, "problems": [], "seen": {}}
WAKE = threading.Event()


def load_config():
    cfg = {"watch": list(APPS), "keys": {}}
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    return cfg


def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CONFIG_PATH)


class Refused(Exception):
    """The app answered, but not with what was asked for."""


def get(app, path, headers=None):
    """(status, body) from one of the apps. Redirects are not followed, so a key never goes anywhere else."""
    conn = http.client.HTTPConnection(APPS[app][0], timeout=8)
    try:
        conn.request("GET", path, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read(20_000_000)
    finally:
        conn.close()


def get_json(app, path, cfg=None):
    status, body = get(app, path, {KEYS[app][0]: cfg["keys"][app]} if cfg else None)
    if status in (401, 403):
        raise Refused("The API key was not accepted, or it lacks the permission." if cfg else "The app asked for a login.")
    if status != 200:
        raise Refused(f"Unexpected answer ({status}).")
    try:
        return json.loads(body)
    except ValueError:
        raise Refused("The answer could not be read.") from None


# ---------------------------------------------------------------- what each app can tell. Each returns (facts, [(order, emoji, text)])

def count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def frigate(cfg):
    stats, config = get_json("Frigate", "/api/stats"), get_json("Frigate", "/api/config")
    on = {k: c for k, c in (config.get("cameras") or {}).items() if c.get("enabled", True)}
    live = stats.get("cameras") or {}
    off = [k for k in on if ((live.get(k) or {}).get("camera_fps") or 0) < 0.1]
    day = get_json("Frigate", "/api/review/summary").get("last24Hours") or {}
    title = lambda k: on[k].get("friendly_name") or k.replace("_", " ").capitalize()
    return dict(cameras=len(on), offline=len(off), alerts=day.get("total_alert") or 0), [(2, "\U0001F4F7", f"{title(k)} camera is offline") for k in off]


def meshdeck(cfg):
    devices = [d for d in get_json("MeshDeck", "/api/v1/devices") or [] if d.get("enabled")]
    todo = []
    for d in devices:
        name = d.get("name") or (d.get("node") or {}).get("long_name") or "Mesh node"
        battery = (d.get("stats") or {}).get("battery")
        if not d.get("connected"):
            todo.append((3, "\U0001F4E1", f"{name} is disconnected"))
        elif battery is not None and 0 < battery <= 20:
            todo.append((3, "\U0001FAAB", f"{name} battery at {battery:.0f}%"))
    unread = sum(d.get("unread") or 0 for d in devices)
    if unread:
        todo.append((6, "\U0001F4AC", count(unread, "unread mesh message")))
    return dict(nodes=len(devices), unread=unread, online=max((d.get("online") or 0 for d in devices), default=0)), todo


def seerr(cfg):
    n = get_json("Seerr", "/api/v1/request/count", cfg).get("pending") or 0
    return dict(pending=n), [(5, "\U0001F3AC", f'{count(n, "request")} to approve')] if n else []


def immich(cfg):
    s = get_json("Immich", "/api/server/statistics", cfg)
    return dict(items=(s.get("photos") or 0) + (s.get("videos") or 0)), []


def network_report(cfg):
    # The same rows as its own widget. Its less serious ones go to the end of the list.
    order = {"\U0001F6A8": 1, "\u26A0\uFE0F": 1, "\U0001F50C": 1, "\U0001F195": 4, "\U0001F440": 7}
    found = get_json("Network Report", "/widgets/look").get("items") or []
    return {}, [(order[x["emoji"]], x["emoji"], ("Network: " if x["emoji"] == "\U0001F50C" else "") + x["text"]) for x in found if x.get("emoji") in order]


ASK = {"Frigate": frigate, "MeshDeck": meshdeck, "Seerr": seerr, "Immich": immich, "Network Report": network_report}


def check(app, cfg):
    """(is it up, facts, things to do, note for the page)"""
    try:
        up = get(app, APPS[app][1])[0] < 500
    except (OSError, http.client.HTTPException):
        up = False
    if not up:
        return False, {}, [(0, "\U0001F534", f"{app} is not responding")], ""
    if app not in ASK or (app in KEYS and not cfg["keys"].get(app)):
        return True, {}, [], ""
    try:
        return (True, *ASK[app](cfg), "")
    except Refused as e:
        return True, {}, [], str(e)
    except (OSError, http.client.HTTPException):
        return True, {}, [], "It answered too slowly this time."
    except Exception as e:  # an app changed its format; keep the rest working
        traceback.print_exc()
        return True, {}, [], f"Its answer was not understood ({type(e).__name__})."


def check_all():
    cfg = load_config()
    apps = [a for a in APPS if a in cfg["watch"]]
    with ThreadPoolExecutor(max_workers=max(1, len(apps))) as pool:
        got = dict(zip(apps, pool.map(lambda a: check(a, cfg), apps)))
    # Something offline must be seen twice in a row, so a quick restart or an app update does not raise an alarm.
    seen, problems = {}, []
    for app, (_, _, todo, _) in got.items():
        for order, emoji, text in todo:
            seen[text] = STATE["seen"].get(text, 0) + 1
            if seen[text] > 1 or order not in (0, 2, 3):
                problems.append((order, emoji, text))
    problems.sort(key=lambda p: p[0])
    STATE.update(up={a: g[0] for a, g in got.items()}, facts={a: g[1] for a, g in got.items()}, notes={a: g[3] for a, g in got.items()},
                 problems=problems, seen=seen, at=int(time.time()))


def loop():
    while True:
        WAKE.clear()
        try:
            check_all()
        except Exception:
            traceback.print_exc()
        WAKE.wait(POLL_SECONDS)


# ---------------------------------------------------------------- widgets

def trouble():
    return "Starting up" if not STATE["at"] else "Checks have stopped" if time.time() - STATE["at"] > STALE else ""


def attention():
    rows, wrong = [dict(emoji=e, text=t) for _, e, t in STATE["problems"]], trouble()
    if wrong:
        return dict(type="list-emoji", refresh="1m", link="", count="-", items=[dict(emoji="\u23F3", text=wrong)])
    up = sum(STATE["up"].values())
    # When nothing or little is wrong, the last row says the apps are fine.
    items = rows[:3]
    if STATE["up"] and up == len(STATE["up"]) and len(items) < 3:
        items.append(dict(emoji="\u2705", text=f"All {up} apps running" if up > 1 else "App running"))
    return dict(type="list-emoji", refresh="1m", link="", count=str(len(rows)), items=items or [dict(emoji="\u23F3", text="Checking again") if STATE["up"] else dict(emoji="\U0001F527", text="Choose apps to watch")])


def short(n):
    return f"{n:,}" if n < 10000 else f"{n / 1000:.1f}K" if n < 1000000 else f"{n / 1000000:.1f}M"


def glance():
    f, up, wrong = STATE["facts"], STATE["up"], trouble()
    item = lambda title, text, subtext="": dict(title=title, text=str(text), subtext=subtext)
    if wrong:
        return dict(type="four-stats", refresh="1m", link="", items=[item("Homelab", wrong)] + [item("", "-")] * 3)
    items = []
    x = f.get("Frigate")
    if x:
        items.append(item("Cameras", x["offline"], "offline") if x["offline"] else item("Cameras, 24h", short(x["alerts"]), "alert" if x["alerts"] == 1 else "alerts"))
    x = f.get("MeshDeck")
    if x:
        items.append(item("Mesh", short(x["unread"]), "unread") if x["unread"] else item("Mesh", x["online"], "online"))
    if f.get("Seerr"):
        items.append(item("Requests", f["Seerr"]["pending"], "waiting"))
    if f.get("Immich"):
        items.append(item("Photos", short(f["Immich"]["items"])))
    items.append(item("Apps running", f"{sum(up.values())}/{len(up)}"))
    items.append(item("To check", len(STATE["problems"]) or "Nothing"))
    items += [item("", "")] * (4 - len(items))
    return dict(type="four-stats", refresh="1m", link="", items=items[:4])


# ---------------------------------------------------------------- the app's own page

CSS = """
:root{--bg:#f3f5f8;--card:#fff;--ink:#17202c;--muted:#5d6877;--line:#e2e6ec;--accent:#157a7c;--ok:#1f8a4c;--bad:#c0392b;--warn:#9a5200}
@media (prefers-color-scheme:dark){:root{--bg:#0e1218;--card:#171d26;--ink:#e8ebf0;--muted:#96a3b4;--line:#27303c;--accent:#4cc4b8;--ok:#4cc47f;--bad:#ff8272;--warn:#f0a34a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:680px;margin:0 auto;padding:24px 16px 48px}h1{font-size:25px;line-height:1.2;margin:0}h2{font-size:18px;margin:0 0 8px}.sub,.muted{color:var(--muted)}.sub{margin:4px 0 18px}.muted{font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin:0 0 16px}
.row{display:flex;gap:10px;align-items:baseline;padding:9px 0;border-top:1px solid var(--line)}.row:first-of-type{border:0}.row>span:last-child{margin-left:auto;text-align:right}
.up{color:var(--ok)}.down{color:var(--bad);font-weight:600}.note{color:var(--warn);font-size:14px}
label.pick{display:flex;gap:10px;align-items:center;padding:7px 0}label.pick input{width:20px;height:20px;accent-color:var(--accent)}
label.key{display:block;font-weight:600;margin:16px 0 4px}input[type=password]{width:100%;height:44px;padding:0 12px;border:1px solid var(--line);border-radius:9px;background:var(--bg);color:var(--ink);font:inherit}
button{margin-top:18px;height:44px;padding:0 20px;border:0;border-radius:10px;background:var(--accent);color:var(--card);font:inherit;font-weight:600;cursor:pointer}
.said{border-left:4px solid var(--ok);padding:8px 12px;margin:0 0 16px;background:var(--card);border-radius:6px}
"""


def render(said=""):
    cfg, wrong = load_config(), trouble()
    todo = "".join(f'<div class="row"><span>{e}</span><div>{E(t)}</div></div>' for _, e, t in STATE["problems"]) or '<p class="muted">Nothing needs your attention.</p>'
    apps = ""
    for a in APPS:
        if a in STATE["up"]:
            note = STATE["notes"].get(a)
            apps += (f'<div class="row"><div>{E(a)}{f"<div class=note>{E(note)}</div>" if note else ""}</div>'
                     + ('<span class="up">Running</span>' if STATE["up"][a] else '<span class="down">Not responding</span>') + "</div>")
    picks = "".join(f'<label class="pick"><input type="checkbox" name="watch" value="{E(a)}"{" checked" if a in cfg["watch"] else ""}>{E(a)}</label>' for a in APPS)
    keys = "".join(f'<label class="key" for="k-{a}">{a} API key (optional)</label><input id="k-{a}" type="password" name="key-{a}" autocomplete="off" '
                   f'placeholder="{"Saved. Leave blank to keep it" if cfg["keys"].get(a) else ""}"><div class="muted">{E(hint)}</div>'
                   + (f'<label class="pick"><input type="checkbox" name="forget" value="{a}">Remove the saved key</label>' if cfg["keys"].get(a) else "") for a, (_, hint) in KEYS.items())
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Homelab Widgets</title><style>{CSS}</style></head><body><main><h1>Homelab Widgets</h1><p class="sub">{E(wrong) + "." if wrong else "Checked every minute. Read-only."} Version {VERSION}</p>
{f'<div class="said" role="status">{E(said)}</div>' if said else ""}
<section class="card"><h2>Needs attention</h2>{todo}</section><section class="card"><h2>Your apps</h2>{apps or '<p class="muted">Choose apps to watch below.</p>'}</section>
<section class="card"><h2>Settings</h2><form method="post" action="/save"><p class="muted">Which apps to watch. Untick one that you do not have, or it shows as not responding.</p>{picks}{keys}
<button type="submit">Save</button></form></section>
<p class="muted">To see the widgets, edit the widgets on your Umbrel home screen and add Attention or Glance.</p></main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "HomelabWidgets"

    def log_message(self, fmt, *args):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode()
        self.send_response(code)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(data)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
                     "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'self'", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path)
        if path.path in ("/widgets/attention", "/widgets/glance"):
            return self.send(200, json.dumps(attention() if path.path.endswith("attention") else glance()), "application/json")
        if path.path == "/":
            return self.send(200, render("Saved. The next check is running now; reload in a few seconds." if path.query == "saved" else ""))
        self.send(404, "Not found", "text/plain")

    def do_POST(self):
        # Browsers say where a form came from. Refuse one sent by another website.
        if self.path != "/save" or self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return self.send(403, "Not allowed", "text/plain")
        fields = urllib.parse.parse_qs(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 20000)).decode())
        cfg = load_config()
        cfg["watch"] = [a for a in APPS if a in fields.get("watch", [])]
        for a in KEYS:
            new = fields.get(f"key-{a}", [""])[0].strip()
            if new and new.isascii() and new.isprintable():
                cfg["keys"][a] = new[:500]
            elif a in fields.get("forget", []):
                cfg["keys"].pop(a, None)
        save_config(cfg)
        WAKE.set()
        self.send(303, "", extra={"Location": "/?saved"})


if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    print(f"Homelab Widgets listening on :{LISTEN_PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()
