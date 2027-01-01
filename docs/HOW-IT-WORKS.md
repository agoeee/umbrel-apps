# How the apps work

Both apps are plain Python with nothing but the standard library. There is no image to build: they run on the official `python` Alpine image, and the code is copied into the app's data folder.

## From this repo to a running app

1. Umbrel downloads the app's folder from this repo, including `hooks/`.
2. Before every start, Umbrel runs `hooks/pre-start`, which copies the code from `hooks/` to `data/app`.
3. The container mounts `data` as `/data` and runs the copy.

The code is in `hooks/` because Umbrel refreshes that folder on every update, while `data/` is left alone. Settings and history are in `data/state`, so they survive updates.

Both containers run as user 1000, not as root. The image is fixed to one exact version by its digest.

## Network Report

| File | What it does |
| --- | --- |
| `netreport.py` | Collecting, the database, all pages, the widgets and the web server |
| `netinfo.py` | Who owns an address, domain or device. Answered on the Umbrel itself |
| `plugins.py` | Turns answers about CrowdSec, Tailscale and config backups into small summaries |
| `live.js` | Refreshes an open page every minute, and adds sorting, search and filters to tables |

### Collecting

`collector_loop` runs `collect_once` every 60 seconds:

| What | From | How often |
| --- | --- | --- |
| Firewall log | OPNsense live log | Every minute |
| DNS lookups | Unbound overview | Every minute |
| Who is connected | ARP table | Every minute; names and leases every 10 minutes |
| Traffic totals | Network Insight | Once an hour, for the hour before |
| Plex plays | Tautulli | Every 5 minutes |
| CrowdSec, Tailscale, config backup | OPNsense plugins, Git server | Every 5 minutes |
| Names of internet addresses | DNS | 60 addresses every 15 minutes |

A source that fails does not stop the others. The reason goes into `STATUS["errors"]` and is shown on the page, usually with the OPNsense permission that is missing.

Only useful firewall lines are stored. `classify_fw` gives each one a kind: `wan_block`, `wan_pass`, `plex`, `dns_bypass`, `lan_risky` or `cs_out` (stopped by CrowdSec on the way out).

### The database

`netreport.sqlite`. Everything is kept for 60 days (`KEEP_DAYS`), except plays, which are kept for a year.

| Table | Contents |
| --- | --- |
| `fw` | Firewall events |
| `dns_blocked`, `dns_client`, `dns_daily` | Blocked names by hour, totals by hour, allowed names by day |
| `flows` | Traffic from each home device to each internet address, by hour |
| `devices` | Every device seen, by hardware address. Not deleted |
| `rdns` | Names of internet addresses |
| `plays` | Who watched Plex, from where. Never what was watched |
| `backups` | When each config backup was first seen |
| `cleared` | Items cleared from "Worth a look" |
| `meta` | Small values, such as when something last ran |

### Worth a look

`look()` gathers six kinds of item. Each has a fixed ID, such as `out|device|address|port` or `new|hardware address`. Clear stores that ID with the time it was last seen, and the item comes back only if it happens again later. Changing how an ID is made brings back everything that was cleared.

### Pages

| Address | What it shows |
| --- | --- |
| `/?view=home` and `devices`, `plex`, `firewall`, `ads`, `traffic`, `plugins` | The report |
| `/device`, `/ip`, `/domain`, `/person` | Details |
| `/setup` | Settings |
| `/widgets/status`, `/widgets/look` | Data for the home screen widgets |
| `/health` | Says `ok` |

`&period=` is `24h`, `7d`, `30d` or `60d`.

## Homelab Widgets

One file, `widgets.py`. Once a minute it asks each chosen app whether it is up, and some of them for numbers.

- `APPS` lists each app's address inside Umbrel's network, and a page that answers without a login.
- `ASK` lists the apps that give more than that, each with its own small function. It returns numbers for Glance, and a list of `(order, emoji, text)` for Attention. Order 0 is the most serious.
- Something offline must fail twice in a row before it is listed, so a restart does not raise an alarm.
- One app that answers strangely does not affect the others.
- Results are only kept in memory. The settings file holds which apps to watch and two optional keys.

It reads Network Report's own `look` widget, so changing the emoji or wording there can affect this app: the emoji decides how serious an item is.

## Security rules

These are promises made to the user in the README. Keep them:

- **Read only.** Both apps send only GET requests to other systems.
- **OPNsense's certificate is remembered.** It is self-signed, so the app stores its fingerprint at setup and refuses to talk if it changes.
- **Keys** are stored in `config.json`, readable only by the app. They go in a header, never in an address, where they could end up in a log. They are not sent along when a server redirects, nor to a new address after the user changes it.
- **Owners and locations are looked up locally.** The DB-IP database is downloaded once a month, so no lookup service sees the addresses. The exception is host names: `lookup_names` asks the normal DNS server for the names of the busiest internet addresses, and that question can travel further.
- **Plex titles are not stored**, and config backups are never downloaded.
- Everything shown on a page goes through `html.escape`, because device and domain names come from outside.
- Umbrel's app proxy asks for the login. The apps have none of their own.
