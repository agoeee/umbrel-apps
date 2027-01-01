# Homelab Umbrel apps

A community app store for umbrelOS.

**Documentation:** [How it works](docs/HOW-IT-WORKS.md) · [Changing and releasing the apps](docs/DEVELOPMENT.md)

## Network Report (`homelab-netreport`)

A plain-English report of what an OPNsense firewall blocks and sees:

- **Home**: the main numbers, and what is worth a look: unexpected incoming connections, devices using risky ports, devices skipping the firewall's DNS (and its ad blocking), and new devices. Clear an item once you have checked it; it comes back only if it happens again.
- **Devices**: what each one probably is, with a page showing the companies and countries it talks to. Devices without a name have their own tab, with clues to what they are.
- **Plex**: every internet address that connected to Plex, how often, and how much data. With Tautulli connected, also who it was and on which device.
- **Firewall**: what scanners on the internet were looking for, who knocked most, and from which countries.
- **Ads**: the top blocked domains, and which devices tried to reach them.
- **Traffic**: the busiest devices, where their data went, and what they looked up.
- **Plugins**: what CrowdSec blocked in both directions, who is on your Tailscale network, and when the newest configuration backup reached your Git repository.

On a phone, tap a row to see the rest of it.

Two **widgets** for the umbrelOS home screen show the last 24 hours: *Network status* (what is worth a look, ads blocked, internet data, Plex) and *Worth a look* (what to check first).

Every table sorts when you click a heading. Tables with six or more rows also have a search box, and most have filters such as maker, owner or country. Your choices stay while the page updates itself, until you close the tab.

Click any device, internet address or domain to see who it belongs to. Owner and approximate location come from the free [DB-IP Lite](https://db-ip.com) databases (CC BY 4.0), which the app downloads once a month (about 60 MB, 150 MB on disk). Those lookups happen on the Umbrel, so no lookup service sees the addresses you visit. Host names are the exception: they come from ordinary reverse DNS, through your own DNS server.

It is read-only, keeps 60 days of history in the app's `data/state` folder, and is written in standard-library Python running on the official `python` Alpine image.

### 1. Make a read-only user in OPNsense

1. **System → Access → Groups → +**: name it `report-readonly`. Give it only these privileges:
   - Diagnostics: Logs: Firewall: Live View
   - Status: DNS Overview
   - Diagnostics: Network Insight
   - Diagnostics: ARP Table
2. **System → Access → Users → +**: name it `netreport` and give it a long random password, which you will never need. Make it a member of `report-readonly` only.
3. Open the user, go to **API keys**, and click **+**. OPNsense downloads a small text file with `key=` and `secret=`. Keep it private.

### 2. Optional: device names

The simplest way is to type names in the app's **Settings** page, one per line. To have the firewall supply them instead:

For names like `nas` in place of `192.168.1.20`, add in OPNsense **Services → Unbound DNS → Query Forwarding**:
domain `1.168.192.in-addr.arpa`, server `127.0.0.1`, port `53053`. This sends reverse lookups to Dnsmasq. Without it, devices show their manufacturer and address.

### 3. Install on Umbrel

1. umbrelOS → **App Store → ⋯ → Community App Stores**: paste this repository's GitHub URL and add it.
2. Open the **Homelab** store and install **Network Report**.
3. Open it and enter the OPNsense address (`https://192.168.1.1`), the API key and the secret, plus your Plex server's address and outside port.

The first report fills in over the next hour. Traffic totals are added once an hour.

### 4. Optional: names for Plex visitors

If you run [Tautulli](https://tautulli.com) 2.18 or newer, enter its address and API key in the app's **Settings** page. The key is in Tautulli under **Settings, Web Interface, API key**.

- Tautulli has no read-only keys, so this key could do more than read. The app only requests the play history, and keeps the key in its own settings file on the Umbrel.
- It stores the user, time, address and device of each play for up to a year. It does not store what was watched.
- Names are matched by address. Someone who only browsed, or whose address changed since they last played something, shows as no match.

### 5. Optional: more on the Plugins page

**CrowdSec blocks** need nothing extra here, only **Enable log for rules** ticked in OPNsense under **Services → CrowdSec → Settings**.

**Bans, detected attacks and Tailscale status** need more privileges for the `report-readonly` group:

- **CrowdSec**, for bans, detected attacks and whether its blocker is running.
- **Tailscale**, for the devices on your Tailscale network and when the firewall's sign-in expires.
- **System: Deny config write**, whenever you add either one.

OPNsense has no view-only version of the first two. The app only ever sends read requests, but with them its key is no longer strictly read-only: someone who stole it could lift CrowdSec bans, stop either service, or read the Tailscale plugin's settings, including a saved sign-in key. Leave them out if you prefer; the rest keeps working.

**Config backup** checks the repository that OPNsense's `os-git-backup` plugin sends to. In Gitea, open that repository, then **Settings → Deploy Keys → Generate HTTP Token**, without write access. Enter the repository address and token in the app's **Settings** page. The app only asks for the newest version number. It never downloads the backups, which contain password hashes and keys, but the token could be used to, so keep it private.

## Homelab Widgets (`homelab-widgets`)

Checks the other apps on the Umbrel once a minute and adds two widgets to the umbrelOS home screen:

- **Attention**: what needs you, most serious first. Apps that stopped, cameras or mesh nodes that went offline, low node batteries, requests waiting in Seerr, unread mesh messages, and what Network Report 0.9.0 or newer thinks is worth a look.
- **Glance**: four numbers, from camera alerts, mesh, requests, photos and running apps.

It works with Frigate, Immich, MeshDeck, Network Report, Ollama, Open WebUI, Seerr, Sure and Tailscale, and only sends read requests to them. Something offline must fail two checks in a row before it is listed. Untick apps you do not have on the app's page.

Two keys are optional, and are kept in the app's own settings file on the Umbrel:

- **Seerr**, for requests waiting for approval. Seerr has one key with full access, so keep it private.
- **Immich**, for the photo count. Make it as an administrator, with only the `server.statistics` permission.
