# Homelab Umbrel apps

A community app store for umbrelOS.

## Network Report (`homelab-netreport`)

A plain-English report of what an OPNsense firewall blocks and sees:

- **Worth a look**: unexpected incoming connections, devices using risky ports, devices skipping the firewall's DNS (and its ad blocking), and new devices. Clear an item once you have checked it; it comes back only if it happens again.
- **Plex remote access**: every internet address that connected to Plex, how often, and how much data. With Tautulli connected, also who it was and on which device.
- **Unidentified devices**: every device without a name, with its maker, what it acts like, who it talks to and when it first appeared.
- **Your devices**: what each one probably is, with a page showing the companies and countries it talks to.
- **Blocked from the internet**: what scanners were looking for, and who knocked most.
- **Ads & trackers blocked**: the top blocked domains, and which devices tried to reach them.
- **What is leaving the house**: the busiest devices, where their data went, and what they looked up.

Every table sorts when you click a heading. Tables with six or more rows also have a search box, and most have filters such as maker, owner or country. Your choices stay while the page updates itself, until you close the tab.

Click any device, internet address or domain to see who it belongs to. Owner and approximate location come from the free [DB-IP Lite](https://db-ip.com) databases (CC BY 4.0), which the app downloads once a month (about 60 MB, 150 MB on disk). Lookups happen on the Umbrel, so the addresses you visit are not sent anywhere.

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
