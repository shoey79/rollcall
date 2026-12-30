# Rollcall

*Who's up, and how are they doing?* Monitoring and alerts for servers, PCs and devices, as a Home Assistant add-on.

[![Add repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fshoey79%2Frollcall)

Rollcall is a Home Assistant add-on with its own sidebar dashboard. It started as a ping monitor and grew into a monitoring and management system for a home lab or a business estate: what's up, what's wrong inside each machine, what needs patching, and the means to fix it from one place.

![Rollcall's Overview, with made-up devices](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/dashboard.png)

## What it does

- **Ping** every device on a schedule: green when it answers, amber after one miss, red (and a notification) after two.
- **Service checks** on each device: TCP ports, web pages, certificates and SIP, with 80+ presets (IIS, SQL Server, Exchange, RDP, domain controllers, Proxmox, Plex, Jellyfin, Immich, UniFi, iDRAC…). A failing service shows the device as *Degraded*.
- **Agents** for Windows (PowerShell, deploy by Group Policy, MECM or an .msi), Linux (one Python file), macOS, OpenWrt routers and pfSense, OPNsense and FreeBSD firewalls. They work out each machine's roles and report disks, services, logs, security events, updates, backups (Veeam and more), AD, DHCP, Hyper-V, SQL Server, Exchange, Docker, Proxmox and more. Agents update themselves, can report over HTTPS, and never send a password found in a file.
- **Remote control** (off by default, admins only): a command line or the screen, with the mouse and keyboard, on Windows, Linux and Mac agents, through the agent's own connection (nothing listens on the device). Sessions can be minimised while you look at something else, and whoever is signed in can see one is on.
- **Actions from Rollcall** (off by default, admins only): check for and install updates, restart or shut down (Macs too), run a virus scan, update Chrome, Edge and any app winget knows (ticked from what's on your devices), install or uninstall a program, keep chosen apps on chosen PCs with deployment groups, update WordPress, update Defender, run a Group Policy update, turn on a security fix, or force AD replication on a domain controller. Each is signed for one device and chosen from a fixed list the agent knows, on one device or many at once, now or on a schedule (e.g. restart the RD servers every Sunday at 03:00).
- **Security score:** each device, and the whole estate, scored by area (updates, antivirus, disk encryption, accounts, network and TLS, backups, compromise check), counting only the checks a device can do, with the biggest gaps listed. Acknowledge something with a reason (doesn't apply, held back on purpose, accepted risk). **Lockdown** turns off remote control, actions and the API for 1, 6 or 24 hours if something looks wrong; an address that keeps trying wrong agent tokens or API keys is refused for a while.
- **Home Assistant itself** as a device: its updates, Supervisor health, backups (recent, encrypted, kept off the machine) and add-on protection.
- **Domain changes:** Group Policy changes on each domain controller (who changed which GPO, and links), and an alert when someone is added to a privileged group (Domain Admins, local Administrators and the like).
- **Compromise check:** tripwires for a break-in on Windows devices: new services, tasks, Run keys and the like against each device's normal, protections switched off, web shells, suspicious PowerShell, and known-bad addresses and files.
- **Devices on other networks:** relays for sites Home Assistant can't reach (with the device's web page through them), agents that report over the internet, and PCs you don't look after over WireGuard.
- **Known vulnerabilities:** Windows builds, Linux packages, common Windows programs (Chrome, 7-Zip, Adobe, .NET and about 45 more) and WordPress sites, from Microsoft's, OSV.dev's, the NVD's, Wordfence's and CISA's public data. End-of-life systems can be listed without alerting, their programs too if they can't be updated.
- **WordPress sites** on IIS and Linux servers: versions, plugin and theme updates and closed plugins, read from the files only.
- **Updates and patching:** Windows Update on each agent, plus what MECM and Action1 say about each device (updates waiting, maintenance windows, when Action1 last heard from it).
- **Backup windows:** from the Veeam server's agent, Rollcall knows when each server is being backed up, so the snapshot's usual noise (a missed ping, DFS-R blips, disk resets, VSS warnings) is labelled and doesn't alert. Leftover Hyper-V backup checkpoints do.
- **Logs:** every device's event logs, security events and syslog in one search, with saved searches and hide rules; any Windows event log (AppLocker and friends) brought in on demand.
- **Devices without an agent:** SNMP (switches, UPSs, printers, NAS units, firewalls, Cisco and Juniper), syslog (with email and attack tables for Sophos firewalls), Dell iDRAC and HPE iLO (paired with their servers by serial number), VMware vSphere and Aria, UniFi Network (devices, restarts and which access point each device is on), OPNsense, Jellyfin, Plex, Fire TV, Starlink, and any Home Assistant sensor or device, phones included through the Home Assistant app (with the security patch each phone is missing).
- **Dashboard** with a side menu and a page for each device, with alerts, a search for anything a device reports (make, model, network card, programs…), custom tabs and filters, notes on each device, a 24-hour history strip, uptime % and graphs, and a Remote Desktop button for Windows devices.
- **Alerts** as phone notifications, Home Assistant notifications and email; acknowledging from your phone, escalation to a second person, devices that miss checks together recognised as blips, maintenance mode, monitoring schedules and decommissioned devices (an alert if one ever comes back); optional hints from AI for errors.
- **Monthly report** by email: uptime, outages, actions, security scores and changes to admin groups, for your own records or a customer.
- **Entities** for every device and check, for your own automations and cards, and an API for other programs to read from, and to pause devices for patching.

## Install

1. Click the button above, or in Home Assistant go to **Settings → Add-ons → Add-on Store → ⋮ → Repositories** and add `https://github.com/shoey79/rollcall`.
2. Install **Rollcall**, start it and turn on **Show in sidebar**.

Full documentation is on the add-on's **Documentation** tab, and in [rollcall/DOCS.md](rollcall/DOCS.md).

## Licence

[MIT](LICENSE)
