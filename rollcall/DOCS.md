# Rollcall (Home Assistant add-on)

*Who's up, and how are they doing?*

Rollcall pings your devices on a schedule and checks the services running on them. It can also:

- read switches, NAS units and UPSs over **SNMP**;
- collect their **syslog** messages;
- show what Home Assistant already knows about a device, through a **linked Home Assistant device**;
- look inside Windows, Linux and Mac computers with an **agent**: disks, services, containers, backups, logs, security and more;
- ask an agent to do something from a fixed list: install updates, restart, update a browser or app, turn on a fix, now or on a schedule (**actions from Rollcall**, off by default);
- open a command line or the screen on an agent's device (**remote control**, off by default);
- score each device's security, and your estate's, by area, and watch **Home Assistant itself**.

Every device gets one of these states:

| Status | Meaning |
|---|---|
| 🟢 Up | Answers, and all its checks pass |
| 🟡 Unresponsive | Missed one check |
| 🟠 Degraded | Answers, but a service, device or agent check has failed. You're notified |
| 🔴 Down | Missed two checks in a row. You're notified |
| 🔵 Paused | Maintenance mode: still checked, but no alerts |
| ⚪ Off / Off schedule | Outside its monitoring times, or a device that's usually off |

You get a dashboard in the Home Assistant sidebar, a sensor for every device and check, and phone notifications.

## Contents

1. [Quick start](#quick-start)
2. [Using the dashboard](#using-the-dashboard): the layout, Overview, tabs, Details, adding devices, discovering devices, icons
3. [Checks](#checks): how status works, presets, custom checks, certificates, SIP, other addresses, Home Assistant sensors
4. [Watching devices](#watching-devices): SNMP (Cisco and Juniper too), syslog, HPE iLO, VMware, OPNsense, Jellyfin, Plex, Sonarr, Radarr, SABnzbd and Ombi, Starlink, linked Home Assistant devices (Pi-hole, myenergi), upstream devices, [Home Assistant itself](#home-assistant-itself)
5. [Windows agent](#windows-agent)
6. [Linux agent](#linux-agent) (with Proxmox), [OpenWrt agent](#openwrt-agent), [pfSense, OPNsense and FreeBSD agent](#pfsense-opnsense-and-freebsd-agent) and [macOS agent](#macos-agent)
7. [Known vulnerabilities](#known-vulnerabilities): CVE alerts for Windows, Linux, other Windows programs and WordPress, [WordPress sites](#wordpress-sites), and [offline use](#offline-use)
8. [Agent addresses and updates](#agent-addresses-and-updates): HTTPS, updates, messages to users' screens, the compromise check, actions from Rollcall, remote control, deployment groups
9. [Alerts and quiet times](#alerts-and-quiet-times): notifications, email, acknowledging (with a reason), pausing, decommissioned devices, backup windows, schedules
10. [Administration](#administration): settings, what's new, who can change things, the [security score](#security-score), [lockdown](#lockdown), the API, the database, export and import, hints for errors, security
11. [Reference](#reference): every option, ports, sensors and events, files
12. [Troubleshooting](#troubleshooting)

---

## Quick start

1. In Home Assistant, go to **Settings → Add-ons → Add-on Store → ⋮ → Repositories**, add `https://github.com/shoey79/rollcall` and close.
2. Find **Rollcall** in the store, choose **Install** then **Start**, and turn on **Show in sidebar**.
3. Open **Rollcall** from the sidebar and choose **Manage → Add device**. Give it a name and an IP address or hostname, tick any services to check, and save.
4. In the add-on's **Configuration** tab, add your phone under `notify_services` (e.g. `mobile_app_your_phone`) to get alerts.

**Updates** appear on the add-on's page in Home Assistant, or use **⋮ → Check for updates** in the store. Turn on **Auto update** to install them automatically.

**Moving from a local copy** (one installed by copying the folder into `/addons`): Home Assistant treats the store version as a separate add-on, so bring your data across with [Export and import](#export-and-import).

---

## Using the dashboard

### The layout

The dashboard has a menu down the side (the logo and Overview stay at the top while your tabs scroll) with your tabs (the **Your tabs** heading folds them away), **Manage** as a button at the top, an Overview with charts, a **Show** row to narrow down a tab, and a page for each device beside the menu. (Until 1.144 there was also a **Classic** style; it has been retired.)

A **Look** choice at the bottom of the menu sets the device's own light or dark, or always light, or always dark. Rollcall keeps each person's choices, so they follow them to any computer or phone.

**The Overview** has, above the alerts:

- **Devices now**: a ring of how many are up with nothing to do (**Up, all clear**), up with something to do (**Up, needs attention**), down, or paused or off. Click a line to list them.
- **Red alerts, last 24 hours**, by hour, and how many have cleared.
- **Uptime** of every device together: **24h** hour by hour, **7d** day by day, or **30d** day by day, from the buttons in the box (each person's choice is remembered). 30 days is offered only when **History** (`history_days`) keeps 30 days or more.
- **Needs attention**: a tile for each kind of problem that some device has (restart needed, updates waiting, known vulnerabilities, disk space, certificates, backups, weak TLS, security, services stopped, agents not reporting), with how many devices. Kinds with none are left out. Click one to list those devices.
- **Keep an eye on**: the cards ticked in **Settings → Dashboard and access → Overview: Keep an eye on**, the same for everyone (Disks, Backups, Certificates and Failed sign-ins until you choose). Each shows once there's something it can show; in Settings, a card with nothing to show yet says what it needs. Hide one for yourself with its **×**; **Show hidden cards** brings them back (each person's choice is remembered). Disks, Backups, Certificates and the other ring cards are rings, like **Devices now**: click a line of the legend, or **Show all**, for a window listing every one, filtered by state; click one there to open that device at the right place.
  - **Disks**: every drive the agents report, by how soon it fills at the rate of the last 90 days (from the disk graphs' history): within 30 days, within 90, filling but not for months, not filling, or under a week of history (not counted in the percentage). A clean-up starts the rate again. Ignored drives are left out. Opening one shows its graph at 90 days.
  - **Backups**: every job's last run, as the device's Backups tab lists them (ignored ones aside): failed, warning or OK. With no jobs to show, or every job ignored, there's no card. In the window: how many VMs it backed up, when, which failed, and a square for each of its last 7 runs. Needs the agent on the Veeam server.
  - **Certificates** (**Certificates and licences** with a Sophos Firewall): when each expires: already, within 30 days, within 90, or later. Certificates in devices' own stores (agents), those HTTPS checks see, and a Sophos Firewall's licences and subscriptions. A certificate seen both ways counts once.
  - **Failed sign-ins**: the last 24 hours from the Windows agents, hour by hour, with accounts locked out. Editors and admins also see the three busiest accounts and where they came from.
  - **Outages**: what stopped answering in the last 7 days (for 2 minutes or more), day by day, the longest first; one still down is shown first.
  - **Restarts waiting**: Windows devices waiting to restart, why, and how long they've been up.
  - **Replication**: Active Directory, SYSVOL and DFS Replication across the servers that run them; problems first, then a line for each that's fine.
  - **Agents**: up to date, updating, behind, or not reporting (for longer than **agent_stale_minutes**), as each device's Agent version check says.
  - **Known vulnerabilities**: devices by their worst, as their Vulnerabilities check says (known to be exploited, or scoring `vuln_min_score` or more), and the programs found on the most devices. Click a program (or Windows) for every device that has it, worst first, with the version installed, how many CVEs, what fixes it, and whether that device's check is set not to alert; click a device for its Vulnerabilities tab (1.146).

    ![Clicking 7-Zip on the Known vulnerabilities card: each device with it, its version and what fixes it](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/vulns-program.png)
  - **Spam and email threats** and **Attacks the firewall blocked**: the last 24 hours of a Sophos firewall's email protection, and its intrusion prevention and web server protection, from its syslog (see [Syslog](#syslog)), hour by hour. Editors and admins also see the top senders and sources. Clicking a sender opens the firewall's **Email** log searched for it, and clicking an address its **Attacks** log (1.144).
  - **Defender**: Windows devices whose Defender check needs attention or has a warning, and how many are fine.
  - **Software versions**: the programs with a newer version out (Other programs' newer versions in Settings) and on how many devices.
  - **Windows updates**: how long since each Windows device last installed updates: over 60 days, 30 to 60, within 30, or a restart waiting.
  - **Windows and Linux versions**: out of support, ending within 6 months, or supported, from the same dates as End-of-life systems, and the releases out of support or ending soon.
  - **Hardware and power**: hardware faults and warnings from iLO, SNMP (UPS, Dell iDRAC, NAS) and the agents' Hardware, Temperature and Storage checks.
  - **Printer supplies**: toner, ink and drums from printers read over SNMP, lowest first.
  - **DHCP scopes**: the scopes the agents on DHCP servers report, fullest first.
  - **VPN tunnels**: a Sophos firewall's tunnels read over SNMP: up, partly up or down.

  Acknowledged checks count as fine on every card, as they do everywhere else. The cards that need more work (outages, vulnerabilities, software) are worked out at most every 15 minutes.

  ![More Keep an eye on cards: outages, restarts, replication, agents, vulnerabilities, email, attacks and more](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/overview-more.png)

  ![A ring card's window: every disk, filtered by how soon it fills, each opening its device](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/overview-window.png)

  ![Settings, Dashboard and access: a tick for each card](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/settings-overview.png)
- **Missing checks together** (1.144), when there are any: devices that keep missing a check at the same moment and answer again at the retry, with how often this week and, with [UniFi Network](#unifi-network), why (*AP-LOUNGE restarted*). See [How status works](#how-status-works).

  ![Missing checks together: three IR receivers that drop off at once, and the access point that restarted](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/blips.png)
- **Your tabs**, each with a bar of its health: how many are up (every device that answers, including those with something to do), what the amber is (*3 need a restart*, or *need attention* when the reasons differ), and how many are down. Point at a bar to see each device's reason. Untick **Show its health on the Overview** in a tab's Edit to leave it out.

![The Overview's Keep an eye on cards: disks, backups and certificates as rings, and failed sign-ins](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/overview-cards.png)

**A device's page**, any kind of device, opens beside Rollcall's menu (full screen on a phone). **Back**, **Close**, Esc or anything in the menu leaves it. It has **Check now**, **Pause** and **Edit** at the top, and puts its tabs down the left with a count of what's wrong in each. It starts with **Needs attention** (**Open …** goes to the tab with the problem), then CPU, memory, disks and uptime. CPU and memory each have a small graph of recent use (the last 24 hours, or the last 2 hours live while the agent service is connected), with a dotted line where the Resources check turns amber; click one for the full graph. The Resources check's limits, and **Change**, sit under them. On tabs with nothing wrong, boxes fold down to one line (**All good**; click to open); a tab with a problem keeps every box open.

**Search** (the box at the top of the Overview and of every tab) looks through everything Rollcall knows about each device (1.144): its name, addresses, checks and notes, and also its make, model and serial number, operating system, who's signed in, its hardware (CPU, memory, disks, graphics, BIOS), its network cards (maker and model, MAC address), its installed programs and, with UniFi, its Wi-Fi. Each word must be found somewhere on the device, so *dell optiplex* or *intel i219* narrows it down, and each device found says where (🔎 *Network card: Intel(R) Ethernet Connection I219-LM*).

![Searching for 7-Zip: each device found says where it matched](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/search.png)

**Hover text**: pointing at anything with more to say, or reaching it with the keyboard, shows Rollcall's own box, one line each, rather than the browser's.

A tab's Edit also has **Open Rollcall on this tab**, just for you. Rollcall otherwise opens on the Overview.

### The Overview

![The Overview: devices now, red alerts, uptime, what needs attention, your tabs and the alerts](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/dashboard.png)
*Screenshots in this guide show made-up devices.*

Rollcall opens on the **Overview**:

- **Alerts** lists everything that isn't green, worst and newest first. That includes devices not responding, failing checks, and agent problems such as stopped services, low disks, failed backups or security events. It's one row per device. A device with one alert shows it; one with several shows its name and how many, for example **SRV01 4**, and opens to list them all alike. A device that's down already shows just **Not responding**. When a device still answers but its agent has stopped reporting, its heading says so and the agent's **No report** alert is listed first, since what its other checks say is from the last report (marked as such) and a check failing meanwhile is most likely the same trouble. Notifications aren't affected. Click an alert to open the device's Details on the right tab. **💡** shows what a well-known error usually means and what to try (see [Hints for errors](#hints-for-errors)).
- **At a glance** shows every device as a tile. Click one for its Details. The tiles can be sorted, and grouped with **group by**:
  - **Group** (the default): one section per group. A device's group is the one typed in its Edit form, or else its icon's type (Servers and PCs, Network, Lighting, Smart home, Heating and climate, Security and access, and so on). Your own groups come first.
  - **Your tabs**: one section per custom tab, in tab order, plus "Not in a tab". A device in two tabs appears in both.
  - **Monitoring schedule**: one section per schedule, plus "Always monitored".
  - **Nothing**: all the tiles together.

  Each section shows how many are down, need attention, paused or up. Click its heading to collapse it. Your choices are remembered in this browser.
- **Manage** (top right) holds everything else, grouped: **Devices** (Add device, Discover devices, Agents, Find software, Search logs), **Activity** (Messages, Log), **Data** (Export / import, Offline data, Database), then **Settings**, and **Reset all uptime** on its own at the bottom. The admin-only ones (Messages, Export / import, Offline data) are hidden from editors.
- **Syslog from unknown devices** appears when something sends syslog that isn't set up in Rollcall (see [Syslog](#syslog)).

### Tabs

Tabs split a long list. Each is a saved filter, so it updates by itself as devices are added or change. The number on a tab is how many devices it shows. The coloured badge is how many of those need attention (red if any are down).

- **Built in:** **All**, **Needs attention** (down, degraded or missed a check), and **Windows**, **Linux** and **No agent**, which appear once you have a mix.
- **Your own (admins):** choose **+ New tab**, name it and add conditions. It shows devices that match *all* or *any* of them, and lists what matches as you type. **×** on a device in that list leaves it out of the tab whatever the conditions say (it's listed underneath as *Left out by hand*, with ↺ to put it back). **Start from** offers ready-made starting points: name, IP range, Windows, Linux, domain controllers, web servers, low uptime, physical machines, virtual machines and Hyper-V VMs.

| Condition | Options | Example |
|---|---|---|
| Name | begins with, contains, ends with, is, is not, doesn't contain, matches pattern | begins with `SQL` · pattern `^RDS0[1-4]$` |
| Hostname or IP | same as Name | ends with `.example.local` |
| IP range | is in, is not in | `10.0.1.0/24`, `10.0.1.10-50`, `10.0.1.10-10.0.2.20`, `10.0.1.*` (separate several with commas) |
| Operating system | is, is not | Windows, Linux, No agent |
| Status | is, is not | Needs attention, Down, Degraded, Paused, Off schedule… |
| Server role (agent) | includes, doesn't include | `Domain controller`, `IIS`, `Immich` (comma-separated means any of them) |
| Service check | includes, doesn't include | `SQL`, `HTTPS`, `32400` |
| Physical or virtual | is | Physical, Virtual (any), Hyper-V VM, VMware VM, KVM / QEMU / Proxmox VM, Container, Not known |
| Signed-in user (agent) | includes, doesn't include | One or more user names, separated by commas, e.g. `jsmith`. Handy for finding which device someone is on |
| Group | is, is not | One or more groups, separated by commas, e.g. `Lighting, Smart home`. Matches typed groups and the automatic ones from the icon |
| Uptime (24 h) | is below / above % | below `99` |

The ✎ on the open tab edits it, deletes it or moves it left or right. **A–Z** (next to **+ New tab**) puts your own tabs in alphabetical order once; until then they stay in the order they were made. Tabs are shared: everyone who opens the panel sees the same ones. The tab bar wraps onto more lines rather than scrolling. The search box (names, addresses, checks, roles and notes) filters within the open tab, and lists matches in other tabs below it (*N more in other tabs*, grouped by tab; **In** *tab name* goes there, keeping the search). Searching from the **Overview** opens a temporary **Search** tab with every matching device; clear the box, or choose × on the tab, to go back to the Overview.

**Pause all in this tab** pauses every device in the tab at once, e.g. for a site's patch night. If something is typed in the search box, only the devices shown are paused. **Resume N paused** ends the pause early for all of them. See [Pausing](#pausing-for-reboots-maintenance-mode).

### Details

![A Windows server's page: its notes, what needs attention, CPU, memory, disks and its checks](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/details.png)

**Details** on a row, or the device's name, opens everything Rollcall knows about that device, in tabs:

- **Overview** (devices without an agent). The whole device on one page:
  - tiles for status, 24-hour uptime with its history bar (each segment is a half hour on the clock, e.g. 16:00 – 16:30, and the last runs up to now; hover over one to see its times and how it went), and ping time;
  - device tiles: a UPS's power, battery, runtime and load; a NAS's disks and how full each array is; a switch's ports and PoE; readings from its logs; a linked Pi-hole's figures;
  - a **Needs attention** list of failing checks, SNMP problems, log alerts and readings over their limits. Click an item to jump to its detail;
  - every check with its uptime, the latest warnings and errors from its logs, and the device's model, serial, firmware and location.
- **Agent details** (devices with an agent): the agent's own tabs. See [Windows agent](#windows-agent).
- **SNMP**, **Logs** and **Home Assistant**, when those are set up for the device.

**Name** is the computer's own name, with its full DNS name in small type under it when that's longer. A device Veeam backs up has a **Backup window** section: see [Backup windows](#backup-windows).

**Remote Desktop.** Windows devices with Remote Desktop turned on (seen by the compromise check), or with a port 3389 check that's up, have a **Remote Desktop** button by **Refresh**. On Windows it downloads a `.rdp` file for the device; on a Mac, iPhone or Android it opens Microsoft's Windows App. Only the device's name goes in it, never a user name or password. Set your RD Gateway under **Settings → Dashboard and access → Display**, where the buttons can also be turned off; one device's can be turned off in its Edit.

**On a phone**, tables of three columns or more show each row as a block (the first column as its heading, then the rest with their names), and nothing scrolls sideways. **On a big screen**, a window whose contents don't fit (a long address, a wide table) widens to the screen, and a device's **Logs** use the whole window.

**Notes.** The top of every device's Overview has a **Notes** box for your own free text: where it lives, who to call, the button you hold for ten seconds when it hangs. Admins and editors choose **Add notes** or **Edit**; anyone who can open Rollcall can read them, with who last changed them and when. Plain text, up to 4,000 characters. They're saved with the device, so they're in exports and backups, editing the device leaves them alone, and the search box finds devices by what's in their notes.

**Check now**, **Pause** / **Resume** and **Edit** are at the top. Edit opens on top of Details, and Details refreshes when you save or cancel. It closes if you delete the device.

### Adding and editing devices

![Adding a device: name, address and the services to check](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/add.png)

- **Manage → Add device** opens a form in four tabs:
  - **Device:** the name, the IP address or hostname, other addresses, the devices behind it, and its make and model.
  - **Checks:** a tick box for each service preset (showing the ports it checks), grouped by kind. Each group folds away, with how many it has and how many are ticked; **Expand all** / **Collapse all**, and the search box opens the groups with a match. The settings a ticked check needs (SNMP, syslog, an API key, a sign-in) appear under it, and custom checks are at the bottom. The tab's name shows how many checks are ticked.
  - **Home Assistant:** a linked Home Assistant device and sensors as checks.
  - **Schedule and alerts:** when it's monitored, and its alerts.

  A setting with a problem opens its tab when you save, so you're taken to it.
- **Edit** on a row, or at the bottom of Details, opens the same form. **Delete** and **Reset uptime** for that device are in the form too.
- The **i** next to a setting explains it: hover over it, tap it or tab to it. The Home Assistant parts are tick boxes: **Link a Home Assistant device** and **Add Home Assistant sensors as checks** open their searches when ticked; unticking the device unlinks it.
- Changes apply straight away, with no add-on restart.
- The list is saved in the add-on's data folder (`hosts.json`), which is included in Home Assistant backups.

**Hostnames** are resolved on every check, so the IP shown follows DNS changes. A name that can't be resolved counts as a failed ping. For `.local` names, see [Troubleshooting](#troubleshooting).

**Bulk import.** You can list devices under `hosts:` in the add-on's Configuration tab:

```yaml
hosts:
  - name: DC01
    host: 10.0.1.10
    checks: [dc]
  - name: SQL01
    host: 10.0.1.20
    checks: [sql]
  - name: Printer
    host: 10.0.1.90        # no checks = ping only
```

On the next start they're merged into the dashboard list. They're matched by name, so an existing device is updated rather than duplicated. The add-on then clears the option, so the dashboard stays the one place to manage them. If Home Assistant doesn't let it clear the option, entries already imported are ignored on later starts. That way they can't overwrite your changes or bring back a device you deleted.

### Discovering devices

![Discover devices: what a network scan found, with a guess at each device](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/discovery.png)

**Manage → Discover devices** scans your network for devices that aren't in Rollcall yet (admins and editors only).

1. **Addresses to scan:** the networks to look at, e.g. `192.168.1.0/24`, `10.0.1.1-200` or single addresses, separated by commas. Rollcall suggests the network Home Assistant is on and the ones your devices are on. Only private addresses can be scanned, up to 1,024 per range (a /22) and 4,096 in all.
2. **SNMP community:** used to read switches, NAS boxes and UPS cards (`public` unless you've changed it).
3. **Scan.** A /24 usually takes under a minute. You can close the window and come back; the last scan is kept.

For each address, Rollcall:
- pings it and checks about 40 common ports (SSH, RDP, SMB, HTTP/HTTPS, LDAP, SQL, printing, and others). Addresses that don't answer ping get a quick port check too, since Windows often blocks ping.
- looks up the device's DNS name, its NetBIOS name, workgroup or domain and MAC address (Windows and Samba), its SNMP name and description, whether SIP answers (phones and ATAs), and its web page's title.

From that it guesses what the device is: domain controller, Exchange, SQL Server, Windows computer, Linux, NAS (Synology, QNAP, Buffalo, TrueNAS), printer, UPS, switch or router, VoIP phone or ATA, camera, Pi-hole, Proxmox, ESXi, server management card or UniFi. It also suggests the matching checks.

- **Add** opens the Add form with the name, address (the DNS name when there is one), make and model, and suggested checks filled in. Check it and save. For Windows and Linux servers, the [agent](#windows-agent) gives far more detail than port checks.
- **Hide** takes a device off the list (e.g. phones, TVs, guests). **Show hidden** brings them back.
- Devices already in Rollcall are left out unless you tick **Show devices already in Rollcall**; then they link to their Details.
- **Doesn't answer ping:** Rollcall checks by ping, so once added it would show as down. Allow ping (ICMP echo) in its firewall, or install the Windows agent, as a device counts as up while its agent reports.

#### Networks Rollcall uses

If Home Assistant has more than one network interface (e.g. one for your smart-home devices and one for your servers), **Networks Rollcall uses** at the top of Discover devices lists each one with its subnet. Untick the ones Rollcall shouldn't use:
- Discovery only suggests and scans the networks that are ticked. A scan that includes an address on another network is refused.
- When you add or edit a device, the form says which interface it will be reached through, with a warning if that isn't one of Rollcall's networks.
- Each device's Details shows **Reached through**, e.g. `eth1 (10.0.1.0/24)`, or the default route for addresses on no directly attached subnet. It's marked ⚠ if that isn't one of Rollcall's networks.

Rollcall doesn't choose the interface itself: Home Assistant's host sends each check out of the interface on the device's subnet, or the one with the default route. So this setting keeps discovery inside the networks you pick and shows you where each check goes, rather than redirecting traffic. Home Assistant's own adapter choice under Settings → System → Network is for integrations' discovery (Zeroconf and similar) and doesn't affect Rollcall.

The add-on runs in Home Assistant's container network, so it can't read MAC addresses from the ARP table; the MAC shown comes from the NetBIOS reply. A scan sends a ping and a few connection attempts to every address, so intrusion detection on your network may notice it. Each scan is logged with who started it.

### Icons and make/model

Each device has an icon, in the list and on the Overview. By default it's picked from the device's name or make (e.g. "AP1", "NAS01", "SQL01", "NVR01", "Kitchen plug", "Tapo P110", "Landing light", "Tapo L530", "Hall thermostat", "Back door sensor", "Zappi", "Solis inverter"), its agent (Windows Server or desktop, Linux) or its checks (printer, RTSP camera, SNMP, SIP, Home Assistant, Pi-hole). In the form, *Automatic* shows which icon that gives, and follows the checks as you tick them.

To choose one yourself, choose **Icon** in Edit. The picker has about 75 icons in groups, with a search box (try "light" or "sensor"):

| Group | Icons |
|---|---|
| Servers and PCs | Rack, storage and tower servers, NAS, server rack, desktop, laptop, VM, database, single-board computer, web service, cloud |
| Network | Switch, router, firewall, access point, mesh Wi-Fi, modem/ONT, DNS/ad blocker |
| Lighting | Light bulb, ceiling light, spotlight/downlight, lamp, wall/porch light, floodlight, garden/path light, LED strip, light switch/dimmer, remote/button |
| Smart home | Smart home hub, home automation, smart plug, temperature, water leak, motion and door/window sensors, blinds, robot vacuum, sprinkler, weather station |
| Heating and climate | Thermostat, radiator valve (TRV), radiator/heater, underfloor heating, boiler, fan, air conditioning/heat pump, air purifier |
| Security and access | CCTV and dome cameras, video doorbell, smart lock, alarm panel, siren, smoke/CO alarm, garage door |
| Phones and entertainment | VoIP phone/ATA, mobile phone, tablet, TV, smart speaker, smart display, projector, games console |
| Appliances | Washing machine, fridge/freezer, kitchen appliance, printer, 3D printer, car |
| Power and energy | UPS, battery storage, inverter, solar panels, EV charger, energy meter |

They're generic and drawn for Rollcall, with no company logos.

For a manufacturer's logo or a photo of the hardware, choose **Upload image** in the icon picker:

- PNG, JPEG, WebP or SVG, up to 300 KB each and 200 images in total.
- Uploaded images can be used for any device and are included in exports.
- Deleting an image from the picker returns devices that used it to an automatic icon.
- Only use images you have the right to use.

**Make and model** (optional) is shown under the name, e.g. "Dell PowerEdge R720xd", and helps choose the automatic icon.

**Group** (optional) puts the device in a section of the Overview, e.g. *Servers* or *Home automation*. Leave it blank to group it by its icon's type; the field shows which group that is.

**Line under the name** chooses what the list shows under the device's name:

| Choice | Shows |
|---|---|
| Add-on default | Whatever the `name_line` option says (Automatic unless you change it) |
| Automatic | The make and model you typed, or what the agent reports. With neither, the operating system |
| Make and model | Only the make and model |
| Operating system | The operating system from the agent, e.g. *Windows 11 Pro*. Devices without an agent show their make and model |
| Signed-in user | Who is signed in, from the agent, e.g. *CONTOSO\\jsmith*, *jsmith + 2 others* or *Nobody signed in* (hover for the full list). Shown to Home Assistant admins only |
| Address | The address, plus the IP when the address is a name |
| Nothing | A blank line |

### Physical or virtual

Agents (Windows 1.0.13 and Linux 1.0.7 or later) report the machine's manufacturer, model and serial number (a Dell service tag, for instance), and whether it's a virtual machine: Hyper-V, VMware, KVM/QEMU (including Proxmox), VirtualBox, Xen or a cloud VM, or a container (LXC, Docker) on Linux.

- A device without an agent counts as a Hyper-V VM when a Hyper-V host's agent lists a VM with the same name.
- You can also type "VM" or "Hyper-V" in **Make and model**.
- The list shows this under the name (e.g. *Hyper-V VM on HV01*, or *Dell Inc. PowerEdge R720xd · ABC1234*), unless you've typed a make and model.
- **Custom-built PCs** often leave placeholders such as "System manufacturer", "System Product Name" or "To Be Filled By O.E.M." in the BIOS. These are ignored, along with dummy serial numbers. From Windows agent 1.0.30, the agent then reports the motherboard instead (e.g. *ASUSTeK DEVICE INC. PRIME B660M-A*), and hovering over it says so.
- To split the list, make a tab with the **Physical or virtual** condition.

---

## Checks

### How status works

- **Ping** decides whether a device is up. One miss turns it amber; a second miss in a row turns it red and notifies. The re-check after a miss comes `retry_interval` seconds later.
- **Every other check** runs only while the device answers. Each has its own count: one failure turns its chip amber, two in a row turn it red.
- **Agent checks** fold into one chip while they're fine: **Windows ✓ all 14 OK** (or Linux). Any that need attention get their own chip, and the summary says how many of the total are OK, e.g. **Windows: 14 of 16 OK** next to the two problem chips.
- **A red check** makes the device **Degraded** and sends an alert naming it, e.g. "🟠 SQL01: SQL is down". Recovery sends "🟢 SQL01: SQL is back up" if `notify_recovery` is on.
- **When the whole device stops answering**, you get one "down" alert, not one per check. Its checks start counting again once it's back, which gives services time to start after a reboot.
- **Pausing** a device pauses its checks too.
- **Misses that don't count** (1.144): a device can be set to **Ignore single missed checks** (Edit), and devices that keep missing a check together are recognised as **shared blips**. Neither is shown amber or counted against uptime; still not answering at the retry, it goes amber and red as usual. See [Missing checks together](#missing-checks-together).
- **Uptime %** is time-weighted over the last 24 hours. Amber time counts as down. Gaps when the add-on wasn't running are left out rather than guessed. The row shows ping uptime; each check's own uptime shows when you hover over its chip, and in its sensor.

For devices that can't be pinged, such as laptops reporting over the internet, see [Devices that report over the internet](#devices-that-report-over-the-internet).

#### Missing checks together

**Shared blips.** When devices keep missing a check at the same moment (three times in a week) and answer again at the retry, Rollcall links them: usually they share a Wi-Fi access point or router that stopped answering for a moment. After that, a linked device's first miss isn't shown amber. At the retry, if others in its group missed at the same moment, it's a shared blip: no alert, not counted against uptime, and a grey mark on the bar. Still not answering at the retry, it goes amber and red as usual. The Overview's **Missing checks together** panel lists the groups.

![A receiver's page: how it's connected (from UniFi), and the devices it misses checks with](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/ir-device.png)

### Presets

Tick presets in the Add/Edit form. They're grouped as below, with a search box. In the Configuration tab, use the preset's name in a `checks:` list, e.g. `[dc, fileserver, tcp:5985]`. Ports are each product's defaults; if yours differs, use a [custom check](#custom-checks). A target listed twice is only checked once.

| Preset | Name | Checks |
|---|---|---|
| **Windows & Microsoft** | | |
| `dc` (or `domain`) | Domain controller: DNS, Kerberos, LDAP, SMB and Global Catalog | DNS 53 · Kerberos 88 · LDAP 389 · SMB 445 · GC 3268 |
| `dns` | DNS server | TCP 53 |
| `ldap` | LDAP | TCP 389 |
| `ldaps` | LDAPS (secure LDAP) | TCP 636 |
| `fileserver` (or `smb`, `file`) | File server: File server (SMB) | TCP 445 |
| `rds` (or `rdp`, `terminal`) | Remote Desktop: Remote Desktop / Terminal Server | TCP 3389 |
| `sql` (or `mssql`) | SQL Server | TCP 1433 |
| `iis` | IIS (HTTP) | http:80/ |
| `iis-https` | IIS (HTTPS) | https:443/ |
| `sharepoint` | SharePoint | https:443/ |
| `exchange` (or `owa`) | Exchange | OWA https:443/owa · SMTP 25 |
| `wsus` | WSUS | TCP 8530 |
| `adfs` | AD FS | https:443/FederationMetadata/2007-06/FederationMetadata.xml |
| `adcs` (or `certsrv`) | Certificate Services: Certificate Services web enrolment (/certsrv) | http:80/certsrv/ |
| `configmgr` (or `sccm`, `mecm`) | ConfigMgr management point: ConfigMgr / SCCM management point | http:80/sms_mp/.sms_aut?mplist |
| `kms` | KMS: KMS activation | TCP 1688 |
| `winrm` | WinRM: WinRM / PowerShell remoting | TCP 5985 |
| `veeam` | Veeam Backup & Replication | TCP 9392 |
| `rdweb` | RD Web Access: Remote Desktop Web Access page (/RDWeb) | https:443/RDWeb/ |
| `rdgateway` (or `rdgw`) | RD Gateway: Remote Desktop Gateway (HTTPS 443) | TCP 443 |
| **Databases** | | |
| `mysql` (or `mariadb`) | MySQL / MariaDB | TCP 3306 |
| `postgres` (or `postgresql`, `pgsql`) | PostgreSQL | TCP 5432 |
| `mongodb` (or `mongo`) | MongoDB | TCP 27017 |
| `redis` | Redis | TCP 6379 |
| `oracle` | Oracle | TCP 1521 |
| `elasticsearch` (or `elastic`) | Elasticsearch | http:9200/ |
| `influxdb` (or `influx`) | InfluxDB | http:8086/ping |
| **Mail & files** | | |
| `smtp` | SMTP: SMTP relay or mail server | TCP 25 |
| `imap` | IMAPS: IMAP over TLS | TCP 993 |
| `pop3` | POP3S: POP3 over TLS | TCP 995 |
| `ftp` | FTP | TCP 21 |
| `nextcloud` | Nextcloud | https:443/status.php |
| **Remote access** | | |
| `ssh` (or `sftp`) | SSH / SFTP | TCP 22 |
| `vnc` | VNC | TCP 5900 |
| `telnet` | Telnet: Telnet (switches, old kit) | TCP 23 |
| **Virtualisation & storage** | | |
| `proxmox` (or `pve`) | Proxmox VE | https:8006/ |
| `pbs` | Proxmox Backup Server | https:8007/ |
| `esxi` (or `vmware`) | VMware ESXi | https:443/ |
| `vcenter` | VMware vCenter | https:443/ui/ |
| `synology` (or `dsm`) | Synology DSM | https:5001/ |
| `qnap` | QNAP QTS | http:8080/ |
| `truenas` | TrueNAS | https:443/ |
| `unraid` | Unraid | http:80/ |
| `portainer` | Portainer | https:9443/ |
| **Network & infrastructure** | | |
| `unifi` | UniFi controller (8443): UniFi Network, old self-hosted controller | UniFi https:8443/ · Inform 8080 |
| `unifi-os` | UniFi OS console: UniFi OS console, e.g. Cloud Key or UDM | https:443/ |
| `unifi-os-server` | UniFi OS Server: UniFi OS Server, self-hosted | UniFi https:11443/ · Inform 8080 |
| `idrac` (or `ilo`, `bmc`, `ipmi`) | iDRAC / BMC: Dell iDRAC or another server management controller | https:443/ |
| `hpilo` (or `ilo3`, `ilo4`) | HPE iLO health: HPE iLO 3 or iLO 4: drives, fans, temperatures and power supplies (needs an iLO login) | health, with an iLO login (see [HPE iLO](#hpe-ilo)) |
| `pihole` (or `pi-hole`) | Pi-hole | DNS 53 · Pi-hole http:80/admin/ |
| `adguard` | AdGuard Home | DNS 53 · AdGuard http:80/ |
| `npm` | Nginx Proxy Manager | http:81/ |
| `squid` | Web proxy: Squid or another web proxy | TCP 3128 |
| `printer` | Printer: Network printer (raw printing on 9100) | TCP 9100 |
| `omada` | TP-Link Omada controller: TP-Link Omada software controller | https:8043/ |
| `mikrotik` (or `winbox`) | MikroTik (Winbox): MikroTik router or switch (Winbox port) | TCP 8291 |
| `openfire` (or `xmpp`, `jabber`) | Openfire / XMPP chat: Openfire or another XMPP chat server, and Openfire's admin console | XMPP 5222 · Openfire admin http:9090/ |
| `snmp` | SNMP: Switch ports and PoE, NAS disks and RAID, UPS battery and power, printer supplies (e.g. Netgear, Buffalo, APC) | snmp:device |
| `cert` | Certificate expiry: Warns before the HTTPS certificate on 443 expires | cert:443 |
| `syslog` | Syslog: Keep this device's log messages and alert on errors | syslog:device |
| `camera` (or `nvr`, `rtsp`) | Camera / NVR: IP camera or NVR (RTSP) | TCP 554 |
| `onvif` (or `tapo`) | ONVIF camera: IP camera with RTSP and ONVIF, e.g. TP-Link Tapo | RTSP 554 · ONVIF 2020 |
| `voip` (or `sip`, `ata`, `pbx`, `phone`, `asterisk`, `freepbx`, `3cx`) | VoIP / SIP: VoIP phone, ATA or PBX (SIP on UDP 5060) | sip:5060 |
| `ata2` (or `spa112`, `spa122`) | Two-line ATA: Two-line ATA, e.g. Cisco SPA112/122 (SIP lines 1 and 2) | Line 1 sip:5060 · Line 2 sip:5061 |
| `starlink` (or `dishy`, `satellite`) | Starlink dish: online, outages, obstructions, latency, drops, throughput and the dish's own alerts; see [Starlink](#starlink) | starlink:device |
| **Home & automation** | | |
| `homeassistant` (or `ha`) | Home Assistant | http:8123/ |
| `nodered` (or `node-red`) | Node-RED | http:1880/ |
| `mqtt` (or `mosquitto`) | MQTT broker: MQTT broker, e.g. Mosquitto | TCP 1883 |
| `frigate` | Frigate NVR | http:5000/api/version |
| `zigbee2mqtt` (or `zigbee`) | Zigbee2MQTT: Zigbee2MQTT web interface | http:8080/ |
| `zwavejs` (or `zwave`) | Z-Wave JS UI: Z-Wave JS UI web interface | http:8091/ |
| `esphome` | ESPHome dashboard | http:6052/ |
| `hue` | Philips Hue bridge | http:80/api/config |
| `shelly` | Shelly device: Shelly relay, plug or sensor | http:80/shelly |
| `neohub` (or `heatmiser`, `neostat`) | Heatmiser neoHub: Heatmiser neoHub local API (secure WebSocket on 4243, always on) | TCP 4243 |
| `vaultwarden` (or `bitwarden`) | Vaultwarden | http:80/alive |
| `paperless` | Paperless-ngx | http:8000/ |
| `uptimekuma` (or `kuma`) | Uptime Kuma | http:3001/ |
| **Media** | | |
| `plex` | Plex | http:32400/identity |
| `jellyfin` | Jellyfin | http:8096/health |
| `jellyfin-api` | Jellyfin health (API key) | version, restart, updates, failed tasks and streams; see [Jellyfin](#jellyfin) |
| `sonarr-api`, `radarr-api`, `lidarr-api`, `readarr-api`, `prowlarr-api`, `bazarr-api`, `sabnzbd-api`, `ombi-api`, `overseerr-api` | Sonarr (API key), Radarr (API key)... | health, queue, free space, updates, requests; see [Download and request apps](#download-and-request-apps) |
| `plex-api` | Plex (token) | version, updates and what's playing, by whom; see [Plex](#plex) |
| `emby` | Emby | http:8096/emby/System/Info/Public |
| `immich` | Immich | http:2283/api/server/ping |
| `audiobookshelf` | Audiobookshelf | http:13378/ |
| `navidrome` | Navidrome | http:4533/ |
| `tautulli` | Tautulli | http:8181/ |
| `overseerr` (or `jellyseerr`) | Overseerr / Jellyseerr | http:5055/api/v1/status |
| `ombi` | Ombi | http:5000/ |
| **Downloads** | | |
| `sonarr` | Sonarr | http:8989/ping |
| `radarr` | Radarr | http:7878/ping |
| `lidarr` | Lidarr | http:8686/ping |
| `prowlarr` | Prowlarr | http:9696/ping |
| `sabnzbd` | SABnzbd | http:8080/ |
| `qbittorrent` | qBittorrent | http:8080/ |
| `transmission` | Transmission | http:9091/transmission/web/ |
| **Monitoring & development** | | |
| `grafana` | Grafana | http:3000/api/health |
| `prometheus` | Prometheus | http:9090/-/healthy |
| `gitea` (or `forgejo`) | Gitea / Forgejo | http:3000/api/healthz |
| `jenkins` | Jenkins | http:8080/login |
| **Other** | | |
| `http` | Web server (HTTP) | http:80/ |
| `https` | Web server (HTTPS) | https:443/ |

**SNMP**, **Syslog** and **Certificate expiry on HTTPS (443)** are also under Network in the form; see [Watching devices](#watching-devices) and [Certificate expiry](#certificate-expiry).

### Custom checks

| Form | Example | Checks |
|---|---|---|
| `tcp:PORT` | `tcp:5985` | The port accepts a connection |
| `http:PORT/path` | `http:8080/status` | A web request to this device |
| `https:PORT/path` | `https:443/owa` | The same over HTTPS |
| Full URL | `https://mail.example.local/owa` | A specific URL, e.g. a virtual host or load-balanced name |
| `cert:…` | `cert:8443` | A certificate's expiry; see [Certificate expiry](#certificate-expiry) |
| `sip`, `sip:PORT` | `sip:5062` | A SIP service; see [VoIP](#voip-phones-atas-and-pbxs-sip) |
| `ping:HOST`, `tcp:HOST:PORT` | `ping:203.0.113.5` | Another address of this device; see [Other addresses](#other-addresses) |
| `ha:ENTITY` | `ha:sensor.ap_cpu>90` | A Home Assistant sensor; see [Home Assistant sensors](#home-assistant-sensors) |
| `reading:SOURCE.READING` | `reading:starlink.latency>100` | One of an integration's readings as its own chip; see [Readings as chips](#readings-as-chips) |
| `Label=` prefix | `SQL Reporting=tcp:50123` | Any of the above with your own label |

**Web checks** pass on any response below 500:

- A 401 from Windows authentication, or a 302 redirect to a login page, still means the app is answering.
- A 5xx (such as the 503 from a stopped IIS app pool), a timeout or a refused connection fails.
- Redirects aren't followed. Only the status line is read, so devices that send untidy headers are fine.
- HTTPS checks only test whether the service answers, so they accept self-signed or expired certificates, 1024-bit keys, TLS 1.0 and old ciphers. That covers older kit such as Dell iDRAC 6.
- For `http:PORT/…` and `https:PORT/…` checks (including presets), if the port answers but not with that protocol, the other one is tried and used from then on. The chip then shows "via https". For example, Plex set to "Secure connections: Required" only answers HTTPS on 32400. Full-URL checks always use exactly the scheme you gave.

**SQL named instances** usually listen on a dynamic port. Use `tcp:<port>` with the instance's actual port instead of the `sql` preset.

### Certificate expiry

Tick **Certificate expiry on HTTPS (443)** under Network, or add custom checks:

- `cert:8443`: the certificate on another port of this device.
- `SMTP=cert:25`: mail ports use STARTTLS (25 and 587 SMTP, 110 POP3, 143 IMAP, 21 FTP), so mail servers' SMTP certificates can be checked.
- `cert:mail.example.com:443`: a certificate on another name or address. The name is also sent as SNI, so the right certificate is picked on a server that has several.

The check reads whatever certificate the service presents; internal and self-signed ones count. It's green while more than `cert_warn_days` (30) are left, amber within that, and red within `cert_crit_days` (7) or once expired. Red notifies, and so does renewal if `notify_recovery` is on. The chip shows the expiry date, days left, the name on the certificate and who issued it. If the certificate can't be read (port closed, not TLS), the check goes amber and says why.

**Old TLS and weak ciphers** (`cert_weak_tls`, on by default): once a day, the check also asks the service whether it still accepts SSL 3, TLS 1.0 or TLS 1.1, or cipher suites that are weak in themselves (RC4, 3DES, DES, NULL, EXPORT, anonymous), and goes amber if it does, saying which, for example *still accepts TLS 1.0 and 3DES (TLS_RSA_WITH_3DES_EDE_CBC_SHA): turn these off on the server*. Rollcall writes its own TLS hello for each (Python's TLS can't even offer the oldest of them) and reads only the server's reply: no handshake is completed and nothing else is sent. CBC suites with SHA-1 aren't flagged on their own. For what each computer allows, rather than one service, see [Old TLS and weak ciphers on the computers](#old-tls-and-weak-ciphers-on-the-computers).

### VoIP phones, ATAs and PBXs (SIP)

Tick **VoIP / SIP** to check a device's SIP service on UDP 5060. For two-line adapters such as the Cisco SPA112/122, tick **Two-line ATA**: Line 1 is UDP 5060 and Line 2 is UDP 5061. For another port, use `sip:PORT`, e.g. `Line 3=sip:5062`, or `sip:HOST:PORT` for another address.

![A two-line ATA with both SIP lines answering](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/sip.png)

Each check sends a SIP OPTIONS request, the standard "are you there?" message, and any SIP reply counts as up:

- Replies such as 404 Not Found or 401 Unauthorized are normal, because the request isn't addressed to a real number. The chip says e.g. `SIP answering (404 Not Found, normal for this probe) · Cisco/SPA122-1.4.1(SR5)`.
- No reply goes red (after two checks, like other checks). A 5xx error from the device is amber.
- **"Nothing listening on UDP 5060 (refused)"** means the device answered, but SIP isn't on that port. Rollcall then tries the common SIP ports (5061–5065, 5070, 5080, 5160, 5161) and says where SIP answers, e.g. "change this check to sip:5062". Providers that use high, non-standard ports need the port setting by hand. On Cisco ATAs it's under **Voice → Line 1 → SIP Port**.
- **"No SIP reply"**: the device may only accept SIP from its provider ("Restrict Source IPs" on Cisco ATAs), or use TCP/TLS. Turn the restriction off, or rely on ping and syslog.
- A line with no account set up may not listen at all, so only tick the lines you use.

This shows the SIP service is running, not that the line is registered with your provider. For registration alerts, send the device's syslog to Rollcall; see [SIP line registration](#sip-line-registration-cisco-spa-atas). SNMP on SPA112/122 adapters gives only uptime, restarts and the network port.

### Other addresses

A firewall, router or multi-homed server can have more than one address worth watching, e.g. a WAN IP and an internal IP. Under **Other addresses** in Edit, add each one with a name (e.g. *WAN*), the IP address or hostname, and optionally ports to check there (e.g. `443, 4444`).

- The main address still decides whether the device is up or down. The other addresses are checked while it answers, each with its own chip. One that stops replying turns the device **Degraded** (amber at the first miss, red if it's still missing at the next check).
- **Up if any address answers** (under Other addresses) turns that round, for a laptop or phone that's on the network over Wi-Fi one moment and on a VPN range the next. When the main address doesn't answer, Rollcall pings the others in turn: if one replies, the device is up, its line says which (*via VPN (10.0.9.5)*), and its port and web checks go to that address. Other addresses that aren't answering are shown greyed, not red. It's down only when none of them answer. (For devices checked from Rollcall itself; a device checked through an agent or a relay is decided by that.)
- **Ignore single missed checks**: for a device that sometimes misses one check (Wi-Fi devices that doze, for example). One miss is re-checked straight away and isn't shown amber or counted against its uptime. If it's still not answering at the retry, it goes amber, then red, and the first miss counts after all.
- Syslog from any of the device's addresses is matched to it.
- They're stored as checks, so you can also type them as custom checks: `WAN=ping:203.0.113.5` and `WAN 443=tcp:203.0.113.5:443`. IPv6 addresses go in brackets: `ping:[2001:db8::1]`.

### Home Assistant sensors

Any Home Assistant sensor can be a check on a device. For example, the UniFi Network integration's CPU and memory sensors for an access point can sit alongside its ping. The chip shows the current value, e.g. **CPU 12%**.

In **Edit**, search under **Home Assistant sensors** (the search starts with the device's name) and choose **Add**. CPU and memory are added as "problem above 90%", temperatures above 80; anything else just needs to be available. Edit the line under **Custom checks** to change it:

| Check | Meaning |
|---|---|
| `CPU=ha:sensor.office_ap_cpu_utilization>90` | Amber, then red (two checks in a row) while CPU is over 90 |
| `Memory=ha:sensor.office_ap_memory_utilization>=85` | The same for memory at 85% or more |
| `ha:sensor.office_ap_state!=Connected` | Red when the state is anything but Connected |
| `ha:binary_sensor.nas_status` | Only needs to exist and not be unavailable |

The condition describes the problem. Operators are `>` `>=` `<` `<=` `=` `!=`. A sensor that's `unavailable` or missing also counts as failing. Sensor checks run with the ping, and pause while the device is down or paused. Some UniFi sensors are disabled by default in Home Assistant; enable them on the device's page first.

A sensor or reading you've added says **Added** in that search, with a **Remove** button beside it (1.144); the ✕ on its line in the list of checks does the same.

To bring in *all* of a device's entities at once, link its Home Assistant device instead; see [Linked Home Assistant devices](#linked-home-assistant-devices).

### Readings as chips

Any reading from a device's integrations can be its own chip on the row, with its value (e.g. **Latency 31.5 ms**), and optionally a limit that makes it a problem. Past the limit it's amber, then red (two checks in a row), and alerts like any other check. Readings come from the integration's own check on the same device, so nothing extra is asked of it.

In **Edit**, tick **Add readings as chips**: it lists what this device's integrations read now, with their current values, and **Add** puts one under **Custom checks** with a suggested limit, where you can change or remove it. (It's there once the device is saved and its integration has been read.)

| Source | Readings |
|---|---|
| Starlink | latency, pings dropped, download, upload, obstructed (% of the time), sky blocked (% of the sky seen, from the obstruction map), uptime, rotation off and elevation off (degrees from where the dish wants to point), Ethernet speed, signal, update waiting |
| Jellyfin, Plex | streams, transcoding, users watching, failed tasks (Jellyfin), update available |
| iLO | power (W), each temperature, each fan's speed |
| UPS (SNMP) | battery charge, runtime, load, battery temperature, input voltage, on battery |
| Fire TV | CPU, memory free, storage free, Wi-Fi signal and link speed, uptime, temperature, disabled apps, apps installed, sideloaded apps and how many aren't running, screen, app in front, Fire OS version, security patch age |
| Linked Home Assistant devices | their sensors, added as [Home Assistant sensor](#home-assistant-sensors) checks |

| Check | Meaning |
|---|---|
| `Rotation=reading:starlink.rotation_off>15` | Alerts when the dish is more than 15° off the direction it wants to face (knocked, or the mount moved) |
| `Latency=reading:starlink.latency>100` | Alerts while latency is over 100 ms |
| `Download=reading:starlink.download<20` | Alerts while download is under 20 Mb/s |
| `reading:ups.runtime<10` | Alerts when the UPS has under 10 minutes left |
| `reading:jellyfin.streams` | Just shows the number of streams |

The condition describes the problem, with the same operators as Home Assistant sensors. A reading the integration hasn't read yet isn't a problem in itself: the integration's own check says why.

---

## Watching devices

### SNMP

![A UPS read over SNMP: battery, runtime, load and its network port](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/snmp.png)

For network kit you can't install an agent on, tick **SNMP** (under Network) when adding or editing the device, and choose the version:

- **v3** (recommended where supported): create a read-only SNMP v3 user on the device and enter its user name, authentication protocol and password, and privacy (encryption) protocol and password.
  - Authentication: MD5, SHA, SHA-224, SHA-256, SHA-384 or SHA-512. Privacy: DES, AES-128, AES-192 or AES-256. SHA with AES-128 is the most widely supported pair.
  - AES-192 and AES-256 use the same key extension as Net-SNMP (Blumenthal). Devices using Cisco's variant aren't supported.
  - Passwords are 8 characters or more. Requests are signed, replies are checked, and with privacy everything is encrypted.
- **v2c**: turn on SNMP v2c on the device with a read-only community and enter the same name here. It's case-sensitive; a TeraStation's default is `TeraStation`. The community travels unencrypted.
- **v1**: for older kit that ignores v2c requests, such as first-generation APC Network Management Cards (AP9606, AP9617, AP9618, AP9619). It's set up like v2c. If a device answers `snmpwalk -v1` but not `-v2c`, choose this.

Whichever version you use, the device must allow Home Assistant's IP address. APC cards call this the *NMS IP*: use Home Assistant's address, or `0.0.0.0` for any.

Rollcall reads the device at every check while it answers ping. The **SNMP** tab in Details shows what it found:

- **Ports** (any switch): every physical port, with its description, speed and error counts. Tick **Alert** for ports that should always be up (uplinks, servers, access points): they go red if they drop, and amber if someone disables them. Other ports are just shown, so desktops going off at night don't alert. The list of ports, with their names and descriptions, is re-read every 6 hours (each check only fetches the live values, which older switches cope with better); after renaming or describing a port on the switch, press **Check now** in Details to see it straight away.
- **PoE** (switches with the standard PoE MIB, e.g. Netgear GS516TP): power used against the budget, amber at the switch's own alert threshold. A port in a PoE fault is red. A port's overload, short-circuit or power-denied count going up is amber. A PoE supply that's off or faulty is red.
- **Buffalo TeraStation** (detected automatically): each disk's status and SMART health, RAID arrays and how full they are (amber at 90%, red at 97%), and the errors the NAS reports itself. A degraded or removed disk is red; a removed hot spare or a SMART warning is amber.
- **UPS**: APC Network Management Cards are detected automatically. Other makes' network cards (Eaton, CyberPower, Riello, Socomec, Vertiv, Tripp Lite…) are read through the standard UPS-MIB. It shows output status, battery charge, runtime left, load, input and output voltage, battery temperature, when the battery was last replaced, the last self-test and runtime calibration, model, serial and firmware.
  - **Red:** on battery (with how long and the runtime left), output off, battery low or faulty, battery needs replacing, a failed self-test, under `ups_runtime_crit_minutes` (5) of runtime, or load at 95% or more.
  - **Amber:** under `ups_runtime_warn_minutes` (15) of runtime, load at or over `ups_load_warn` (80%), on bypass (the load isn't protected), or a battery over 40 °C.
  - Other makes' alarms (fan or fuse failure, charger failed, overload…) are shown, and the serious ones go red.
  - **Limits for one UPS:** under the UPS section in its SNMP details, **Change** sets that UPS's own runtime and load limits, e.g. a longer runtime warning for a large battery bank. Blank goes back to the add-on's setting, and 0 minutes turns a level off. It applies straight away, without restarting the add-on. Only Home Assistant admins can change it.
- **Printers** (most network printers, through the standard Printer MIB; detected from the maker or description, e.g. HP, Brother, Canon, Epson, Kyocera, Lexmark, Ricoh, Xerox, Konica Minolta). It shows each toner or ink cartridge with its colour and level, plus drums, fusers and waste toner boxes. It also shows the paper trays, the page count, the printer's status and error flags, what its front-panel display says, and its own alerts.
  - **Amber:** a supply at `printer_supply_warn` (10%) or less, a waste toner box nearly full, or the printer reporting no paper, door open, offline, service requested, a missing supply, or an output tray full.
  - **Red:** a paper jam.
  - Some printers report only "some left" for third-party cartridges, so those can't alert on level.

  ![A colour laser printer read over SNMP: toner levels, drum, waste box, trays and its display](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/printer.png)
  - A power cut goes red at the check after it's seen. If you need to know about power cuts quickly, shorten `interval`.
- **Sophos Firewall VPNs** (SFOS: XG and XGS; detected automatically): each IPsec connection with its type and status. A connection switched on in the firewall goes red if it's down, and amber if it's only partly up (some of its networks are down). Connections switched off in the firewall are just shown. Untick **Alert** for one that's only up when it's needed (e.g. a supplier's on-demand tunnel), so it never alerts.
  - On the firewall, turn on SNMP under **Administration → SNMP** (an agent with v3, or a v2c community), and allow SNMP from Home Assistant's address on the zone it uses (**Administration → Device access**).
  - If a second connection drops while the firewall is already red, it gets its own alert, and with `notify_recovery` on you hear when each comes back.
  - Sophos UTM isn't supported: it's end of life and doesn't have this table.
- **Sophos Firewall: the rest** (from the firewall's own MIB; each XG shows what it answers for, so older SFOS and smaller models show less):
  - **Firewall**: model, firmware, disk, memory and swap use, users signed in to the captive portal, CPU and NPU temperature, fans, power supplies, and the IPS and web category versions. The disk over 90% full goes amber (over 95% red); a power supply that's down goes red. CPU and NPU temperatures get graphs.
  - **Licences**: each licence and subscription, its status and when it expires (read every 6 hours). They also count on the Overview's **Certificates and licences** card.
  - **Services**: the state of each of its 21 services. A service that's dead or frozen goes amber; stopped is normal for features you don't use (POP3, FTP and so on).
  - **High availability**, when it's on: this unit's and its peer's state, and load balancing. A faulty unit goes amber.
- **Addresses** (any SNMP device that has them, read every 5 minutes): each interface's IPv4 and IPv6 addresses, with how it got each one (set by hand, DHCP, or SLAAC from the line's own prefix), marked public or carrier-grade NAT. Loopback and link-local addresses are left out.
  - **For dynamic DNS:** each interface's public or carrier-grade NAT address is also a Home Assistant sensor, e.g. `sensor.ping_monitor_fw01_ipv6_port5`, and is in the API. When a line's prefix changes, the sensor changes within 5 minutes, so an automation can update a DNS record. Rollcall doesn't change DNS itself.
- **Dell iDRAC** (detected automatically): the server's overall health from the iDRAC, under **System**. A non-critical problem is amber; critical or non-recoverable is red. iDRAC7 and later also give storage health and whether the server is powered on (powered off is amber). An iDRAC6 only reports overall health and has no network interfaces to list, so it shows no Ports.
  - **iDRAC 7 and later: sensors and storage.** A **Server (iDRAC)** section shows the model, service tag and iDRAC firmware, with tiles for power draw, inlet and exhaust temperature and power supplies, then the RAID controller with each virtual and physical disk, the power supplies, fans (RPM), every temperature sensor with its warning and critical levels, and memory. They're read from the iDRAC every 5 minutes, over the SNMP you've already set up; no user name or password.
  - **Each part alerts on its own**, by name, e.g. **Drive Physical Disk 0:1:2: Critical**, **Temperature Inlet Temp: 39.5°C (limit 38°C)** or **Fan3**, at the iDRAC's own warning and critical levels, and can be acknowledged or ignored on its own like any SNMP problem. The overall **System** status only shows when nothing more particular says why.
  - **Graphs:** power draw and each temperature, kept like an agent's CPU and disk history (**Graph** next to each).
  - **Paired with its server.** A Dell server with an agent is paired with the iDRAC that reports its service tag (the agent sends the server's serial number, which on a Dell is the service tag). Or choose it in the server's **Edit** under **Management controller** (**None** never pairs it). Paired:
    - the server's row says **iDRAC SRV01-iDRAC** with its status, and the iDRAC's says **iDRAC of SRV01**;
    - the server's details have a **Management controller** section: its health, power, power draw, inlet temperature, problems, and a link to its web page;
    - when the server stops answering, the alert says what the iDRAC says: **Powered off (iDRAC)**, or that it's powered on, so hung or off the network. The iDRAC's own "Server: powered off" isn't repeated;
    - the iDRAC's alerts are listed with the server's, under the server's name, in **Alerts**.
- **Sophos RED** (Remote Ethernet Device): each RED shows in **Ports** as `reds1`, `reds2` and so on, marked RED. The firewall always reports a RED's interface as up, even with the RED unplugged, so Rollcall goes by what it receives instead. A connected RED sends a keepalive every 15 seconds, so a RED interface that has received nothing since the previous check (at least 45 seconds earlier) shows **Disconnected**. Tick **Alert** on it to go red and be told when that happens, and when it's back. It takes up to two checks to notice (about 10 minutes with the default 5-minute interval).

![A Sophos firewall over SNMP: its IPsec connections, one down and one partly up, and its RED connected](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/firewall.png)

![More of a Sophos firewall: model, disk, memory, temperatures, fans and power supplies, and its licences with when each expires](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/firewall-more.png)
- **CPU and memory**: devices that have the standard HOST-RESOURCES-MIB (Linux-based kit such as NAS units, the Windows SNMP service, and others), and Cisco and Juniper kit, show CPU and Memory tiles at the top of the SNMP tab, with a small graph of the last 24 hours, like an agent's. Memory leaves out Linux's cache and buffers, which aren't really in use. Kit without it (many switches, UPS cards and printers) just doesn't show them. Only asked of devices that answered for their own uptime, since some switches stall when asked for things they haven't got.
- **Restarts**: amber for an hour after the device restarts. If it was planned or expected, choose **Acknowledge** next to it (SNMP tab or Overview, admins and editors). That clears the warning for that restart only; a later restart still shows. Devices that don't report their own uptime (many switches, APC cards) count a restart of their SNMP service or management card too.
- **Acknowledging a problem:** any other problem SNMP finds can be acknowledged from **Checks** in the SNMP details, e.g. a server that's meant to be powered off, or a known non-critical fault waiting for a part. It's greyed out and stops counting, so the device can go green, for as long as it stays the same or better (its figures may change, e.g. a UPS's runtime). If it gets worse (amber to red, e.g. non-critical to critical) it shows and alerts again, and the acknowledgement is dropped. If it clears and later comes back, it alerts again too. **Undo** takes an acknowledgement back.
- **Ignoring a problem on one device:** for something that's normal for that device every time, e.g. **Server: powered off** on the iDRAC of a server that's only on some of the time, choose **Ignore** next to it in **Checks**. It never alerts on that device again, whether or not it clears and comes back, and the device stays green. It stays listed, greyed out ("ignored on this device"), and while it isn't showing, **Checks** lists it under **Ignored on this device**. **Stop ignoring** makes it alert again. Other devices aren't affected, and other problems on the same device still alert.

Problems go red, and notify, only if they're still there at the next check, so a port bouncing once doesn't alert. Warnings stay amber and don't notify. If the device stops answering SNMP (wrong community, SNMP turned off), the SNMP check goes red but the device stays up while it answers ping.

Communities and v3 passwords aren't shown on the dashboard; leaving them blank when editing keeps the saved ones. They are included in exports, so keep export files safe.

#### Cisco and Juniper

Any switch or router gets the standard SNMP readings (ports, traffic, errors, PoE). Cisco and Juniper kit, recognised by its SNMP object ID, also gets what its own MIBs say about the box, in a **Cisco** or **Juniper** section of the SNMP tab:

- **Cisco:** CPU (1 and 5 minutes) and memory pools; fans, power supplies and temperatures (CISCO-ENVMON, or ENTITY-SENSOR on Nexus and newer IOS XE); a stack's members, their roles and whether the stack ring is redundant; whether the running configuration has changed since it was saved; and an ASA's failover state.
- **Juniper:** CPU, memory and temperature for each component (routing engines, FPCs), routing engine redundancy, the chassis's yellow and red alarms, and its parts (FRUs).
- **Both:** BGP and OSPF neighbours and their state.
- **Red:** a fan, power supply or temperature critical or shut down, a stack member not ready, an ASA pair with no active unit, a Juniper component down, or a red chassis alarm. **Amber:** a warning from any of those, a stack ring that isn't redundant, unsaved configuration changes, a failover unit in another state, a yellow alarm, a part (FRU) with a problem, a BGP neighbour that isn't established, or CPU or memory at 90% or more. Each device can have its own levels: under the CPU and Memory tiles on its SNMP page, choose **Change** (0 turns one off). A device whose logs also give its free memory, such as a Cisco SPA ATA, has one memory limit for both. Setting memory here also sets its **Memory free** log reading (converted from % used to MB free, using the total its logs give), and setting that reading's limit sets this one.
- Problems can be acknowledged or ignored like other SNMP problems, and readings added as chips.
- Cisco's `%LINK`, `%LINEPROTO` and `%SYS` log messages get hints (see [Syslog](#syslog)).

This was built from Cisco's and Juniper's MIBs and tested against a stand-in, not real kit. If something reads wrongly, `snmpwalk` output from the device (with names and addresses blanked) on a GitHub issue helps.

### Syslog

Rollcall receives syslog on **UDP port 514** of the Home Assistant machine. You can change or turn off the port under the add-on's **Configuration → Network**.

1. Tick **Syslog** (under Network) on the device in Rollcall.
2. Set the device to send its logs to Home Assistant's IP address on that port.

Messages are matched to the device by the address they come from, including its [other addresses](#other-addresses).

The device's **Logs** tab, with the messages themselves, is for admins and editors only (1.140), as log lines can name users, addresses and settings. Everyone sees the Syslog check's status.

- **Logs** in Details shows its messages, newest first, with search and a severity filter. They're kept for `history_days`, up to 20,000 per device.
- **Alert on** (in Edit) sets which messages alert: critical and worse, errors and worse (the default), warnings and worse, or only your words.
  - Critical, alert and emergency messages, and any message containing one of your **Always alert on these words**, go red and notify. Others you alert on go amber.
  - Messages containing one of the **Never alert on these words** are kept but never alert. Use this for harmless noise a device logs at error level.
- **Alerts last 24 hours.** **Acknowledge**, in Logs or on the Overview, clears them now; a new message that alerts sets it off again.
- **Unknown devices.** Messages from devices that aren't in Rollcall, or don't have Syslog ticked, are listed on the Overview under **Syslog from unknown devices**, with a button to add the device or tick Syslog for it. Once you do, the entry goes and its recent messages (up to 200 from the last hour) are filed in the device's log. Older ones aren't kept.
- **Rate limit.** Each device can send up to 100 messages a second, with bursts up to 200. Anything above that is dropped, so a chatty device can't fill the database.
- **Trust.** Syslog over UDP isn't authenticated, so anything on your network can send messages that appear to come from a device. Treat syslog alerts as a prompt to look, not as proof. Messages from addresses that aren't devices in Rollcall are only listed, never alerted. If you don't use syslog, turn the port off under the add-on's **Configuration → Network**; if you do, allow UDP 514 at your firewall only from the devices that send it.

#### Sophos Firewall: email and attacks

![A Sophos firewall's Email view: spam it quarantined, with the top senders and reasons](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/firewall-email.png)

A Sophos Firewall (SFOS: XG and XGS) sending its logs by syslog also gets **Email** and **Attacks** views on its **Logs** tab, beside **Messages**, once it has logged any. They're built from the firewall's own key="value" log lines:

- **Email:** mail its email protection logged (Anti-Spam and Anti-Virus, SMTP): time, sender, recipient, subject, reason (e.g. Spam, or the virus found), action (e.g. Quarantine or Reject), size, and the sending server, address and country.
- **Attacks:** what intrusion prevention (IPS) and web server protection (WAF) logged: time, the signature or reason, its classification and priority, the firewall rule, source address and country, destination address and port, victim (client or server) and action (e.g. Detect or Drop).
- Each has a search box, counts per day, and the top senders and reasons, or the top sources and signatures.
- Kept for `history_days`, separately from the messages, so a busy firewall's traffic log doesn't push them out.
- Senders, recipients and subjects are personal data, so only Home Assistant admins and editors see these views.
- They don't alert; the Messages view's **Alert on** settings still apply to the lines themselves.
- In SFOS, add Home Assistant as a syslog server (**System services → Log settings**) and tick the Anti-Spam, Anti-Virus, IPS and WAF logs.

#### Readings from its logs

Some devices report readings in their routine log messages. Rollcall picks these out and shows them at the top of the **Logs** tab, and as tiles on the Overview: the latest value, the range and a small graph over 24 hours, and when it was last reported.

![A NAS's Logs tab: temperatures, fan, time sync and firmware picked out of its syslog](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/syslog.png)

| Device | Readings |
|---|---|
| Buffalo TeraStation and LinkStation | Temperatures (`temp0`, `temp1`…, as the NAS names them) and fan speed and mode, from `fanctld.sh`; whether the last time sync (NTP) worked; the last firmware check that found it up to date |
| Small Linux devices logging `MemFree:` / `MemTotal:` (e.g. Cisco SPA ATAs) | Memory free, against the total |
| Anything logging a kernel boot banner (`Linux version …`, or `System started:` on Cisco SPA ATAs) | When it last started |
| Cisco SPA ATAs with voice debug on | Each line's SIP registration (see below) |

The readings are worked out from the stored messages, so nothing extra is kept. They only show while the device keeps sending them.

**Name / alert** (admins and editors) gives a reading a name and alert limits. For example, call `temp0` "CPU" and make it amber over 85 and red over 95.

- Temperatures alert above their limits; fan speed and free memory alert below theirs.
- A reading over its limit shows on the device's **Syslog** check, its tile and **Needs attention**. Red notifies.
- It clears by itself once the reading is back within the limit, so it doesn't need acknowledging.
- A reading that hasn't been reported for an hour isn't judged. Without limits, readings don't alert.

#### SIP line registration (Cisco SPA ATAs)

To track whether each phone line is registered with your provider:

1. On the adapter, set **Voice → System → Debug Server** to Home Assistant's IP (port 514), and **Debug Level** to 3.
2. Set **Voice → Line N → SIP Debug Option** to `1-line` for each line in use.
3. Tick **Syslog** for the device in Rollcall.

The adapter then logs each registration (`[0]RegOK. NextReg in 594`) and each failure (`RegFail`). Each line shows in the Logs tab and Overview, e.g. "Line 1 registration (sip.provider.example): registered".

The **Syslog** check goes red, and notifies, when:

- a registration fails and the adapter hasn't recovered within a minute; or
- a line hasn't registered again well after it was due, while the adapter is still logging. If the adapter goes silent altogether, ping and the SIP check catch that instead.

It turns green again when the line registers. Tip: add `getOptRdata` to the adapter's **Never alert on these words**, because its mDNS service logs that harmless error constantly.

### HPE iLO

For HPE servers with **iLO 3** or **iLO 4**, Rollcall can log in to the iLO and read the server's health: each drive, fans, temperatures and power supplies. Add the iLO as a device, using the iLO's own address, tick **HPE iLO health** (`hpilo`) and enter an iLO user name and password. In the iLO, create a user with only the **Login** privilege: Rollcall only reads.

- It's read every 5 minutes over HTTPS, using HPE's RIBCL interface (an HTTPS POST to `/ribcl`), which both iLO 3 and iLO 4 have. The iLO's self-signed certificate and older TLS are accepted, and Rollcall uses TLS 1.2 at most with it, which older iLO firmware needs.
- An **iLO** tab in Details shows the power state, inlet temperature, each problem found, then:
  - **Storage:** each Smart Array controller with its cache, each logical drive with its RAID level, and each physical drive. iLO 4 reports drives when HPE's Agentless Management Service is installed on the server (it comes with HPE's Service Pack for ProLiant). iLO 3 lists drive bays on servers that have a drive backplane.
  - power supplies, fans and temperature sensors with their limits, and the iLO's own **Health at a glance**.
- **Red:** a failed drive, fan or power supply, a controller or other part that has failed, or a temperature at its critical limit. Like SNMP, a new failure is read again at the next check and goes red (and notifies) only if it's still there.
- **Amber:** a drive predicting failure or rebuilding, a degraded logical drive, a temperature over its caution limit, fans or power supplies no longer redundant, memory or processors degraded, and the server powered off. A server with a single power supply is never counted as not redundant.
- **Acknowledge** and **Ignore** work as for SNMP: acknowledged, a problem stops counting while it's there and no worse; ignored, it never alerts on that server.
- **Paired with its server**, as an iDRAC is (see [SNMP](#snmp)): the iLO reports the server's serial number, and a server whose agent sends the same one is paired with it automatically, or choose it in the server's **Edit** under **Management controller**. The server's row says **iLO** and the iLO's name, its details get a **Management controller** section (health, power, power draw, inlet temperature, problems), a server that stops answering says **Powered off (iLO)** when the iLO says so, and the iLO's alerts are listed under the server's.
- If the iLO turns the user name or password down, the check goes amber and Rollcall waits 30 minutes before trying again, so the iLO's log doesn't fill with failed logins.
- iLO 2 and earlier, and iLO 5 and later, aren't supported by this check. The `idrac` preset (or `ilo`) still checks that any management controller's web page answers.

### VMware

ESXi hosts, vCenter Server and the Aria appliances, read with a read-only account. Choose the **VMware ESXi / vCenter health** preset (or one of the **VMware Aria** ones) and enter the account under **Edit**.

1. Make a user for Rollcall and give it the **Read-only** role: on ESXi under *Host → Actions → Permissions*; on vCenter under *Administration → Access Control → Global Permissions*, with **Propagate to children**.
2. Add the device by the ESXi host's or vCenter's address, tick the preset, and enter the user (e.g. `rollcall@vsphere.local`) and password. Leave **Address** blank for `https://` on the device's address.

Rollcall only reads, every 5 minutes, over HTTPS, and logs out each time. Whether it's an ESXi host or a vCenter is found from its answer.

- **ESXi and vCenter** (the vSphere API): each host's connection, maintenance mode, power, uptime, CPU and memory use, hardware health sensors (temperatures, fans, power supplies, voltages and the overall state), memory, CPU and storage hardware status; each datastore's free space; VMs on, off and suspended (templates left out); clusters with HA and DRS on or off; and triggered alarms.
- **vCenter 7.0 U2 and later** also have a REST API, from which Rollcall reads the appliance's own health (system, load, memory, storage, swap, database storage, software packages), its services, its file-based backup schedule and latest backups, and whether an update is waiting. Older vCenters, or an account that can't use it, just leave that part out.
- **Aria Operations:** the node's status (online), the version, and how many critical and immediate alerts are active. **Aria Automation:** its `/health` page, the version, and that the account can log in. **Aria Operations for Logs:** the version and that the account can log in.
- **The certificate** each one presents is checked for expiry, like the certificate check (`cert_warn_days`, `cert_crit_days`).

| | Amber | Red (and alerts) |
|---|---|---|
| **Hosts** | A yellow sensor or hardware status | A host not responding or disconnected from vCenter; a red sensor or hardware status |
| **Datastores** | Under 10% free | Under 5% free, or not accessible |
| **Alarms** | A yellow alarm | A red alarm. Alarms acknowledged in vSphere don't count |
| **vCenter appliance** | Health yellow or orange; a service set to start automatically that isn't running, or unhealthy | Health red; the latest file-based backup failed |
| **Aria** | Critical alerts in Aria Operations | Aria Operations' node not online; Aria Automation's health page not answering |
| **Certificate** | Expiring within `cert_warn_days` | Within `cert_crit_days`, or expired |

Maintenance mode and a waiting update are shown, never alerted. **Ignore** on a problem's row in the **VMware** tab stops it counting on that device (e.g. a datastore of ISOs that's always nearly full); ignored ones are listed under the table with **Stop ignoring**. If the account is turned down the check goes amber and Rollcall waits 30 minutes before trying again, so it can't lock the account out. VMs, hosts in maintenance, alarms, datastores' free space, temperatures and fans, and the certificate's days left can be added as chips. vSAN's own health checks need VMware's separate vSAN API and aren't read; a vSAN datastore's free space is.

The password is only ever sent to the address it was entered for, and isn't shown again. Built and tested against VMware's own simulator (vcsim) and VMware's documented answers: if something reads wrongly on yours, say so on GitHub.

### OPNsense

OPNsense can be read without an agent, through its own API (the **OPNsense health (API key, no agent)** preset). For pfSense, or to also see disks, interfaces and traffic, use the [pfSense, OPNsense and FreeBSD agent](#pfsense-opnsense-and-freebsd-agent) instead.

1. In OPNsense, add a user for Rollcall (*System → Access → Users*) with only these privileges: **Lobby: Dashboard**, **System: Gateways** and **System: Firmware**, plus **Interfaces: Virtual IPs: Status**, **Status: IPsec** and **Status: OpenVPN** if you use them.
2. Under that user, add an API key. OPNsense downloads a file with the key and its secret.
3. Tick the preset on the device and enter the key and secret under **Edit**. Leave **Address** blank for `https://` on the device's address.

Rollcall reads it at each check, only with GET requests. It's judged like the agent's report: a gateway down is red; packet loss or high delay, an IPsec tunnel or OpenVPN client down, a CARP address in INIT, or the state table over 90% full are amber; a CPU temperature from 85 °C is amber and from 95 °C red. An update waiting is shown, not alerted. A section the key isn't allowed to read is left out, not an error. The **OPNsense** tab shows uptime, memory, load, the version and updates, gateways, CARP, IPsec and OpenVPN. The key and secret are only ever sent to the address they were entered for, and aren't shown again.

### Jellyfin

The `jellyfin` preset only checks that Jellyfin's `/health` page answers. For more, tick **Jellyfin health (API key)** (`jellyfin-api`) and enter an API key, made in Jellyfin under **Dashboard → API Keys**. Rollcall itself reads Jellyfin at each check (no agent needed):

- **Red, with an alert:** Jellyfin doesn't answer, says it's *Unhealthy*, or is shutting down. Like a port check, it's amber at the first miss and red if it's still failing at the next check.
- **Amber, never an alert:** a **restart pending**, an **update available**, a **failed scheduled task** (e.g. *Scan Media Library*: its last run *Failed* or was *Aborted*), or health *Degraded*. Run the task again in Jellyfin to clear it. A pending restart names the plugin behind it when there is one, e.g. *restart pending (LDAP Authentication: failed to load)*.
- It always shows the **version** and how many **streams** are playing (and how many are being transcoded), e.g. *Jellyfin 10.10.7; 2 streams (1 transcoding)*. Transcoding never alerts.
- **The Jellyfin tab** in Details (for any device with this check, with or without an agent) shows, updating as it's checked:
  - **Now playing:** who, on which app and device, what (a series' episode, a film and its year, a song and artist), how far through and whether it's paused, and whether it's played directly or **transcoded**: if so, to what and Jellyfin's reasons (e.g. *video codec not supported*);
  - **Server:** version, health, how many users were active in the last 15 minutes, a pending restart or update;
  - **Plugins** that aren't active (needing a restart, failed to load, not supported by this version), which are usually why Jellyfin asks for a restart;
  - **Library:** how many movies, series, episodes, albums, songs and books it has;
  - **Scheduled tasks** whose last run failed, with when they ended and their error.
- **Updates:** Jellyfin 10.9 and later no longer check for updates themselves, so Rollcall also looks up Jellyfin's latest release on GitHub every 12 hours. That request carries nothing about your server.
- **The address** is `http://<the device's address>:8096` unless you set another, e.g. `https://media.example.local` behind a reverse proxy.
- **The key** is stored with the device in `hosts.json`, never shown on the dashboard again, and **only ever sent to that address**, in Jellyfin's `Authorization: MediaBrowser Token="…"` header. Redirects aren't followed, so it can't be passed on. Change the address to a different server and the key is cleared, so it has to be entered again. If Jellyfin turns the key down, the check goes amber and says so.
- Endpoints used: `/health`, `/System/Info`, `/ScheduledTasks` and `/Sessions` (all read-only).

### Download and request apps

Sonarr, Radarr, Lidarr, Readarr, Prowlarr, Bazarr, SABnzbd, Ombi, and Overseerr or Jellyseerr, each read by Rollcall itself with the app's own API key, at each check (no agent needed). A device can have any of them: a Docker host running them all side by side is one device with one check per app. Edit the device, tick the app (e.g. **Sonarr (API key)**), and enter its key:

- **Sonarr, Radarr, Lidarr, Readarr, Prowlarr, Bazarr:** Settings → General → Security → API Key.
- **SABnzbd:** Config → General → Security → API Key.
- **Ombi:** Settings → Configuration → General → Api Key.
- **Overseerr / Jellyseerr:** Settings → General → API Key.

Leave the address empty for the device's address on the app's usual port (Sonarr 8989, Radarr 7878, Lidarr 8686, Readarr 8787, Prowlarr 9696, Bazarr 6767, SABnzbd 8080, Ombi 5000, Overseerr 5055), or give it with any URL base, e.g. `http://192.168.1.20:8989/sonarr`.

- **Red, with an alert:** the app stops answering. Like a port check, amber at the first miss and red if still failing at the next.
- **Amber, no alert:**
  - the app's own warnings and errors (what its *System → Status* page lists, e.g. an indexer or download client failing);
  - downloads in the queue with errors;
  - a root or download folder under 5% and 10 GB free;
  - a paused SABnzbd, or a failed download in the last day, or SABnzbd's own warnings;
  - a restart Overseerr says it needs;
  - a key it turns down.
- **Shown:** the version, an update when the app knows of one, the queue (and SABnzbd's speed and what's left), free space per folder, failed downloads, and requests waiting for approval. The device's **Apps** tab has each one in full.

**An app listening on localhost only** (SABnzbd set to listen on 127.0.0.1, say, or a Docker container published only on the host's 127.0.0.1): tick **Read it through this device's agent**, and give the address as it is on the device itself, e.g. `http://localhost:8080`, or leave it empty for the usual port. The device's agent reads the app instead of Rollcall:
- Rollcall sends the app, port and key in its reply to that agent, signed with its key, and only when the agent reports over Rollcall's HTTPS.
- The agent reads it there and then, only with its own fixed requests (the same ones Rollcall makes) and only on its own computer. It keeps the answers, never the key, for its next report, so readings are up to one report (5 minutes) behind.
- Rollcall reads the answers as it reads its own, with the same amber and red. It goes red if the agent hasn't read the app for 20 minutes.
- Needs Windows agent 2.1.9 or Linux agent 2.0.5.
- Rollcall keeps the agent's latest answers through its own restarts (1.145), so after an update these checks carry on where they were. For the first 15 minutes after a start, a check with no answer yet, or only one from well before the restart, is grey (waiting, no alert), not red.

A key is only ever sent to the address it was entered for (redirects aren't followed). Change the address to another machine and the form asks for the key again. Keys are never shown again and are only included in a backup made with a passphrase, encrypted with it.

### Plex

The `plex` preset only checks that Plex's `/identity` page answers. For more, tick **Plex (token)** (`plex-api`) and enter a Plex token. To find it:
- **In Plex Web:** open any film or episode, choose **Get Info → View XML**, and look at the very end of the **address** of the tab that opens: `…&X-Plex-Token=xxxxxxxxxxxxxxxxxxxx`. It isn't in the XML itself.
- **On the Plex server:** it's `PlexOnlineToken` in Plex's `Preferences.xml` (Linux: `/var/lib/plexmediaserver/Library/Application Support/Plex Media Server/`; Docker: the same path under its config folder), or on Windows in the registry under `HKEY_CURRENT_USER\Software\Plex, Inc.\Plex Media Server` (for the account Plex runs as).

 Leave the address blank for port 32400 on the device itself, or enter e.g. `https://plex.example.local:32400`.

- **Secure connections:** if Plex's *Secure connections* setting is *Required*, it drops plain HTTP, so the check tries HTTPS on the same port and keeps using it.
- **Red, with an alert:** Plex doesn't answer. Like a port check, it's amber at the first miss and red if it's still failing at the next check. A refused token is amber.
- **Amber, never an alert:** an **update available** (Plex's own updater says so).
- It always shows the **version** and how many **streams** are playing (and how many are being transcoded), e.g. *Plex 1.41.2.9200; 3 streams (1 transcoding)*. Transcoding never alerts.
- **The Plex tab** in Details (for any device with this check, with or without an agent) shows, updating as it's checked:
  - **Now playing:** who, on which app and device (and *remote* when they're outside your network), what, how far through and whether it's paused, and whether it's played directly, direct streamed or **transcoded**: if so, what's converted (e.g. *video hevc to h264, audio copied, 1080p, hardware*);
  - **Server:** version, how many people are watching, an update waiting;
  - **Busy with:** what Plex is doing in the background, such as a library scan, and how far it's got;
  - **Libraries:** each one's size (films, series and their episodes, artists...).
- **The token** is stored with the device in `hosts.json`, never shown on the dashboard again, and **only ever sent to that address**, in Plex's `X-Plex-Token` header (not the address, so it doesn't end up in logs). Redirects aren't followed. Moving the address to another machine needs it entering again; switching to https, changing the port, or using the server's name instead of its IP keeps it.

### Fire TV and Android TV

Tick **Fire TV / Android TV** (`firetv`, under Media) to watch a Fire TV stick or an Android TV box. Nothing is installed on it: Rollcall talks to it over **network ADB** (Android's debugging connection, port 5555) with a key of its own, and runs a fixed set of commands that only read. It never presses keys, installs or removes anything, or changes a setting.

**Setting it up:** on the stick, turn on **Settings → My Fire TV → Developer options → ADB debugging** (on Android TV, Developer options too). The first time Rollcall connects, the TV shows **Allow USB debugging?** for Rollcall's key: tick **Always allow from this computer** and choose **Allow**. Until then the check is amber and says so; Rollcall waits about 45 seconds for Allow at each check. The Fire TV tab shows the key's fingerprint as the TV's prompt shows it. Another port: use the check `firetv:5556`.

**What it shows** (the **Fire TV** tab, and tiles on the Overview):
- Model, Fire OS version (e.g. 6.7.1.1) and Android version, build and security patch; how long it's been up and how many times it has started.
- CPU use over 2 seconds (Fire OS's load average counts waiting kernel tasks, so it reads 5 or 6 on an idle 4-core stick and isn't used), memory and storage free, Wi-Fi signal, band and link speed, and temperature where the TV lets ADB read it (Fire TV sticks don't: it says so).
- The screen (on, standby or screensaver) and the app in front.
- The apps you've installed, with versions and where they came from (Appstore, Google Play or **sideloaded**). Each sideloaded app shows whether it's running and how many services it has, e.g. a custom launcher's Home-button helper.
- How many apps are **disabled**: if that drops, an update has turned debloated apps back on.

**Amber, never an alert:** storage below 10% or 500 MB free, CPU at 90% or more in 3 checks in a row (a video makes it jump, so one busy check means nothing), disabled apps turned back on, a sideloaded app that was running having stopped, and a Wi-Fi signal below −80 dBm. **Red:** the stick doesn't answer on its ADB port. Every value can also be its own chip with a limit of your choosing ([Readings as chips](#readings-as-chips)).

**Security:** network ADB gives **full control** of the stick to anything on the network that the TV has allowed, and anything at all can ask (the TV then shows the prompt). Keep sticks on a network of their own if you can, turn ADB debugging off on sticks you don't monitor, and only ever allow keys you recognise. Rollcall's key is kept in its data folder (`firetv/adbkey`); a fresh install makes a new one, and the TV asks again.

### Starlink

Tick **Starlink dish** (`starlink`, under Network) to watch a Starlink dish. Rollcall reads the dish's own status, the same figures the Starlink app shows, in one of two ways, chosen under **Edit**:

- **From the dish, on the local network** (the default, no sign-in). The dish always answers on **192.168.100.1**, port **9200** (gRPC, the same local API Home Assistant's own Starlink integration uses). Leave the address blank to use that, or enter another if your router maps the dish somewhere else.
- **Through the Starlink account**, for a dish Home Assistant can't reach, such as at another site. See [Through the Starlink account](#through-the-starlink-account) below.

What it shows, at each check:
- **Red, with an alert:** the dish reports an **outage** (with the reason Starlink gives: obstructed, no satellites, starting up, stowed, too hot...), it has **shut down because it's too hot**, its **service is disabled** (e.g. no active account), or it can't be reached at all. Like a port check, it's amber at the first miss and red if it's still failing at the next check.
- **Amber, never an alert:** the dish's own warnings: **motors stuck**, **mast not vertical**, **too hot, slowed down**, **slow Ethernet link**, a weaker signal than expected, water detected; **obstructions** cutting it off for more than 1% of the time; **stowed**; **Snow Melt set to Off** between November and March; **out of alignment** (20° or more off the direction it wants to face, or 10° off the elevation it wants: usually it's been knocked or the mount has moved; it says which way to turn or tilt it); and, through the account, the sign-in having expired.
- **Shown only:** heating (melting snow), power-save idle, roaming, and an update downloading or installed (the dish restarts itself for updates).
- Green says what it's doing, e.g. *Starlink online, 31.5 ms, 0.2% drops, ↓ 48.2 Mb/s ↑ 5.1 Mb/s*; the latency also goes in the device's response-time chart.
- **The Starlink tab** in Details: status and how long it's been up, latency and pings dropped, throughput now, how much of the time it's been obstructed, anything that needs attention, then the hardware and software versions, an update waiting, when and why it last restarted, the Ethernet link speed, the signal, how much of the sky is blocked, its **Snow Melt** setting (Automatic, Pre-heat or Off) and its **sleep schedule** (the times, in your time zone; the dish doesn't melt snow while asleep). The same tiles appear on the device's Overview.
- **Alignment** on the Starlink tab: a compass with where the dish faces now (solid line) and where it would like to (dashed), e.g. *160° SSE, wants 165° SSE*, and a gauge with how high it points (0° the horizon, 90° straight up), where it would like to, and how far the panel is tilted. Dishes report this from their status; older ones that don't simply leave it out.
- **Obstruction map** on the Starlink tab: the sky as the dish sees it, straight up in the middle and the horizon at the edge, north at the top. Clear is grey, partly blocked amber, blocked red, and sky it hasn't seen yet faint. Beside it, in words: how much of the sky it has seen is blocked, mostly in which directions and how high (*mostly to the north-east and east, low, near the horizon*), and how much of the sky it has seen so far. The dish builds the map up as satellites pass and starts again when it restarts, so it's sparse for the first day or so. It's read when the tab opens (at most every 5 minutes; **Read again** for a fresh one), not at each check.
- Rollcall only reads: it never asks the dish to restart, stow, clear its obstruction map or change anything. Snow Melt and the sleep schedule are set in the Starlink app: the dish doesn't take settings changes from the local network (it answers *Permission denied*).

**Reaching the dish's address.** With the Starlink router in its normal mode, devices on its network reach 192.168.100.1 directly. With the router in **bypass mode** (your own router or firewall doing the routing), your router needs to send 192.168.100.1 out of its Starlink connection, with that connection's address as the source (NAT/masquerade), which most do already for anything not on the local network. Then allow Home Assistant to reach 192.168.100.1 on TCP 9200. To test from Home Assistant's terminal: `curl -v telnet://192.168.100.1:9200` should connect.

- **If one of your own networks is 192.168.100.0/24**, it clashes with the dish's address: your router sends 192.168.100.1 to that network instead. Either renumber that network, or, if nothing there uses .1 (its gateway is another address), add a **host route** for 192.168.100.1/32 out of the Starlink connection, with NAT on that connection. A /32 is more specific than the /24, so only the dish's address is sent to Starlink. On some firewalls, VPN routes are used before static routes (on Sophos Firewall, see `system route_precedence show` on the console): put static routes first, or use a policy route for 192.168.100.1 instead.
- **A dish at another site**: reach it over a site-to-site VPN with a route to 192.168.100.1 at that site (and the same care if 192.168.100.0/24 is used anywhere), or read it through the account.

#### Through the Starlink account

For a dish Home Assistant can't reach. Rollcall reads the same status through starlink.com, signed in as you, the way the community integration *ha-starlink-remote* does:

1. Open a **private (incognito) window** and sign in at **starlink.com**.
2. Open the browser's developer tools (**F12**), choose **Network**, and click any request to `starlink.com`.
3. Under **Request headers**, copy the whole value of **cookie** (it includes `Starlink.Com.Sso`).
4. In Rollcall, **Edit** the device, choose **Through the Starlink account**, paste it, choose **Find dishes** and pick the dish.
5. Close the private window; don't sign out, which would end this sign-in too.

- **The cookie** is stored with the device in `hosts.json`, never shown on the dashboard again, and **only ever sent to starlink.com** (redirects aren't followed). Parts of it that starlink.com renews are kept. Rollcall only reads; nothing it sends can restart or stow the dish.
- **Rollcall keeps the session alive** the way an open browser tab does: at each check it visits the account pages, keeps the cookies starlink.com renews there and drops the ones it deletes, then asks for a short-lived token.
- **It expires** if you sign in again in the same browser, or if starlink.com ends the session: the check turns amber with *Starlink sign-in expired: paste a new cookie under Edit*, without an alert. A private window, closed straight after copying, avoids the first. When it happens, the add-on's log says what starlink.com answered at each step (status codes and cookie names, never their values), which helps if it keeps happening.
- **This is starlink.com's unofficial API**, used by its own website, so it may change without notice; if it stops working, Rollcall says so rather than guessing. Starlink Business accounts also have an official API with service accounts, which Rollcall doesn't use (yet).

### UniFi Network

Tick **UniFi (API)** on your UniFi controller (a console, UniFi OS Server, or an older self-hosted controller) and enter either or both of:

- an **API key** (UniFi Network 9 or later: **Settings → Control Plane → Integrations**): read only, no password kept;
- a **local account**, best a **View Only** admin made for Rollcall (a local one, not a UI.com sign-in): adds the controller's event log, and each Wi-Fi device's signal and channel.

The **address** is `https://<its address>` unless you give one (UniFi OS Server is on 11443, an older controller on 8443). The **site** is its short name, `default` unless you have more than one. The key and password only ever go to that address; change the address and they're cleared.

What Rollcall does with it:

- **The controller's check** goes red when an access point, switch or gateway is offline, and says which.
- **A UniFi tab** on the controller lists its devices (online, up for, clients, channels), what happened in the last day (restarts, going offline and coming back, channel changes; with only an API key these are worked out from one reading to the next), and **the clients Rollcall doesn't monitor**, each with **Add**.
- **Each device's page** says how it's connected: Wi-Fi on which access point, the network name, channel and signal, or wired on which switch. Matched by address, and by the network cards agents report.
- **Shared blips** say why when it can: "AP01 restarted" or "all on AP01" (see [Missing checks together](#missing-checks-together)).

![A UniFi controller's tab: its access points and switch, what happened in the last day, and the clients Rollcall doesn't monitor](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/unifi.png)

### Upstream devices

A device can have an **Upstream device** (Edit, under Other addresses): what it's reached through, such as the router at a branch office, a switch, or a VPN firewall. While the upstream device is down, the devices behind it show as **Unreachable** (a striped dot) rather than Down, and don't alert on their own: you get **one** alert, for the upstream device, that lists what's behind it, e.g. *Branch router is DOWN … Devices behind it may also be affected (3): PC01, PC02, Switch.*

**Many devices at once:** open the router, switch or VPN firewall's **Edit** and expand **Devices behind it**: tick every device reached through it, and untick any that aren't. A device already behind something else says so, and ticking it moves it here; devices this one is behind aren't offered (that would be a loop). Filter the list by name, address or group.

- It works through several levels, e.g. PC → switch → router: everything behind the router that's down counts as unreachable, and says which device is the cause.
- The devices behind it don't have to be checked after the upstream device. If one goes red first, its alert waits (*Checking Branch router before alerting*) while Rollcall checks the upstream device straight away. If that's fine, the alert goes out, saying the upstream device is answering; if it's down too, the device becomes Unreachable. It never waits more than 3 minutes.
- When the upstream device comes back, the devices behind it are checked again at once. Those that never alerted don't send a "back up" either. One that's still down then gets its own down alert.
- An upstream device that's paused, or off schedule, and not answering counts as down for this.
- Unreachable devices are listed last on the Overview, counted separately in the summary (**Unreachable**), and still count as down for uptime. Their sensors keep the state `red`, with `unreachable: true` and `upstream_device` attributes, and the `ping_monitor_status_changed` event has `unreachable` and `upstream`, so automations can tell them apart.
- A device can't be upstream of something that's upstream of it. Deleting an upstream device clears it from the devices behind it.

### Linked Home Assistant devices

**Phones.** Link a phone's Home Assistant Companion app device (and choose **Home Assistant app** under **How to tell it's up**) and its Details show its Android version, security patch level, battery, free storage, connection (Wi-Fi and its name, or mobile data) and last report. A security patch level over 90 days old is amber on its **Home Assistant** check. Turn on **OS version** and **Security patch level** under the Companion app's Settings, Sensors if they're missing. Rollcall reads nothing about where the phone is, and no list of its apps.

**Is its patch the newest?** (1.144) A phone's page compares its security patch with the newest for it. For a Samsung, that's from Samsung's release notes for its model (from Home Assistant) and region. Give the region code under Edit (for example BTU or EUX: it's in the address of the phone's own update notes), or leave it empty to try the unbranded UK and European ones. Any other Android phone is compared with Google's monthly Android security bulletin. **Update available** goes amber once a Samsung release is more than a week old and not installed, or once the phone is more than a month behind the bulletin. Read about twice a day per model; only the model and region go to Samsung, in the address.

![A phone linked through the Home Assistant app: security patch, Android version, battery, storage and connection](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/phone.png)

If Home Assistant already has an integration for a device, link its Home Assistant device and Rollcall reads all of the integration's entities, with no extra passwords. In **Edit**, tick **Link a Home Assistant device**, search (e.g. `pi-hole`) and choose **Link**. To remove it, choose **Unlink**.

Some integrations split one thing into several Home Assistant devices, such as myenergi's Zappi, hub and Harvi. Link each of them to the same Rollcall device: the first is the main one, and the others' readings show alongside it, each under its own heading, with tiles and alerts drawn from all of them.

![A Pi-hole linked to its Home Assistant device, with its readings and controls](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/ha.png)

This adds a **Home Assistant** check and a **Home Assistant** tab in Details, including for devices with an agent. On devices without an agent, the Overview shows it too. The tab and the readings are for admins and editors only (1.140); everyone sees the check's status:

- **Readings:** every entity and its state. Diagnostic and configuration entities are folded away.
- **Controls:** the device's buttons and switches, in their own list. Admins and editors can **Press**, **Turn on** or **Turn off**. Each one asks you to confirm first and is logged with who did it. Only that device's own controls can be used. A button shows when it was last pressed; until then Home Assistant reports its state as "unknown".
- **Any device:** goes red if every entity is unavailable (Home Assistant has lost touch with it), and amber for a "problem" binary sensor that's on. Updates available are noted.
- **Pi-hole** (the built-in Pi-hole integration, or **Pi-hole V6** from HACS):
  - tiles for ad blocking on or off, DNS queries today, blocked today and the percentage blocked, clients, domains on blocklists, and (V6) CPU and memory;
  - ad blocking turned off is amber;
  - Pi-hole's own diagnostic messages and updates are noted;
  - the chip reads e.g. "Pi-hole: blocking on, 85,710 queries today, 21.4% blocked".

- **myenergi** (the `myenergi` integration from HACS): link the Zappi, and the hub and any Harvi too, to one device:
  - tiles for the Zappi's status and plug, its charge mode, charging power now (from the Zappi's own clamp), energy added this session and charged today (with the green part), and locked or unlocked;
  - from the hub: grid now (importing or exporting), what the home is using, the supply's voltage and frequency, and today's imports, exports and generation;
  - **generation** is shown as myenergi measures it, and never alerts: a "generation" clamp can also see a home battery discharging, so it isn't necessarily solar. With the hub linked its total is used; without it, the clamps on the Zappi and Harvi are added up;
  - a Zappi fault (plug status *Fault/Restart*) is **red** and alerts; a firmware update, or the supply outside the UK's limits (216–253 V, 49.5–50.5 Hz), is amber;
  - the integration reads myenergi's cloud, so if Home Assistant loses touch, Rollcall says it may be myenergi's servers rather than the charger.
  Readings are found by what they measure, so renaming the devices in Home Assistant doesn't matter.

Keep the **Pi-hole** preset ticked as well. It checks DNS and the admin page directly, so you still hear about a dead Pi-hole even if Home Assistant is down.

### Home Assistant itself

Rollcall adds **Home Assistant** as a device of its own the first time it starts (1.149; if you remove it, it isn't added
again). It isn't pinged; its checks read what Home Assistant and its Supervisor report:

- **Updates:** Home Assistant Core, OS, Supervisor, add-ons and anything else with an update entity that's waiting. A
  skipped version doesn't count.
- **Supervisor:** whether the Supervisor says the system is healthy and supported, and any problems it has found.
- **Backups:** how old the newest backup is (amber after 2 days, red after 7), whether automatic backups are set up,
  whether they're kept only on this machine, and whether they're encrypted. If you back Home Assistant up some other way
  (with the virtual machine it runs on, say), **Acknowledge** it with **Doesn't apply here**.
- **Add-on protection:** add-ons running with protection mode off. Where the Supervisor won't say, it's grey, not amber.
- **Logins to Rollcall:** repeated wrong agent tokens, enrolment keys and API keys from one address (see [Add-on security](#add-on-security)).
- **API keys:** keys not used for 90 days.

These checks count towards the [security score](#security-score), and can be acknowledged with a reason like any other.

---

## Windows agent

One PowerShell script, the same on every server. Every 5 minutes it works out what the server does and reports what matters for it. Servers appear on the dashboard by themselves once you approve them.

**Requirements:** Windows Server 2012 R2 or later (Windows PowerShell 4.0+), and port 8100 open from the servers to Home Assistant. Workstations work too; they just have no server roles.

### Setting it up

![Manage → Agents: where agents report to, and the downloads](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/agents.png)

1. In the dashboard, open **Manage → Agents** and download **RollcallAgent.ps1**. Check the address first: it's what your servers use to reach Home Assistant on port 8100 (use the IP if they can't resolve the name). The script has the address and the enrolment key built in.
2. Copy it to `\\your-domain\NETLOGON`, or any share the servers can read.
3. Run it on the servers, by one of these:
   - **Group Policy** for the servers' OU: *Computer Configuration → Policies → Windows Settings → Scripts → Startup*, script `powershell.exe`, parameters `-NoProfile -ExecutionPolicy Bypass -File \\your-domain\NETLOGON\RollcallAgent.ps1 -Install`.
   - **By hand:** run that command once as an administrator on a server to start straight away.
   - **MECM (Run Scripts):** *Software Library → Scripts → Create Script*, import the script and have it approved (by default an author can't approve their own). Right-click a device collection → **Run Script**, choose it, set **Action** to `Install` and leave the rest at their defaults. It runs as SYSTEM straight away. MECM warns about the switch parameters; that's expected, and it's why `Action` exists. If it fails with a signing error, your client settings' PowerShell execution policy is *All Signed*: sign the script, or use *Bypass* for that collection.
   - **The installer**, for devices looked after by people outside IT; see below.
4. Within 5 minutes each server shows under **Waiting for approval**. Check the name and address, then **Approve** (or **Approve all**).
5. Approved servers that aren't on the dashboard yet are added automatically, by IP, unless `agent_auto_add` is off. Existing entries are matched by name or IP.

   **Address changed?** If a device is monitored on an IP address its agent no longer reports (DHCP gave it a new one), the list shows *agent reports …* under its address, and its details ask whether to **Use** the new address (checks naming the old one move with it) or **Keep** the current one, which may still be right: a second network card, a VPN or a dock. One notification per new address. Devices monitored by name aren't asked: their name follows DHCP.

   If the same device has two entries, e.g. one you added for ping and another the agent linked to, the one without the agent says **This looks like the same device as …** at the top of its details. **Merge into this entry** moves the agent onto it, with the other entry's checks, agent settings (ignores, filters, acknowledgements) and graphs, and removes the other entry. The entry you merge into keeps its name, address, history and Home Assistant sensors, and nothing re-alerts.

**What `-Install` does:** copies the script to `C:\ProgramData\Rollcall` and creates a scheduled task, **Rollcall Agent**, that runs every 5 minutes as SYSTEM. After its first report it adds a second task, **Rollcall Agent (start-up)**, that runs a minute after Windows starts, so a restart shows straight away. From agent 1.0.47 that start-up run waits up to 3 minutes for Rollcall to be reachable (DHCP, the domain network or a VPN can take longer than a minute), rather than giving up until the next 5-minute run. Both tasks run on battery too (from agent 1.0.66: Windows' default is mains power only, so a laptop off its charger didn't report or update; earlier installs change theirs after their next report on mains power). Running it again is safe, and is one way to update.

**Agents installed before 1.0.60** used Rollcall's old name: `PingMonitorAgent.ps1` in `C:\ProgramData\PingMonitor`, task **Ping Monitor Agent**. At its first run as 1.0.60 or later, an agent in the old place copies itself, its token and its state to `C:\ProgramData\Rollcall` and creates the **Rollcall Agent** task. The old task stays as the fallback until the new one has reported; only then are the old task and folder removed. If the move fails, the old one carries on and its next report says why (it tries again a day later). Running the new script with `-Install` over an old install does the same. Nothing needs redeploying, but a Group Policy startup script can be pointed at `RollcallAgent.ps1` at your convenience; one still running the old file is harmless.

| Switch | Does |
|---|---|
| `-Install` (`-Action Install`) | Installs or updates the agent |
| `-Uninstall` (`-Action Uninstall`) | Removes it |
| `-ShowReport` (`-Action Report`) | Prints what it would send, for troubleshooting |

The agent logs to `C:\ProgramData\Rollcall\agent.log`. To keep agents current without redeploying, see [Updating agents automatically](#updating-agents-automatically).

#### Windows installer (.msi)

For devices looked after by people who aren't in IT, use **Download installer (.msi)** on the Windows card. It has the agent, the addresses and the enrolment key built in, so they only need to double-click it and accept the administrator prompt. It:

- copies the agent to `C:\Program Files\Rollcall` and runs its install as SYSTEM, which creates the scheduled task;
- shows in *Installed apps* as **Rollcall agent**; removing it there uninstalls the agent, its task and data;
- lets a newer .msi replace an older one, keeping the device's approval;
- rolls back and shows an error if the agent couldn't be installed.

**Installed from an .msi before Rollcall 1.106.1?** Those installers couldn't uninstall: removing them failed with *error 2762*, and Windows keeps and uses the installer a device was installed from. Either install a new .msi over it (it replaces the old one cleanly) and then remove it as usual, or, to remove it there and then, as an administrator:

```
& "C:\Program Files\Rollcall\RollcallAgent.ps1" -Uninstall
msiexec /x {product code} UPGRADINGPRODUCTCODE=1
```

The first removes the agent's tasks and data; the second removes the installer's own entry, skipping its broken step. The product code is in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, under the key whose *DisplayName* is *Rollcall agent*.

When installed by double-clicking, it ends on a **Rollcall agent installed** screen saying the device will appear in Rollcall within a minute or two (or, if something went wrong, a screen saying how to get an install log). The device then appears under Agents for approval as usual. For silent installs (Intune, MECM, Group Policy software installation), which show no screens: `msiexec /i RollcallAgent-<version>.msi /qn`.

The installer isn't code-signed, so Windows SmartScreen may say "Windows protected your PC" (choose **More info → Run anyway**). You can sign it yourself after downloading, with `signtool`. Many email systems block .msi attachments, so share it with a link instead.

### While Windows installs updates

After a restart for updates, Windows can spend a long time "Configuring updates" before anyone can sign in. The agent
service is running by then, but the agent's own runs (and so its reports) don't happen. With service 1.9.14 or later,
the service tells Rollcall when Windows' update installer is at work and nobody's desktop is open, and the agent's
report check stays amber, "Windows is installing updates (since HH:MM)", instead of alerting that the agent has stopped
reporting (1.150). Still installing after 2 hours, it alerts as usual, saying since when.

### Antivirus and endpoint security

The Windows agent captures the screen for remote control, sends keys and mouse moves, and builds its service and the
Self Service tray program from source on each PC, so some security products flag it (Microsoft Defender once took agent
2.1.28 for a keylogger). Rollcall has new Windows agents scanned by Defender on a device you choose before they go out
(Manage → Agents). If your antivirus or EDR quarantines it, allow these rather than turning protection off (1.150):

- `C:\ProgramData\Rollcall\`: the agent (`RollcallAgent.ps1`), its settings and logs, and the service it builds
  (`RollcallService.exe`, service name `RollcallAgent`, "Rollcall Agent service").
- `C:\Program Files\Rollcall\RollcallTray.exe`: the Self Service tray program, where Self Service is on.
- `C:\ProgramData\Rollcall Self Service\`: Self Service's per-user requests.
- The scheduled tasks **Rollcall Agent**, **Rollcall Agent (actions)** and **Rollcall Agent (system file check)**,
  which run `powershell.exe` with the agent script as SYSTEM.

The script and the programs it builds aren't code-signed, so allow them by path (and, if your product supports it, by
the agent's SHA-256, which changes with each version). Rollcall's own updates are signed with its key, and the agent
won't run an update that isn't.

### What it checks

| Check | Goes amber | Goes red (and alerts) |
|---|---|---|
| **Agent** | A run took longer than `agent_slow_seconds` (120) | No report for `agent_stale_minutes` (15) |
| **Disk** | A volume under `agent_disk_warn` (15%) free | Under `agent_disk_crit` (5%) free |
| **Resources** | Memory at `agent_memory_warn` (90%) used or more; the CPU at `agent_cpu_warn` (90%) or more in the last `agent_cpu_reports` (3) reports; on a router, the 15-minute load above its number of CPU cores | Memory at `agent_memory_crit` (95%) used or more (two reports in a row) |
| **Services** | Another automatic-start service isn't running | A service for one of the server's roles has stopped (two reports in a row). Automatic (Delayed Start) services, which Windows starts a couple of minutes after it starts, don't count as stopped until it's been up 5 minutes; Details marks them *delayed start* |
| **Updates** | Reboot pending, or no update installed for `agent_patch_days` (60; `0` turns this off). The details say what asked for the restart (Windows Update, component servicing, Configuration Manager, files waiting to be replaced) and what was installed since the last one | |
| **Browser updates** (agent 1.0.86) | Chrome or Edge can't update itself: its update policy is "manual updates only" or turns updates (or update checks) off with no Configuration Manager client here, or its update task is missing, disabled or hasn't run for a week (see below) | |
| **Vulnerabilities** | A known vulnerability scoring `vuln_min_score` (9) or more: in Windows, fixed by a later Windows update; in one of the programs Rollcall checks; or in a WordPress site's core, plugins or themes (see [Known vulnerabilities](#known-vulnerabilities)) | One that's known to be exploited |
| **WordPress** | WordPress, plugin or theme updates waiting, or a plugin closed on wordpress.org (see [WordPress sites](#wordpress-sites)) | |
| **IIS** | | An app pool or site stopped (two reports) |
| **ASP.NET machine keys** (IIS servers, agent 1.0.83) | A fixed machine key unchanged for over `agent_machine_key_days` (180) days | A key on Microsoft's list of publicly disclosed keys |
| **Storage** | A disk predicting failure, or a RAID volume rebuilding | A failed disk, a degraded mirror, RAID-5 or Storage Space, a missing dynamic disk, or an unhealthy disk (two reports) |
| **Hardware** (Dell OMSA) | Non-Critical chassis health | Critical chassis health |
| **AD** (domain controllers) | | Replication failing, or SYSVOL/NETLOGON not shared (two reports) |
| **DHCP** | A scope 85% or more used | 95% or more used |
| **Hyper-V** | | A VM in a critical state |
| **Printers** (print servers) | A shared printer not ready (paper jam, offline…) | |
| **Backups** (Veeam) | A warning, a failure Veeam will retry (for up to 3 hours), a job stopped, or a job overdue | A failed job, including one whose retries didn't work or were stopped |
| **Defender** | Definitions over 7 days old | Real-time protection off, or malware not removed |
| **Security** | Notable events in the last 24 h | `agent_failed_logons` (20) or more failed logons in one report |
| **LAPS** (where a LAPS policy applies) | Rotation more than a day overdue, the last LAPS run failed, the managed account missing, or LAPS set but not working | Rotation more than `agent_laps_overdue_days` (3) overdue (two reports) |
| **BitLocker** (physical devices that use it, and Windows 10/11 with a TPM by default) | A fixed drive not encrypted, protection suspended, encryption paused or being removed, a drive locked, or no recovery password on the Windows drive | |
| **Domain security** (the PDC emulator) | For 24 h after someone is added to a privileged group; KRBTGT password over `agent_krbtgt_days` (180) days old; the Entra Seamless SSO key not rolled over for `agent_sso_key_days` (30) days; an enabled account that doesn't require a password | |
| **Exchange updates** (Exchange servers) | Exchange's build is behind the latest security update for its CU, a newer CU is out, or it's Exchange 2016 or 2019 (Microsoft's last security updates for those were October 2026). Shown with the build at the top of the Exchange section; **Ignore** there to stop it | |
| **Exchange** (Exchange servers) | Back pressure Medium, `agent_exchange_queue_warn` (250) or more messages waiting, anything in the poison queue, maintenance mode or a component inactive, a copy suspended or behind | Back pressure High, or a database copy failed or dismounted (two reports) |
| **Group Policy** (domain members) | Failing, and not applied for 3 hours | |
| **Time** (domain members) | Clock `agent_time_warn_seconds` (60) out from its domain controller, or Windows Time not syncing; on the PDC emulator, running on its own clock | `agent_time_crit_seconds` (240) out (two reports) |
| **SYSVOL replication** (domain controllers) | A partner unreachable for over an hour, initial sync or recovery, or still using FRS | Replication stopped (dirty shutdown, offline too long, or in error; two reports) |
| **DFS Replication** (DFS Replication role) | Recovering its database after an unclean shutdown, a folder in initial sync or recovery, or a partner unreachable for over an hour | Replication stopped (dirty shutdown, offline too long, database not recovered, a folder in error, or the service stopped; two reports) |
| **SQL Server** (SQL servers) | A database with no backup for `agent_sql_backup_hours` (36), in full recovery with its log not backed up, or offline; a SQL Agent job failed; can't connect or read | A database suspect or recovery pending (two reports) |
| **Scheduled tasks** (servers) | A task's last run failed, or a timed task missed its run | |
| **Certificates** | A certificate in the device's own stores within `cert_warn_days` (30) of expiry | Within `cert_crit_days` (7) of expiry, or expired (two reports) |
| **Network** (adapters you tick) | A ticked adapter disabled, or its link slower than when it was ticked (e.g. 1 Gb/s down to 100 Mb/s) | A ticked adapter disconnected or gone (two reports) |
| **Events** | Alert-worthy events in the last 24 h | |

**RD web client** (Windows agent 1.0.108): on an RD Web Access server with the Remote Desktop web client, the **Software** tab shows each web client version installed, which one users get (`/RDWeb/webclient`) and which is on the test page (`/RDWeb/webclient-test`), the newest version, and the RDWebClientManagement module's version. The newest comes from Microsoft's list of web client packages, the one `Install-RDWebClientPackage` downloads from, read every 6 hours when Rollcall is online and a server has the web client, and is never older than the newest installed on your servers.

![The RD web client section: users get an older version, the newest is on the test page](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/rdweb.png)

- **RD web client** turns amber with "update available" when users get an older version than the newest. It says when the newest is already on the test page, and when the newer client needs a newer RDWebClientManagement module first. Amber only, never an alert; **Ignore** turns it off for that server.
- **Updating it from Rollcall** (Windows agent 1.0.110, with Actions from Rollcall on; admins): **Install … on the test page…** downloads the newest web client from Microsoft (`Install-RDWebClientPackage`) and publishes it to `/RDWeb/webclient-test` only, so users carry on with the version they have. Try the test page, then **Publish … to users…** points `/RDWeb/webclient` at the version that's on the test page. Each is one action, signed by Rollcall like the others, and only offered on a server whose agent reports the web client. The agent runs Microsoft's RDWebClientManagement commands itself (installed for all users: `Install-Module RDWebClientManagement -Scope AllUsers`), in a separate PowerShell, stopped after 15 minutes; the server needs to reach Microsoft for the download.
- Or by hand, in an elevated PowerShell on the server: `Install-RDWebClientPackage`, then `Publish-RDWebClientPackage -Type Test -Latest` and try the test page; when it works, `Publish-RDWebClientPackage -Type Production -Latest`.
- Remote Desktop clients on PCs (the Remote Desktop app and Windows App) are in the newer-versions check of the installed software list; Remote Desktop Connection (mstsc) is updated with Windows.

**CyberPanel** (Linux agent 2.0.1): on a Linux server running the CyberPanel hosting panel, the **Software** tab shows the CyberPanel version (from `/usr/local/CyberCP/version.txt`), OpenLiteSpeed's version and how many sites it serves. The newest version is the one CyberPanel's own upgrade installs, read from `cyberpanel.net/version.txt` every 6 hours when Rollcall is online and a server has CyberPanel. It is never older than the newest installed on your servers.
- **CyberPanel** turns amber with "CyberPanel … is out" when the server is behind. This is amber only, never an alert, and **Ignore** turns it off for that server.
- To upgrade, use CyberPanel's **Version Management**, or CyberPanel's upgrade script as root. Take a snapshot first, because CyberPanel can't go back to an older version.
- Its sites (OpenLiteSpeed virtual hosts, usually `/home/<domain>/public_html`) are searched for WordPress, as for Apache and nginx, so they appear on the **WordPress** tab.

**Browser updates:** at the top of the **Software** tab, Chrome and Edge, each with its version, the latest version (from Google's and Microsoft's release feeds: for Chrome the newest offered to at least a fifth of people, with a newer one still going out to a few shown as rolling out; the winget catalogue when offline, and then never older than the newest on your devices; "behind" or "up to date"), whether it updates itself, the policy that decides it and its update task. Chrome and Edge update themselves from scheduled tasks (and services), and Group Policy or Intune can change that with **Update policy override** (`UpdateDefault`, or the browser's own `Update{…}`, which wins):
- **Manual updates only** (2): it only updates when someone opens its About page. **Amber.** Choose **Always allow updates** or **Automatic silent updates only**, or remove the setting.
- **Updates disabled** (0): **fine** where the Configuration Manager client is installed (Rollcall takes it that Software Center updates it), **amber** where it isn't. `AutoUpdateCheckPeriodMinutes` = 0 is **amber** too.
- **The update task missing or disabled, or not run for a week** while the computer's been on for over a day: **amber**. Reinstalling the browser puts the task back.
- **An update downloaded, waiting for the browser to restart** (it's used from the next time the browser opens): said, not alerted.
- When a browser that can't update itself is behind **Vulnerabilities**, that check says so. **Ignore** on a browser's row stops it alerting. The Overview has a **Browser updates** tile.

**Installed software:** the **Software** tab in Details lists every installed program with its version, publisher, install date and size, plus a filter box. **Recent changes** shows what was installed, removed, updated or downgraded in the last 30 days (the add-on keeps 180 days).
- On Windows the list matches **Apps & features**: the machine's Uninstall entries (64- and 32-bit) and those of signed-in users. Windows updates and hidden system components are left out. It doesn't use `Win32_Product`, which is slow and can make MSI packages repair themselves.
  - A signed-in user's own programs show that user's profile name under **For**. Programs and Features only shows your own, so a copy in someone else's profile can be on the list here but not there.
  - From Windows agent 1.0.62, the agent also checks each entry's program file. An entry whose program has gone (e.g. a per-user Chrome deleted without uninstalling) is marked **Left over** and isn't checked for vulnerabilities. Where the file's own version differs from the entry's, it's shown too; for browsers, 7-Zip, Notepad++ and VLC it's the one checked, as Chrome's business (MSI) installer leaves its entry at the version first installed.
  - From agent 1.0.63, an installer (MSI) entry that Windows Installer no longer knows about is marked **Left over** too. An upgrade that comes in under a new product code can leave the old entry behind (Chrome's business installer does), and Programs and Features hides it, so it's on Rollcall's list but not on yours.
  - For those programs, which have one copy per machine, only the newest entry is checked, unless the agent found an older copy's file (e.g. a real one in someone's profile).
- On Linux it's the package list from `dpkg` or `rpm`.
- The agent checks every run but only sends the list when something has changed, so reports stay small. If the add-on hasn't got a device's list (e.g. after a restore), it asks for it.
- **Newer versions** are highlighted (never alerted) with *Newer: …* under the installed version, and **Only the N with a newer version** filters to them. Find software shows them too.
  - **Windows:** the add-on downloads Microsoft's winget catalogue once a day (a few MB from `cdn.winget.microsoft.com`) and matches programs the way winget does: by their Uninstall key (MSI product code), then by name and publisher. Nothing runs on the servers, so it works on every Windows version, including Server 2016 and 2019. Programs that aren't in the catalogue (most line-of-business software) aren't checked.
  - **Linux:** the newer versions the package manager already knows about (`apt list --upgradable` or `dnf check-update` from its cache).
  - Turn it off with the `software_updates` option. Newer versions need Windows agent 1.0.34 or Linux agent 1.0.15.
- **Manage → Find software** searches every device's list by program or publisher, e.g. *TeamViewer*, and shows which devices have it and which versions. Click a device to open its Software tab. Before you type, it shows the ten programs on the most devices (versions and "(x64)" left out, so they count together) to click.
- This needs Windows agent 1.0.33 or Linux agent 1.0.14.

**Signed-in users:** the Details Overview shows who is signed in. Where there's more than one session, or a Remote Desktop or SSH session, a table lists each one: user, session (console, Remote Desktop or SSH), active or disconnected, idle time and when they signed in. On Windows this comes from `quser`, so disconnected Remote Desktop sessions are included; Windows Home editions only show the console user. On Linux it comes from `who`. Like security events, user names are only shown to Home Assistant admins. This needs Windows agent 1.0.32 or Linux agent 1.0.13.

**Network adapters:** the **Network** tab in Details lists each adapter with its status, link speed, addresses, MAC address, traffic (the average since the previous report) and error counts. Like the ports on an SNMP switch, nothing alerts until you tick **Alert** for an adapter that should always be connected, such as a second LAN, a team member, iSCSI or a backup network. The link speed when you tick it is remembered, so a cable or switch port that drops to a slower speed shows amber. Virtual adapters (Hyper-V vEthernet and the like) are labelled. This needs Windows agent 1.0.31 or Linux agent 1.0.12; the Linux agent leaves out loopback and Docker's own interfaces.

**Acknowledging alerts.** Most alerts on the Overview have an **Acknowledge** button, so you don't need to open each device. The same button is on each amber or red check in a device's details. What it does depends on the alert:

- **Something that happened** (alert-worthy events, security alerts, passwords found in files, changes to the agent's files, and additions to privileged groups such as Domain Admins): everything up to now is acknowledged, so it's green again straight away instead of after 24 hours. Anything new turns it amber again. Security events and failed-logon bursts don't time out at all: they stay until someone acknowledges them.
- **Something that's still the case** (a pending reboot, a stopped app pool, a backup that hasn't run, a disk filling up, an SNMP warning): it counts as OK while it stays as it is or better. If it gets worse (amber to red) it alerts again, and if it clears and later comes back it alerts again too.
- **A list of things** (Vulnerabilities, and WordPress's updates and closed plugins): it remembers exactly what was acknowledged. Something new, such as another update or a newer version of one already waiting, alerts again even though the check is no worse. Fixing some of them only makes it quieter. For Vulnerabilities it also remembers each program's version: once a program has been updated, anything it still has alerts again (an update that didn't reach the fix, say).
- **Not responding**, or a service check that fails (a port or web page): nothing to acknowledge. Pause the device instead.
- **Defender:** a threat is cleared on the device itself; the next agent report then clears the alert. There's no Acknowledge for it.

**Why you're acknowledging it** (1.149): you're asked to choose a reason, with a note if you like (shown with it):

- **Doesn't apply here**: counts as passed, in the [security score](#security-score) too.
- **Held back on purpose** (e.g. an update you're keeping off for a line-of-business app): no alerts, and it doesn't lower the score.
- **Accepted risk or fixing it later**: no alerts, but it still counts against the score.

Whichever you choose, it comes back by itself if the check gets worse, clears and comes back, or finds something new.

Acknowledging doesn't send a notification. **N acknowledged**, under the alerts, lists what's acknowledged, who did it and when, each with **Undo**. Event-type acknowledgements drop off that list after 24 hours. Ones you don't need to see, e.g. passwords in files that have to stay, can be **Dismiss**ed (or **Dismiss all**): they stay acknowledged but disappear from the Overview. If the problem comes back or gets worse, it alerts again as usual. Only Home Assistant admins and Rollcall editors can acknowledge.

**Graphs over time.** Rollcall keeps the disk space, network traffic, CPU and memory from each agent report, so you can see how they change, e.g. for capacity planning. **Graph** opens a graph under the item, with ranges of 24 hours, 7 days, 30 days, 90 days and a year. Hover for the figures at that time.

![A server's D: drive over a year: used space against its size, with when it'll be full at that rate](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/graphs.png)

- **Disks** (Storage tab): used space against the disk's size. Underneath, how fast it's growing and, if it is, roughly when it'll be full at that rate. The rate is worked out from the daily averages over the last 30 days, or the range shown if that's longer, once there are at least 3 days of history.
- **Network adapters** (Network tab): received and sent traffic for each connected adapter that carries traffic. That's physical adapters, and virtual ones with an address, such as a Hyper-V host's vEthernet: up to 6 per device. **Peak** shows the busiest figure in each period instead of the average. Each figure is the average between two agent reports (every few minutes), so a short burst reads lower than it was.
- **CPU and memory** (**Graph** next to CPU on the Overview tab). CPU is the reading at each report, so it shows how busy the device usually is rather than every spike. With the [agent service](#agent-service) connected there's also **Live**: the readings every 30 seconds for the last hour, updating by itself while it's open (the last two hours are kept, in memory only, so they start again when Rollcall restarts).
- **History builds up from the update onwards.** Nothing is filled in from before. The traffic graph starts at the second report after the add-on starts, because it's worked out from two reports.
- **Storage:** every report is kept for two days, then as hourly figures for a month, then as daily figures (average, lowest and highest) for `metrics_days`, 365 by default. That's a few MB per device for a year. Deleting a device removes its graphs; **Reset uptime** doesn't touch them.

**Roles** are found from the server's installed Windows roles and services: domain controller, DNS, DHCP, file server, DFS, print server, IIS, Remote Desktop (Session Host, Broker, Gateway, Licensing), Hyper-V, WSUS, Certificate Services, AD FS, NPS, SQL Server, Exchange, SharePoint and Veeam. Each role's services are watched if they're set to start automatically. Roles added or removed later are picked up on the next run.

**Updates.** The last update date is the newest of Windows Update history (which includes MECM and WSUS installs), the Setup event log (every package Windows installs, even with the Windows Update service disabled), and the installed-updates list. Details shows which source it came from, and the OS build. It's re-checked every 6 hours or after a restart, because it can be slow to find. To leave patch compliance to MECM, set `agent_patch_days: 0`; a pending reboot is still flagged.

**Storage health** covers Windows' own RAID (mirrored and RAID-5 volumes on dynamic disks, read with `diskpart`), Storage Spaces, and each physical disk's health, including SMART predicted failures. It also reads two vendors' RAID, which Windows sees only as one healthy-looking disk:

- **Dell PERC, through OpenManage Server Administrator (OMSA).** If `omreport` is installed, each run reads every controller, virtual disk and physical disk. A degraded or failed virtual disk, a failed disk or a controller fault is red; a rebuild or a disk predicting failure is amber. OMSA's chassis health (power supplies, fans, temperatures, voltages, memory, batteries, intrusion) becomes the **Hardware** check. "Hardware Log" (how full the server's own event log is) is shown but doesn't alert.
- **AMD RAIDXpert2.** Its events in the System log ("AMD RAID API") give each array's state. "Goes critical" is red until a rebuild starts; a rebuild in progress is amber with its percentage; "completed" or "goes online" is healthy. The state is remembered, so an array that has been critical for a long time stays red. Disks dropping out, timeouts and remapped bad sectors in the last 24 hours are amber.

Other hardware RAID controllers aren't covered; use the vendor's own alerting.

**Veeam backups.** On a Veeam server, or a device backed up by Veeam Agent, the agent adds a **Backups** check and tab:

- **Backup & Replication** (v12/13): every job's result is read from the *Veeam Backup* event log (backup, replication, backup copy, agent backup jobs managed by the backup server, and others).
  - A failed job is red, with one notification per failed run giving Veeam's reason. A warning is amber.
  - **A failure Veeam will retry** is amber for up to 3 hours. If no run has worked by then, it turns red and alerts, even if the backup server has since switched itself off (Rollcall works this out on its own clock). A job that failed and then had its next try stopped part-way (cancelled, or the server shut down before the retries finished) is red too, saying how many times it failed (Windows agent 1.0.81 or later). A job stopped on its own, with no failure before it, stays amber.
  - **Why?** on a job that warned or failed shows what went wrong in its latest run: each VM or item with its result, Veeam's reason and its own warning lines (e.g. *Cannot use CBT…* for a disk), and the run's warning and error lines. Well-known reasons get a 💡 explaining them. On the backup server it's read from Veeam's own record of the run (Veeam's PowerShell module, installed with the console). Backup & Replication 13's module needs PowerShell 7.6, so the agent (Windows agent 1.0.55+) runs the lookup in PowerShell 7 when it's installed; without it, the agent's log says so. Otherwise, and for Veeam Agent jobs, it comes from the warnings and errors in the Veeam event log during the run, which say that a VM warned but not why. Each run is looked up once.
  - **Backup copy jobs** that copy several source jobs log each copy as `<copy job>\<source job>`, and the copy job itself only logs when one of its own sessions ends. So a failed result for the copy job itself (e.g. a failed retry) counts as superseded once copies have finished since it and none of them failed. Its row then shows *Last run failed; N copy sessions have succeeded since*.
  - **A warning you've looked at?** **Acknowledge** on a job that finished with warnings turns it green until the job runs again. If that run warns or fails too, it's back; **Undo** takes the acknowledgement back.
  - **Only the repository filling up?** Veeam warns on every run once a backup repository is below its free-space threshold (*Backup repository is getting low on free disk space*), though the backup worked. When that's the run's only warning, the job stays **Warning** in the list, with a note, but doesn't alert. Any other warning alerts as usual, and running out of space altogether fails the job.
  - **Retired a job on purpose?** **Forget** on its row removes it from the list and its alerts straight away, which is tidier than **Ignore** when you're reorganising jobs. If a job with the same Veeam ID runs again, it comes back on its own. Forgotten jobs are listed under the table with **Bring back**. Jobs that haven't run for 60 days are forgotten automatically.
  - A copy job like that is also judged by its copies for being overdue: its **Last success** is the latest successful copy, and each copy has its own overdue check, so the copy job's own occasional entries don't make it look overdue.
  - Rollcall learns how often each job runs. A job with no successful run for more than about 1½ times its usual gap (at least 26 hours, or 8 days until it has a few runs of history) is amber, with one "backup overdue" notification. That catches a job that has been disabled or silently stopped.
  - **Not running, and you know why?** **Acknowledge** beside the "no successful run" text clears that until the job runs again (separately from acknowledging a warning). The next gap after that run alerts as usual.
  - **Only ever run by hand?** **Runs by hand** on its row stops it alerting for not having run lately; a run that fails or warns still alerts. **On a schedule** undoes it. A computer backed up by a Veeam agent policy with no schedule is treated that way automatically (Windows agent 1.0.74 or later on the Veeam server): both its row on the Veeam server and its own Veeam Agent job on the computer itself.
  - Jobs with no run for 60 days are dropped.
- **Agent policies** (Veeam Agents managed by the backup server, *Agent Policy* jobs): the policy's own run only sends its settings to the computers, so on its own it would look overdue while they back up every night. Each computer's backups are listed under the policy as `<policy>\<computer>`, like a copy job's sources, each judged and checked for being overdue on its own, and the policy itself isn't judged by its age. On the backup server the agent (Windows agent 1.0.56+) reads each computer's sessions with Veeam's PowerShell, once an hour (in PowerShell 7 for Backup & Replication 13), or, if there are none, when each computer's latest restore point was made. When the server can't list them, the computers that have their own Rollcall agent fill them in, marked *reported by PC01's own agent*. Reading them through Veeam's PowerShell is built from Veeam's documentation and checked with a stand-in; if it lists nothing on your server, the computers' own agents still fill the policy in.
- **Veeam Agent for Microsoft Windows** on the device itself: each session's result, from the *Veeam Agent* event log. It works whether the agent is standalone or managed by a backup server, through an agent backup job or a backup policy. A failure Veeam Agent will retry is amber; one it won't is red. Overdue runs are spotted the same way as above.
- **Backup for Microsoft 365:** each job's last status, from its PowerShell module, every 30 minutes (loading the module is slow). Failed is red; Warning, Stopped or Disconnected is amber; an enabled job more than 2 hours past its next scheduled run is amber ("missed"). Disabled jobs are listed but not checked.
- **Ignore** on a job in the Backups tab (`backup:<job name>`) leaves it out, e.g. a weekly test job.

**Other backup products** (Windows agent 1.0.56+) go in the same **Backups** check and tab, with the same red, amber, overdue and **Why?**:

- **Veritas NetBackup**, on the primary (master) server: the job list from `bpdbjobs -report -all_columns`. Each policy and client is a job (`Servers / srv01.example.local`), from its finished backups: status 0 is a success, status 1 (partly successful) amber, anything else red, with the status code and what it means (e.g. *status 58: can't connect to client*). Catalog backups are listed too. NetBackup keeps its job list for a few days; the agent keeps each job's history itself, so one that stops running is spotted as overdue.
- **HPE / OpenText Data Protector**, on the Cell Manager: the last week's sessions from `omnirpt -report list_sessions -tab`. Each backup specification is a job: *Completed* is a success, *Completed/Errors* and *Completed/Failures* amber (with the error and warning counts and how many disk agents failed), *Failed* and *Aborted* red.
- Both only list jobs; nothing is changed. Common NetBackup status codes and Data Protector's partial failures get a 💡 hint.
- **Not tested on real installs yet**: neither product is available to test with, so both are built from the vendors' documentation and checked against sample output in that format. If you use one, a sample of the command's output (with names replaced) in a GitHub issue would let it be confirmed.

**Alerted as they happen** (a notification for each):

- **Security log:** account locked out (4740), account created or deleted (4720/4726), member added to a security group (4728/4732/4756, e.g. Domain Admins), audit policy changed (4719), Security log cleared (1102). The IDs are in `agent_security_alert_ids`. Group members that are local accounts are named from their SID, and changes made by the device itself (LAPS, Group Policy) show as `SYSTEM`.
- **System log:** unexpected shutdowns and crashes (Kernel-Power 41, EventLog 6008, BugCheck 1001), disk and NTFS errors, and any Critical-level event. The list is in `agent_event_watch`, as `Source:ID` or just an ID.
- **Microsoft Defender:** every detection, saying whether it was removed.

**Failed logons** are grouped by account and source. Each group shows Windows' reason (e.g. "user name doesn't exist", "wrong password", "account locked out"), the logon type, the method (NTLM, Kerberos) and the client's device name. A user name sent with the domain already in it reads e.g. `contoso\svc_backup (with domain CONTOSO)`, which usually means a saved credential is typed wrongly.

**No account name**: Windows leaves the name out of some failed logons (the account shows as NULL SID), for example when the account is disabled. Rollcall says *No account name* and, from Windows agent 1.0.109, which account asked for the logon (often the server's own account, for a service on it), or the account's name from its SID when the event has one. A common case is Exchange's mailbox assistants (`MSExchangeMailboxAssistants.exe`, Kerberos, "account disabled") trying a mailbox whose account is disabled, such as a leaver's, shared or room mailbox, a few times a day. That's expected: Rollcall points it out, and **Filter…** stops counting it. The filter starts with that process filled in, so it covers only what Exchange asks for, not failed logons by anyone.

**Details** shows system info, CPU and memory, roles, disk bars, role services, other stopped services, IIS app pools, AD replication partners, DHCP scopes, Hyper-V VMs, printers, RDS sessions, Defender status, the last 24 hours of System and Application errors (the whole message, agent 1.0.71 on: a long one shows its first line, click it for the rest), and how long each agent run takes (**Agent run**: total time, CPU, peak memory and a breakdown by step). Hyper-V VMs show their uptime, CPU, memory and checkpoints (agent 1.0.58 on; checkpoints older than a week are highlighted). Failed logons and security events are at the top of the **Security** tab, with BitLocker, certificates and the Administrators group; LAPS is on the **Domain** tab, and known vulnerabilities on the **Vulnerabilities** tab. Security events and the Administrators group are shown to admins only.

![The Events tab: a long NETLOGON message opened to read in full](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/events.png)

In Details, **Group Policy** and **Time** are on their own **Domain** tab (and, from 1.94.2, **Domain security** on the PDC emulator). **Microsoft Defender** (Security tab) shows when the last quick and full scans finished (agent 1.0.52 or later). While a device is down, off schedule or its agent has stopped reporting, **Signed in** says nobody (it's off) or not known (no recent report), rather than showing who was signed in at its last report; the same goes for the **Signed-in user** line under the name.

### Ignores and exceptions

**Manage → Ignores and exceptions** (admins and editors) lists everything that's switched off, ignored or acknowledged, so nothing stays that way by accident: ignored checks (on one device or every device), acknowledged problems, devices with notifications off or paused, checks turned off on a device, security filters, password-scan folders not scanned, System files that don't count, vulnerabilities not alerted, hidden backup jobs, log hide rules, and SNMP, iLO and VMware problems ignored or acknowledged.

- Each shows where (a device, or **Every device**), what, who did it and when, and how long ago, oldest first, so the ones that have been there longest stand out. Anything ignored from a device's page from this version on records who and when; older ones, and ones set in Settings, say **not recorded**.
- Filter by kind or by typing (a device, a check, a person), and with **Devices** to the ones you tick or one of your tabs (with or without what applies to every device). Click a heading to sort by it, again to reverse. **Export CSV** and **Print** take what's shown. Click a device to open it.
- **Remove** takes one back: un-ignores it, withdraws the acknowledgement, turns the check back on, ends the pause, or deletes the filter, hide rule or Settings entry. Tick several and **Remove ticked** does them together. It asks first and needs edit rights; a log hide rule that stops events being kept needs an admin, as when it was made. Anything that couldn't be removed is listed with why.

### Search logs

![Search logs: every device's errors in one search, with filters, counts per hour and the commonest events](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/search-logs.png)

**Manage → Search logs** searches every device's logs at once, newest first: the events and errors agents report, other event logs you've brought in (AppLocker and the like), security events and failed logons, Defender detections, syslog, and the Sophos firewall's mail and attacks. Admins and editors only; security events and failed logons for Home Assistant admins only, as on each device's page.

- **The search box:** words must all appear, in any order and any case; `"quoted words"` as a phrase; `-word` leaves out anything with it. And:
  - `id:4625`, or several: `id:8003,8004`
  - `device:PC01` (part of a name works: `device:SRV` for every SRV device)
  - `user:jbloggs` (`CONTOSO\jbloggs` works too)
  - `level:error` (errors include critical), `level:warning`, `level:information`
  - `log:applocker`, `log:security`, `log:mail`
  - `source:syslog`, `source:firewall`, `source:security` and so on
- **Buttons** for when (last hour, 24 hours, 7 days, everything kept, or between two times), level, and which sources.
- **Summaries** over everything found: events per hour or day, the devices, event IDs and users with the most. Click one to add it to the search.
- **Each row:** time, device, source and log, event ID, level, user and message. Click the message for the rest of it and the event's details; click the device to open it on the right tab.
- **Export CSV**: everything found, up to 10,000 rows (times in UTC).
- **What it searches** is what Rollcall keeps, for `history_days`: from 1.107.0 that includes what agents report about their events and security (before, those were only kept for 24 hours, for each device's page). Each search reads up to the newest 20,000 of each kind; it says so if there were more, so narrow the time or add words. Searches by `id:`, `user:`, `device:` or words go through everything kept. A Sophos mail or attack line appears once, under Firewall, rather than as syslog too.

- **Filters** (left, from 1.108.0): tick boxes for the devices, sources and logs, event IDs, levels and users in what the search found, each with how many. Untick one to leave it out, or **only** to see just that one. They stay listed while unticked, so you can tick them back, and **Clear all filters** resets them.
- **Columns:** hide Source, ID, Level or User when you don't need them (remembered in this browser).
- **Saved searches:** **Save this search…** keeps the words, time, buttons and tick boxes under a name, shown as a chip above the search box for everyone who can use Search logs. Saving under a name already used replaces it; up to 50.
- **Hide rules:** open an event and choose **Hide events like this…** to hide the noise you've already looked at, such as an allowed program AppLocker reports every few minutes. A rule says which devices (one, or every device), and any of source, log, event ID and text it contains (in the message or the event's details), with a note saying why. **Hide rules** lists them, with who added each, when, and how many it hid in the current search.
  - Hidden events are left out of Search logs and of each device's Events, Other event logs, firewall and syslog views, with a count of how many, and **Show … hidden by rules** to see them anyway (greyed, with the rule's note).
  - They don't change alerts: use **Ignore**, or a security filter, for that.
  - Admins can also tick **Don't keep them at all**: matching events that arrive while the rule is on aren't stored, which saves space for really chatty ones. What arrived before is kept until it ages out; what arrives while it's on can't be got back. Only admins can add or remove such a rule.
  - Rules and saved searches are kept with the agent settings, so they're in Export.
- **Ask Claude, ChatGPT or Gemini** (when AI hints are on, in Settings → AI hints): open an event and choose **Ask …** about that event, or **Sum up** next to Export CSV for a summary of what the whole search found: what stands out, what to check first, and what's routine noise. The summary sends each distinct event once with how many times, on how many devices and when, at most 40 of them, not every row.
  - You see exactly what would be sent first, and nothing goes until you press **Send**.
  - Device names, domains, user names (including the ones in paths like `C:\Users\jbloggs`), addresses and the like are replaced with stand-ins such as `PC01` and `user1`. The answer is shown with the real names put back, here only; **What was sent** shows what the AI actually saw.
  - Security events and failed logons are never sent, and neither are passwords: event text with `password=…` is already hidden when it arrives.
  - Each question counts towards the daily limit for AI hints.

Not a replacement for a SIEM or log archive: it searches what Rollcall keeps for its own pages, across devices.

### Other event logs (AppLocker and more)

Windows keeps hundreds of logs under *Applications and Services Logs* in Event Viewer. From Windows agent 1.0.65, you can bring in the ones you want, e.g. AppLocker:

- **Choosing:** each agent sends the list of logs its computer has, with something in them (names, sizes and when they were last written, never their contents), at its first report and then daily. **Settings → Agents → Event and security logs → Other event logs to bring in** lists them across all your devices. Useful ones are marked **Suggested**, with what they're for, and come first: AppLocker, App Control (CodeIntegrity), Defender, NTLM auditing, Remote Desktop sign-ins, Task Scheduler, firewall rule changes, Sysmon and others. Find any other by name, or add one by its *Log Name* in Event Viewer.
- **What to bring in**, for each: **Errors and warnings** (the default), **Everything**, or **Only these event IDs**. AppLocker's suggestion is 8003 and 8004: what audit mode would have blocked, and what was blocked, not 8002, which logs every program allowed to run.
- **Alerts:** list any event IDs that should alert, e.g. 8004 for AppLocker blocking something. They alert like the System log's watched events: on the device's Events check, with a notification, and **Ignore** works the same way.
- **Where it shows:** each device's **Events** tab, under **Other event logs**: a button per log, a search box, events per day and the commonest events, and each event with its details (click the message). For AppLocker there's also a summary of **what AppLocker stopped, or would have in audit mode**, grouped by program, publisher and user, with how many times and when last. With AppLocker in audit mode, that's the list of what would break if you switched it to enforce.
- **Limits:** up to 20 logs; each report brings up to 100 events per log (anything more is counted and logged), reading back up to a day when a log is first chosen. Events are kept for `history_days`.
- **Who sees it:** admins and editors only, as event text can name users, files and commands.
- **Never collected:** PowerShell's script contents (events 4103 and 4104, and the classic Windows PowerShell log's 800), whatever is chosen, as they can hold whole scripts, passwords included. Anything written like `password=…` or `-Password …` in other events is replaced with *(hidden)*, by the agent and again by Rollcall. The Security, System and Application logs aren't offered here, as they have their own sections.
- **Signed:** the list of logs to read is signed with Rollcall's own key, like the addresses agents report to. A reply changed on the way can't make an agent send logs nobody chose; the agent keeps its list and says so in its log.

Not a replacement for a SIEM or a log archive: it's for recent, filtered events you want to see beside the device, and alerts on the few that matter.

### LAPS

On devices where a LAPS policy applies (agent 1.0.18 or later), Rollcall checks that the managed local admin password is being rotated on the schedule the policy sets. It covers Windows LAPS (from Group Policy, Intune or local configuration, backing up to AD or Entra ID) and legacy Microsoft LAPS (AdmPwd), including Windows LAPS' legacy emulation mode.

- **The policy** is read the way Windows reads it: Intune, then Group Policy, then local configuration, then legacy. That includes the password age and the managed account.
- **The due date** comes from the password's expiry on the computer's own AD object (`msLAPS-PasswordExpirationTime`, or `ms-Mcs-AdmPwdExpirationTime` for legacy LAPS), which is what LAPS itself works from. The device can read the expiry; the password itself is never read. The lookup happens at most hourly.
- **Without AD** (Entra ID backup, or a laptop away from the office), the due date is the last rotation plus the policy's password age. The last rotation comes from the managed account's password-last-set time and Windows LAPS' own events (10018/10029 backed up, 10020 account updated).
- **Alerts:** amber once rotation is more than a day overdue, red once it's more than `agent_laps_overdue_days` (3) overdue. Also amber when the latest LAPS run failed (event 10005, with its error), the managed account doesn't exist, there's no password in AD yet, backup is disabled in the policy, or a legacy policy is set with no LAPS client installed.
- **Away from the domain network:** a laptop that can't reach a domain controller can't rotate or back up its password, so LAPS failing there isn't news. When the LAPS error says it couldn't find a domain controller, or Group Policy and time sync can't reach one either, or Group Policy hasn't applied for over two days, the check says *Hasn't been on the domain network since 9 Nov* (the last time Group Policy applied) instead of the bare error, and stays amber: no alert for LAPS alone. It catches up once the device is back on the network. A device started less than two hours ago is amber rather than red too, since LAPS normally catches up within an hour.
- **Domain controllers:** Windows LAPS manages the DSRM password there, if *Enable password backup for DSRM accounts* is on.
- **Devices without LAPS** don't get the check. To leave it off one server, use **Ignore** (`laps:laps`).

The Domain tab shows the product, where the policy comes from, where it backs up to, how often it rotates, the managed account, when the password was last set and when it expires, the last backup and the last LAPS run.

### BitLocker

Rollcall checks BitLocker on each fixed drive of physical devices (agent 1.0.21 or later; the TPM check needs 1.0.22). It reads the state from Windows (WMI), the same as `manage-bde -status`, and never reads the keys or recovery passwords.

- **Which devices:**
  - **Virtual machines** (Hyper-V, VMware, VirtualBox and others) aren't checked; their drives are still listed.
  - A physical device with a BitLocker-encrypted drive is always checked.
  - One that doesn't use BitLocker is only expected to when it has a TPM, and `agent_bitlocker_require` covers it: `workstations` (Windows 10/11, the default), `all` (servers too) or `off`. No TPM, no warning. A TPM that's turned off still counts as present, and the alert says it's turned off.
  - Devices without BitLocker installed (servers without the feature) don't get the check.
- **The TPM** is read from Windows (`Win32_Tpm`), the same as `Get-Tpm`: its version, maker, and whether it's turned on. The Security tab shows it, and why a device isn't checked when it isn't.
- **Amber** when a fixed drive isn't encrypted, protection is suspended, encryption is paused, the drive is being decrypted, a drive is locked, or the Windows drive has no recovery password (so it couldn't be recovered if the TPM failed). It never goes red: an unencrypted drive isn't an outage.
- **Suspended protection** is often deliberate: Windows Update and firmware updates suspend it until the next restart. When a restart is pending the alert says so, and it clears once the device restarts and protection resumes.
- **Encrypting** shows the percentage and stays green.
- Removable drives (BitLocker To Go) and drives without a letter aren't checked.

The Security tab shows each drive with its state, protection, encryption method and what unlocks it (TPM, PIN, recovery password, password…). To leave out one drive, use **Ignore** on its row (`bitlocker:D:`); to leave the check off a device, **Ignore** the whole check (`bitlocker:bitlocker`).


#### Recovery keys in AD

**BitLocker key in AD** (1.146, Windows agent 2.1.18) checks that each BitLocker-protected drive's current recovery password is stored in Active Directory, for domain-joined devices.

- **How:** each device's agent reports the IDs of its recovery passwords (an ID only, never a password), and once an hour the PDC emulator's agent lists the recovery entries stored in AD: the computer each is under and the ID it's named with, never the recovery password itself. Rollcall matches the two.
- **Green** when every protected drive's current recovery key is in AD; **amber** when one isn't, when only an older key is (the drive's key has changed since), or when a drive has no recovery password at all. Not shown until the PDC emulator's agent (2.1.18) has reported, or for devices not in a domain (Entra-joined devices keep their keys in Entra ID, which Rollcall can't see).
- **Back up BitLocker key to AD** (an action, on the device's Security tab or on many devices at once) does what `manage-bde -protectors -adbackup` does for each protected drive, or backs up to Entra ID on an Entra-joined device. A drive with no recovery password gets one first, so there's something to back up. The check turns green after the PDC emulator's next hourly look.

**No keys in AD at all?** The Group Policy setting that does it is *Computer Configuration → Administrative Templates → Windows Components → BitLocker Drive Encryption → Operating System Drives* (and *Fixed Data Drives*) → **Choose how BitLocker-protected operating system drives can be recovered**, with **Save BitLocker recovery information to AD DS** ticked. The older *Store BitLocker recovery information in Active Directory Domain Services (Windows Server 2008 and Windows Vista)* is ignored by Windows 10 and 11. Either way, a drive encrypted before the policy applied isn't backed up by itself: run the action (or `manage-bde -protectors -adbackup C: -id {ID}`) once.

### Exchange

On Exchange servers (agent 1.0.27 or later), Rollcall checks mail flow and the databases. It's on the **Roles** tab.

- **Queues**, from Exchange transport's performance counters: waiting for delivery, submission, retrying, unreachable and poison. **Amber** at `agent_exchange_queue_warn` (250) or more waiting for delivery, 10 or more unreachable, or anything in the poison queue.
- **Back pressure**, from transport's events (15004–15007). **Red** when it's High, because transport has stopped accepting mail (often a full disk on the queue database's drive). **Amber** at Medium.
- **Server components**, from the state Exchange keeps in the registry. **Amber** in maintenance mode (ServerWideOffline inactive) or when a component such as HubTransport is inactive. ForwardSyncDaemon and ProvisioningRps are normally inactive and don't count.
- **Database copies** (mounted, healthy, copy and replay queues, search index), read every 15 minutes with the Exchange snap-in. **Red** when a copy has failed or is dismounted; **amber** when one is suspended, disconnected or over 10 logs behind, or its search index has failed. The agent runs as the computer's account. If Exchange doesn't let it read database copies, Details says so and everything else is still checked.
- Exchange's certificates, including the Auth certificate, are covered by the [Certificates](#certificates) check.

To leave the check off a server, ignore it (`exchange:exchange`).

### Time

On every domain-joined Windows device (agent 1.0.46 or later), the agent measures how far its clock is from the domain with `w32tm /stripchart`, the same as running it by hand. It's on the **Domain** tab.

- **Domain members** are compared with the domain controller they use; **other domain controllers** with the PDC emulator, which the rest of the domain takes its time from.
- **Amber** when the clock is `agent_time_warn_seconds` (60) or more out, or Windows Time isn't syncing from anything ("Local CMOS Clock", "Free-running System Clock" or NoSync). **Red** at `agent_time_crit_seconds` (240) on two reports in a row: Kerberos refuses sign-ins at 5 minutes, so that's a warning before people can't log on.
- **The PDC emulator** has nothing to compare with, so it's checked for a real time source instead: amber when it runs on its own clock, since the whole domain then drifts with it. Point it at an NTP server (`w32tm /config /manualpeerlist:"pool.ntp.org" /syncfromflags:manual /reliable:yes /update`).
- If the domain controller can't be reached for the comparison, the check says so and stays green, rather than alerting for something the time isn't to blame for.
- Can be ignored on a device (`time:time`).

### Resources (memory and CPU)

Every agent (Windows, Linux and the OpenWrt router agent) is checked for memory and CPU:

- **Memory** is amber at `agent_memory_warn` (90%) used and red, with an alert, at `agent_memory_crit` (95%) for two reports in a row. Memory used is worked out from what the system reports as available (`MemAvailable` on Linux and routers, free physical memory on Windows), the same figure as in Details.
- **CPU** is amber when it's at `agent_cpu_warn` (90%) or more in each of the last `agent_cpu_reports` (3) reports, about 15 minutes. Each report's reading is a moment, so one spike doesn't count, and a missed report starts the count again. CPU is never red: busy isn't broken.
- **Routers** (router agent 1.0.2 or later) are also amber when the 15-minute load is above the number of CPU cores, a sign the router can't keep up.
- **SQL Server and Exchange** keep most of a server's memory for themselves by design, so memory isn't checked on those servers unless you give the device its own memory limits.
- **Each device can have its own limits**: in Details, under **System**, choose **Change** next to the Resources line. Blank uses the add-on's setting, 0 turns that one off, and **Don't check memory or CPU on this device** turns the check off.

### Group Policy and SYSVOL replication

**Group Policy** is checked on every domain-joined device (agent 1.0.26 or later), from Group Policy's own results in the System log.

- **Amber** when the latest result is a failure and policy hasn't applied for 3 hours. Policy refreshes every 90 minutes or so, so a failure at start-up (before the network is up) that the next refresh fixes doesn't alert.
- Failures are explained, e.g. *Couldn't read a policy from SYSVOL* (1058), *Couldn't find a domain controller* (1054), *No network connection to a domain controller* (1129), *A settings extension failed* (1085), with Windows' own message.

**SYSVOL replication** is checked on domain controllers, using DFS-R's state for the SYSVOL folder and its event log over the last 7 days.

- **Red** when DFS-R has stopped replicating SYSVOL: after an unclean shutdown (event 2213, which needs resuming with the command in the event), because the DC was offline longer than DFS-R allows (4012, which needs a non-authoritative sync), or the folder is in error.
- **Amber** while it can't reach a partner for over an hour (5002/5008/5014 with no 5004 since), during initial sync or recovery, or while SYSVOL still replicates with FRS. FRS isn't supported from Windows Server 2019; migrate with `dfsrmig`.

Group Policy is on the **Domain** tab, with Time; SYSVOL replication is on the **Roles** tab, as part of the domain controller role. Each can be ignored on a device (`gpo:gpo`, `sysvol:sysvol`).

### DFS Replication

**DFS Replication** is checked on servers with the DFS Replication role (agent 1.0.44 or later), for every replicated folder except SYSVOL (checked above on domain controllers). It uses DFS-R's state for each folder and its event log over the last 7 days, and is on the **Roles** tab with each folder's state and the recent DFS-R events.

- **Red** when replication has stopped: after an unclean shutdown (event 2213, which needs resuming with the command in the event), because the server was offline longer than DFS-R allows (4012, which needs a non-authoritative sync), its database couldn't be recovered (2104), a folder is in error, or the DFS Replication service isn't running. Like other serious agent checks, it turns red on the second report in a row.
- **Amber** while DFS-R recovers its database after an unclean shutdown (2212, until 2214 or every folder is back to normal). This is often a long scan of the volume, during which files can be slow or unavailable even though the server answers. Also amber while a folder is in initial sync or auto recovery, or when it can't reach a partner for over an hour (5002/5008/5014 with no 5004 since).
- **Any other DFS-R error** in its event log in the last 24 hours also turns it amber, e.g. **6404** (a replicated folder's local path is invalid or can't be reached), until that folder has been back to normal for an hour or the error hasn't recurred for a day. They're listed under **Other errors and warnings** with how many times each happened; common ones are named (6404, sharing violations 4302/4304, staging space 4202/4206) and the rest show Windows' own first line. Warnings are listed but don't alert (agent 1.0.46).
- A folder that's expected to be out of step can be ignored with **Ignore** next to it (`dfsr:Folder name`); an error by its ID (`dfsr:event:6404`); the whole check with `dfsr:dfsr`.

### SQL Server

On servers running SQL Server (agent 1.0.25 or later), Rollcall checks each running instance. It's on the **Roles** tab.

- **Databases:** each one's state, recovery model, last full or differential backup, last log backup, and log size and use. **Red** when a database is suspect, recovery pending or in emergency mode. **Amber** when it's offline.
- **Backups:** **amber** when a database has had no full or differential backup for `agent_sql_backup_hours` (36). Any backup that SQL Server records counts, including Veeam's application-aware backups. Not checked: system databases, databases created since, snapshots, availability group databases that are backed up on another replica, and databases their own application protects (Veeam's configuration database, WSUS's SUSDB).
- **Logs:** **amber** when a database is in full (or bulk-logged) recovery, its log is waiting for a log backup, and there hasn't been one for a day. In that state the log keeps growing until the disk fills. Either back the log up, or switch the database to simple recovery if point-in-time restores aren't needed.
- **SQL Agent jobs:** **amber** when an enabled job's last run (in the last 30 days) failed, with SQL Server's message.

**Permissions.** The agent connects as the computer's own account, `NT AUTHORITY\SYSTEM`, with read-only queries. On SQL Server 2012 and later that account can see the databases, but often not the backup history or SQL Agent jobs. When it can't, the check goes amber and Details shows this script, which grants read-only access:

```sql
USE [master];
GRANT VIEW SERVER STATE TO [NT AUTHORITY\SYSTEM];
USE [msdb];
IF USER_ID('NT AUTHORITY\SYSTEM') IS NULL CREATE USER [NT AUTHORITY\SYSTEM] FOR LOGIN [NT AUTHORITY\SYSTEM];
ALTER ROLE [db_datareader] ADD MEMBER [NT AUTHORITY\SYSTEM];   -- backup history
ALTER ROLE [SQLAgentReaderRole] ADD MEMBER [NT AUTHORITY\SYSTEM];   -- SQL Agent jobs
```

If the agent can't log in at all, create the login first: `CREATE LOGIN [NT AUTHORITY\SYSTEM] FROM WINDOWS;`.

**Windows Internal Database** (WID, `MICROSOFT##WID`) is the cut-down SQL Server that Windows roles install for themselves: WSUS, AD FS, the RD Connection Broker and IPAM. The agent connects to it through its local pipe and lists its databases. Only their state is checked: red if one is suspect, amber if it's offline. There are no backup, log or job alerts, because each role looks after its own data. A WID the agent can't reach doesn't alert. Microsoft doesn't support changing WID's logins or settings, so no permissions are needed or recommended.

To leave out a database, use **Ignore** on its row (`sqldb:<name>`, or `sqldb:<instance>\<name>`); a whole instance, **Ignore** by its name (`sqldb:<instance>\*`, e.g. `sqldb:MICROSOFT##WID\*`); a job, `sqljob:<name>`; the whole check, `sqldb:sql`.

### Scheduled tasks

The agent (1.0.24 or later) lists the scheduled tasks outside Task Scheduler's **Microsoft** folder: your own scripts and jobs, and other vendors' tasks. Each one shows the account it runs as, when it last ran, its result, and when it's next due. They're on the **Services** tab.

- **Amber** when a task's last run failed, or a timed task (daily, weekly, monthly, one-off) missed a run or is over an hour past its due time. The result code is explained where it's a common one, e.g. `0x1` (script error), `0x8007052E` (the account's password is wrong), `0x80070569` (the account isn't allowed to log on as a batch job).
- **Runs missed while the computer was off don't count.** Windows counts those as missed too, so a server started in the morning would otherwise report every overnight run it slept through. Rollcall compares them with when the computer started: runs missed before then show as *Missed while off* and don't alert. A task that then still hasn't run a day after start-up (a week for weekly tasks) is amber again, and so is one that hasn't run for over a week because its runs always fall while the computer is off (Rollcall suggests ticking *Run task as soon as possible after a scheduled start is missed*).
- **Rollcall's own agent task** (*Rollcall Agent*, every 5 minutes) isn't watched here: the agent's reports already show whether it runs.
- **Not alerted on:** disabled tasks; tasks that are running; results that just mean "ready" or "hasn't run yet"; and other vendors' updaters that fail routinely (Edge, Google, OneDrive, Adobe, Mozilla, Intel, NVIDIA and similar), which show as *Not watched*.
- **Servers only.** Windows 10/11 PCs list their tasks but don't alert, as they're full of vendor tasks.
- It clears once the task next runs successfully. To leave one out, use **Ignore** on its row (`task:<name>`); to leave the check off a server, ignore the whole check (`task:tasks`).

### Certificates

The agent (1.0.23 or later) lists the certificates with a private key in the device's **Personal**, **Remote Desktop** and **Web Hosting** stores, and when each expires. That covers certificates the network check can't see, such as LDAPS on domain controllers, SQL Server, RD Connection Broker and internal services. Keys are never read.

- **Amber** within `cert_warn_days` (30) of expiry, **red** within `cert_crit_days` (7) or once expired. These are the same options as the network certificate check.
- **Renewals don't alert.** When a newer certificate with the same name is valid, the old one is marked *Replaced*. A certificate that expired over 30 days ago and isn't bound to anything is marked *Old, not in use*. Neither counts.
- **Used by** shows what a certificate is bound to: HTTPS bindings (IIS, RD Gateway, WinRM, ADFS), from `netsh http show sslcert`, and the Remote Desktop listener. Services such as LDAPS and SQL Server pick a certificate themselves, so every certificate counts, bound or not.
- Windows' own self-signed Remote Desktop certificate isn't checked, because Windows renews it.
- To leave one out, use **Ignore** on its row (`cert:<thumbprint>`, or `cert:<name>`); to leave the check off a device, ignore the whole check (`cert:certs`).

### ASP.NET machine keys

On IIS servers (agent 1.0.83 or later), the agent looks for fixed ASP.NET machine keys: a `<machineKey>` with its own `validationKey` or `decryptionKey` rather than `AutoGenerate`. It reads `machine.config` and the root `web.config` of each .NET version, and the `web.config` of each site, application and virtual folder. Whoever has a site's machine key can make ViewState the site trusts, and that runs code on the server. They're on the device's **Security** tab.

- **Red:** a key on [Microsoft's list of publicly disclosed machine keys](https://github.com/microsoft/mstic/tree/master/RapidReleaseTI) (keys copied from documentation and code samples, over 3,000 of them).
- **Amber:** a fixed key unchanged for over `agent_machine_key_days` (180) days. `0` turns the age off.
- A newer fixed key is listed but fine: Exchange, SharePoint and web farms need the same key on every server.
- **How old:** a key doesn't record when it was made, so the count starts from the file's last change (the key can't be newer than that). After that the agent remembers the key, so a file rewritten with the same key (an update, say) keeps its age, and a new key starts again.
- **The keys never leave the server.** The agent hashes each one there (SHA-256) and compares it there with Microsoft's list, which Rollcall sends once to IIS servers that have a fixed key. The report says only which file, since when, and whether it's on the list. The list is Microsoft Threat Intelligence's, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- **To fix:** remove the fixed keys so ASP.NET makes its own, or put new ones in (IIS Manager → the site → **Machine Key** → **Generate Keys**) on every server that shares them, then restart IIS. If a disclosed key was in use, new keys alone aren't enough: the server may already have something left behind, so check it.
- To accept one, use **Ignore** on its row (`machinekey:<file>`).
- **Couldn't read:** a file the agent may not read (it runs as SYSTEM: usually a folder whose permissions leave SYSTEM out, or a site served from a share) is listed under **Couldn't read** with the reason, and the rest are still checked (agent 1.0.84). Give SYSTEM, or the server's computer account for a share, read access to have it checked.
- **Folders on another server** (a virtual folder on `\\server\share`) are checked when the server's computer account may read them. When it may not, which is usual (IIS reaches them with its own credentials), they're only counted ("1 folder on another server not checked"), not listed as a problem (agent 1.0.85).

### Domain security

The domain-wide checks run on one domain controller only: the one holding the **PDC emulator** role (agent 1.0.28 or later). They're read from Active Directory once an hour, as the DC's own account, and are on its **Domain** tab, with Group Policy and Time. Like security events, they're shown to admins and editors only.

- **Privileged groups:** the members of Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Server Operators, Backup Operators, Print Operators, DnsAdmins and Group Policy Creator Owners. Rollcall remembers who was there; anyone added later is highlighted with the time, and the check is **amber for 24 hours**. Removals are listed too. Members there when Rollcall first looked show as *before monitoring*. The DC's security log still reports each change as it happens (events 4728/4732/4756); this check covers changes made on any DC and gives the full picture.
- **KRBTGT:** **amber** once its password is over `agent_krbtgt_days` (180) days old. Reset it twice, some hours apart, so tickets issued with the old key expire in between.
- **Entra Seamless SSO** (agent 1.0.83; only where Seamless SSO is set up): the `AZUREADSSOACC` computer account's password is the Kerberos key shared with Entra ID, and it never changes by itself. **Amber** once it hasn't been rolled over for `agent_sso_key_days` (30) days, as Microsoft recommends. Roll it over with `Update-AzureADSSOForest` (from Entra Connect's AzureADSSO module), for each forest. Where the account doesn't exist, nothing is shown.
- **Accounts that don't require a password** (enabled, with *password not required* set): **amber**. To accept one, use **Ignore** on its row (`aduser:<name>`).
- **For review, without alerting:** enabled accounts whose password never expires, and enabled users and devices with no logon for 90 days. *Last logon* is AD's replicated value (`lastLogonTimestamp`), which can be up to 14 days behind.

To leave the check off, ignore it (`domain:domain`).

### Group Policy changes

On each domain controller with the agent (2.1.14 or later), **Group Policy changes** lists GPOs created, edited, deleted, renamed, enabled or disabled, and links added or removed on a domain, site or OU, with who did it and when, from its Security log (events 5136, 5137 and 5141). Changes are kept 30 days, and each change is one line however many events Windows logs for it.

The check goes amber for 24 hours after a change, until it's acknowledged; **Alert on Group Policy changes** (`agent_gpo_alert`, Settings) off keeps the list without the amber. A change shows on the domain controller it was made on, so it's worth the agent on every DC.

It needs **Audit Directory Service Changes** (Success), which is off by default: in the Default Domain Controllers Policy, Computer Configuration, Policies, Windows Settings, Security Settings, Advanced Audit Policy Configuration, DS Access. The check says when it's off.

![Group Policy changes on a domain controller: links changed, edited, created, with who and when](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/gpo-changes.png)

### Privileged access

**Privileged access** (1.144) alerts when someone is added to a privileged group: Domain Admins, Enterprise Admins, Schema Admins, Administrators (a computer's own, or the domain's built-in one on a domain controller), Account, Backup or Server Operators, DnsAdmins, Group Policy Creator Owners, Key Admins. On Linux, sudo and root.

- **At once**, from the security log's group-membership events (4728, 4732 and 4756) as the agent reports them, and also from the group's own list of members, which each report carries (so it's seen even with auditing off).
- **Red** on servers and domain controllers, **amber** on workstations, for 24 hours until acknowledged on the Security tab. **Additions to privileged groups** (`agent_priv_alert`, Settings) can make it amber everywhere, or off (listed without alerting). Domain security's additions follow the same setting.
- **One alert, not three** (1.146): an addition Privileged access alerts on doesn't also turn the **Security** check amber (the event is listed there, marked *Alerted under Privileged access*), and Domain security on the PDC emulator doesn't alert on it again either. With **Additions to privileged groups** off, Security and Domain security alert on them as they did before.
- **Left out:** changes Windows makes itself (by SYSTEM: Restricted Groups, LAPS), security events you've filtered, and accounts in the device's Ignore list as `admin:ACCOUNT` (a service account that's meant to be there).

![Privileged access on a domain controller: an account added to Backup Operators, waiting to be acknowledged](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/privileged.png)

### Administrators group

The Security tab (admins only, agent 1.0.17 or later) lists every direct member of the device's built-in Administrators group, with its type (user or group), where it's from (Local, Domain, Azure AD, Built-in) and its SID.

- The built-in Administrator and disabled local accounts are marked. A SID Windows can't name shows as "Unknown (deleted?)", usually an account that has since been deleted. An Azure AD (Entra ID) SID is labelled as such.
- Groups in the list (e.g. Domain Admins) are listed, not expanded into their members.
- On a domain controller, this is the domain's built-in Administrators group.
- Rollcall remembers the list. Anyone added after it first looked shows the date they appeared and is highlighted for 30 days. Additions and removals are listed under **Changes**, at the agent's next report. Additions also raise the usual 4732 security-event alert.

### Updates from MECM (Configuration Manager)

On a Windows computer with the Configuration Manager client (agent 1.0.69 or later), the agent reads the client itself, over WMI: nothing is asked of the site server and no account is needed. The device's details get an **Updates (MECM)** section: the client's version, site and management point, when it last sent hardware inventory, its coming maintenance windows, and each update deployed to it with its state (e.g. waiting for a maintenance window, restart needed, failed with its error code) and deadline.

- **The Updates (MECM) check** is amber for an update that failed to install, one past its deadline and still not installed, or a client that hasn't sent inventory for 14 days (it may have stopped working, so nothing gets patched). Acknowledging it covers what's there now; another failure or missed deadline alerts again.
- **Maintenance windows:** a computer that stops answering inside its maintenance window (for software updates, all deployments or restarts) shows **Restarting for updates** in Alerts instead of going down, and only alerts if it isn't back 5 minutes after the window ends. Back in time, and there's nothing to say.
- **Outside business hours** is listed apart: it's the time outside the business hours set in Software Center, when updates set to install outside them may go. It isn't a maintenance window, so it doesn't hold alerts.

### Old TLS and weak ciphers on the computers

The agents also report what the computer itself still allows (`agent_weak_tls`: `warn`, the default, `show` or `off`), as a **Weak TLS** check:

- **Windows:** SCHANNEL's server-side switches for SSL 3.0, TLS 1.0 and TLS 1.1 (where they're set in the registry; otherwise Windows' own default for that version: TLS 1.0 and 1.1 are on by default before Windows 11 24H2 and Server 2025, so **Server 2019 and 2022 will show amber until they're turned off**), and the enabled cipher suites (`Get-TlsCipherSuite`) that are RC4, 3DES, DES, NULL, EXPORT or anonymous, unless SCHANNEL has that cipher turned off. NULL suites only count when SCHANNEL's NULL cipher has been turned on. Rollcall can turn them off (below), as can IIS Crypto or the `SCHANNEL\Protocols\…\Server` `Enabled=0` registry values.
- **Linux:** SSH's weak ciphers (CBC, arcfour, 3DES, blowfish), MACs (MD5, 96-bit, UMAC-64) and key exchanges (SHA-1 Diffie-Hellman), from `sshd -T`, and OpenSSL's system settings if they allow TLS below 1.2 (`MinProtocol`).
- Each device's **Security** tab has **Old TLS and weak ciphers**: every protocol, on or off and how it's set, and anything weak that's allowed, with what to do. **Ignore** on a row leaves that one item out of the check on that device (it's then listed under Ignores and exceptions), for something you've decided to live with.
- **Turn off old TLS and weak ciphers** (Windows agent 2.1.21), in that section and under **Actions** (**TLS**), on one device or many: sets what IIS Crypto's **Best Practices** template does. SSL 2.0 and 3.0, TLS 1.0 and 1.1 (and PCT and Unified Hello) off for server and client, TLS 1.2 on; the NULL, DES, 3DES, RC2 and RC4 ciphers and MD5 off; Diffie-Hellman keys of at least 2048 bits; and .NET (where it's installed) set to use Windows' TLS. The cipher suite order is left alone. It takes effect at the next restart, which the section offers until then. The values from before are kept on the computer, and **Undo** puts them back. Check first that nothing old still needs them (old clients or devices, printers and scanners, older SQL Server drivers). A Group Policy that sets the same values wins over it.
- Acknowledging it covers what's there now: something else weak turned on alerts again. `show` keeps the check without it ever going amber.
- **One device that can't be fixed** (an old iDRAC, say): tick **Accept old TLS and weak ciphers here** in its Edit (**Schedule and alerts** tab). Its certificate checks and its agent's Weak TLS check still say what it accepts, marked *accepted for this device*, but never go amber for it.

### Updates from Action1

If you patch with [Action1](https://www.action1.com), Rollcall can read what it knows about your computers. Nothing is installed on the computers for this, and Rollcall only reads: nothing is ever changed in Action1.

1. In Action1, **Configuration → API Credentials → Add API Credentials**, with a role that can only read.
2. In Rollcall, **Settings → Agents → Action1**: pick the region your Action1 account is in (`na` for app.action1.com, `na2`, `eu`, `uk` or `au`), paste the client ID and secret, and save. Leave the organization blank for every organization the key can see, or put one organization's ID.

Rollcall reads every endpoint every 30 minutes (Home Assistant needs internet access for this) and matches each to a device here by name (short names, ignoring case), then by address. The secret is stored with the add-on's settings, sent only to Action1, and never shown again.

- **The Updates (Action1) check**, on each device Action1 manages, is amber for critical updates waiting, or an endpoint Action1 hasn't heard from for 14 days (its agent may have stopped working, so nothing gets patched). Other updates and a restart that's needed are shown but don't turn it amber. Acknowledging it covers the critical updates waiting now; another one alerts again.
- The device's details get an **Updates (Action1)** section: the endpoint's name, status and OS, when Action1 last heard from it, and the updates waiting.
- **Settings → Agents → Action1** shows when it was last read (or why it couldn't be), and the gaps both ways: Windows devices with Rollcall's agent that Action1 doesn't know, and Action1 endpoints that aren't in Rollcall. **Check now** reads it straight away.
- With offline mode on, Action1 isn't read.


**Automations** (maintenance windows, scheduled restarts and update deployments): Rollcall also reads Action1's scheduled automations and their recent runs.

- Each device's details have an **Action1 automations** section: the automations that cover it (all endpoints, the device itself, or a group it's in), their schedule in words (*every 6 hours*, *Mon, Thu at 22:00*), the next run, what they do, and their last three runs with how each went. An automation that can restart the computers it runs on (a restart, or updates with automatic reboot) is marked **may restart**.
- **Restarts expected:** if a device stops answering while an automation that may restart it is running (from its start until two hours after), Rollcall holds it amber as *restarting for Action1* instead of alerting, as it does for a backup, and only alerts if it isn't back soon after.
- **Settings → Agents → Action1** says how many automations there are, and lists any run in the last week that didn't succeed. A run's result is for the whole run, across every device it covers.
- The API key needs permission to view automations; without it, endpoints are still read and Settings says the automations couldn't be.

### Hardware

The **System** section in a device's details shows its make and model (or what it runs on, for a virtual machine) and its serial number (**Service tag** on a Dell), whatever the line under its name on the Overview is set to show.

A **Hardware** section (Windows agent 1.0.69, Linux 1.0.27) lists:

- **Processors:** each one's model, cores and threads.
- **Memory:** the total, type and speed (e.g. DDR4 2400 MT/s), how many slots are used of how many, and the most the board takes. Under **Memory modules**, alike modules are on one line with their slots, e.g. `4 × 32 GB DDR4 2400 MT/s · Hynix HMA84GR7AFR4N-VK (A1, A2, B1, B2)`.
- **BIOS** version and date, and the motherboard.
- **Disks:** each one's model, size, SSD or HDD, and connection. On Windows these come from the storage check (a disk behind a RAID controller shows as the controller's virtual disk).

They're read daily and only sent when something changes, so adding a memory module shows within a day, and is noted in the add-on log. On Linux, memory modules need `dmidecode` (`sudo apt install dmidecode`); without it you get the total but not each module.

### System file check

An optional weekly `sfc /verifyonly` (agent 1.0.59 or later): Windows' own check that its system files are as they should be. The check is read only, the `/verifyonly` form, which never repairs or changes anything. Repairing is a separate button, only when you ask (see **Repair** below).

- **Turning it on:** `agent_sfc` chooses which devices run it (`off`, `servers`, `workstations` or `all`; off by default). Each device can also be turned on or off in its details, under **System files**, whatever the setting.
- **When:** weekly, from `agent_sfc_day` at `agent_sfc_hour`, in Rollcall's time. Devices take turns (Windows agent 1.0.74 or later), so they don't all load the same disks at once:
  - **VMs on the same Hyper-V host, and the host itself,** run one at a time, each starting as soon as Rollcall has the last one's result. A VM that doesn't pick up its turn within 30 minutes (it's off) goes to the back, and one still going after 4½ hours gives way to the next. Rollcall knows which VMs are on which host from the hosts' own agents.
  - **Everything else** starts at the hour plus its own steady offset within `agent_sfc_spread` minutes (120 by default; 0 starts them all at the hour).
  - With the [agent service](#agent-service) connected, a device starts the moment its turn comes; otherwise at its next report, within 5 minutes. Older agents start at the hour in their own time, as before.

  A device that's off then runs it when it's next on. **Run now** in its details starts one at the agent's next report; until then the section says it's been asked for and the button shows **Asked**.
- **It takes 10 to 30 minutes of CPU and disk**, so it runs in the background at low priority, separately from the agent's 5-minute run, which carries on as usual.
- **The result** is read from Windows' own log of the check (`CBS.log`), not sfc's screen output, which is unreliable. **System files** goes amber when files don't match what Windows expects, naming them, with what to run to repair them (`DISM /Online /Cleanup-Image /RestoreHealth`, then `sfc /scannow`), or **Repair** to have the agent do it. It's never red: nothing is down because of it. It says so when it couldn't run (another update or repair in progress, or a restart pending).
- **DISM too:** with `agent_sfc_dism` on, `DISM /Online /Cleanup-Image /ScanHealth` (also read only) follows it, which checks the component store that Windows repairs system files from.
- **Files that don't count:** some files are flagged every week and never repair; on Windows Server, `LServer_PKConfig.xml` (Remote Desktop licensing) and `tls_branding_config.xml` (the sign-in screen's branding) are well-known examples, and they're ignored out of the box. List others in Settings (**Agents → System files that don't count**, `agent_sfc_ignore`), one file name per line, `*` for any part of a name, for every device; or press **Ignore** next to a file in one device's **System files** section for just that device (**Count again** undoes it). Ignored files are still listed, marked **Ignored**, but a check that found only ignored files is OK, and **Repair** isn't offered for them.
- **Repair** (agent 1.0.68 or later, editors and admins): when a check finds files that don't match, or DISM finds the component store damaged, **Repair** appears in the device's **System files** section. After you confirm, the agent runs `DISM /Online /Cleanup-Image /RestoreHealth` (which may download files from Windows Update), then `sfc /scannow`, in the background as SYSTEM, at the agent's next report. It takes 20 minutes to an hour or more. The section shows **Asked to repair**, then **Repairing now**, then the result: **Repaired** (with the files), or the files it couldn't fix. It never restarts the device: restart it yourself to finish the repair. Once it has restarted (from its uptime), **Repaired** says *restarted since, so it's done*; the next weekly check confirms it. Nothing is ever repaired unless someone presses **Repair**, and the add-on log records who did.

### Agent service

An optional small service that keeps a connection open to Rollcall, beside the agent's scheduled task or timer: Windows agent 1.0.72 or later, or Linux agent 1.0.29 or later (see [On Linux](#on-linux) below for how that one differs). The checks still run every 5 minutes in the scheduled task, exactly as before; the service only keeps Rollcall in touch between runs.

- **Turning it on:** `agent_service` (Settings, **Agents → Agent service and relays**) chooses which Windows and Linux devices run it (`off`, `servers`, `workstations` or `all`; off by default). Each device can also be turned on or off in its details, under **Agent → Agent service**, whatever the setting. Try it on one server first.
- **How it's installed:** at its next report after it's turned on, the agent builds the service from source code inside the agent script itself, with the C# compiler that comes with Windows (.NET Framework 4.x), and installs it as **Rollcall Agent service** (`RollcallAgent`), running as SYSTEM from `C:\ProgramData\Rollcall\RollcallService.exe`. Nothing is downloaded: the code arrives inside the agent, which is signed with Rollcall's key like every agent update. After every report the agent looks after it: started again if it has stopped, rebuilt when an agent update brings a new version, and removed (service, program and settings) when it's turned off or the agent is uninstalled.
- **What it sends:** a status every 30 seconds (how long Windows has been up, CPU and memory), and a goodbye when Windows shuts down or restarts, goes to sleep, or the service is stopped. It connects to the same address and port the agent reports to, as a WebSocket. Where something on the way won't carry one (some proxies), it posts its status every minute instead. With Rollcall's own HTTPS on, it checks Rollcall's key exactly as the agent does.
- **What Rollcall does with it:**
  - **Gone, faster.** A device whose service loses its connection without a word, with no agent report since, goes amber after about 90 seconds and down after 6 minutes, even if it doesn't answer ping. That's longer than the agent's 5-minute run on purpose: if only the service fell over, the next report says the computer is fine (and restarts the service). For **Agent only** devices this replaces the 11 to 15 minutes it otherwise takes; for **Automatic** ones, a connected service counts as up, as a recent report does.
  - **Restarting, not down.** When Windows says it's shutting down or restarting, the device shows as **Restarting** (in the Overview's list, without an alert) for up to 15 minutes, then down if it isn't back. Back sooner, it's green as soon as the service connects again.
  - **Check now** also asks the service to run the agent's checks straight away (at most once a minute), so a fix can be confirmed without waiting for the next run. The new report arrives in a minute or so.
- **The agent's logs (Windows agent service 1.8.2, Linux agent 1.0.37):** on the device's Agent tab, **Show the agent's logs** (admins) fetches the end of each log file through the service, signed by Rollcall for that one computer: `agent.log` and `service.log` on Windows, `agent.log` on Linux, with their `.old` copies, up to the last 384 KB of each. Filter by text or to warnings only, or download one. Nothing is kept by Rollcall; each fetch is noted in Rollcall's own log.
- **Event logs, live (agent 1.0.73 or later):** the service also listens to the event logs for what Rollcall alerts on, and starts the agent's run the moment one of those events is written, so the alert arrives within a minute or so instead of at the next 5-minute run. The agent still reads, filters and reports the events exactly as before (passwords hidden and all); the service only says "now". What it listens for comes from Rollcall's settings, so changing them changes it at the next report:
  - the Security log's alerting IDs (`agent_security_alert_ids`: lockouts, accounts created or deleted, group changes, the log cleared, audit policy changed);
  - failed logons: counted, and a run once there are `agent_failed_logons` of them within 5 minutes (not one run per typo);
  - Critical events and the watched IDs (`agent_event_watch`) in the System log, and Critical events in Application;
  - Defender finding malware, or acting on it;
  - the alerting IDs of any [other event logs](#other-event-logs-applocker-and-more) you've chosen.
  - Windows services: any service stopping unexpectedly (crashing), and the services watched on that device (Settings' list and the device's own) changing state.

  Runs it starts are at most one a minute (anything inside the minute is picked up by the next), wait for a run that's already going, and are limited to 12 an hour, so a log that fills up with a watched event can't keep the agent busy; the usual 5-minute runs carry on regardless. As before, Windows only writes Security events for what its audit policy records. The device's **Agent service** section shows whether it's listening and the last run it started early, and why.
- **The only thing it accepts from Rollcall is that request to run the checks**, which starts the agent's own scheduled task. It can't be told to run anything else.
- **Details, Agent tab:** **Agent service** shows the connection (connected since when, restarting, asleep, stopped or lost), whether it's listening to the event logs, and anything that stopped the agent building or starting it.
- **Live figures:** while it's connected, the Overview's **CPU** and **Memory used** are the service's, from the last 30 seconds (marked **live**), rather than the last report's. The graphs still have a point every 5 minutes, but each is now the average of the service's readings over those 5 minutes, with the lowest and highest kept, so a short spike shows up in the graph's range even at 30 days or a year.
- **Its log:** `service.log` in `C:\ProgramData\Rollcall`. To watch it work, as an administrator, stop the service and run `RollcallService.exe --console` in that folder (type `stop` to end it), then start the service again.
- **On Linux:** <a id="on-linux"></a>the same service, as a systemd unit, `rollcall-agent-live.service`, beside the agent's timer. It isn't built: it runs the agent's own script (`/usr/local/lib/rollcall/rollcall-agent.py --live`), so an agent update updates it too, and after a report with a new version the agent restarts it. Everything above applies, with these differences:
  - **Linux devices count as servers** for `agent_service` (Linux has no workstation flag).
  - **What it follows:** the journal (`journalctl -f`), instead of the event logs: failed SSH, sudo, su and console logins, counted against `agent_failed_logons` within 5 minutes; any service failing; the watched services (Settings' list, the device's own, and the ones the agent always watches) changing state; and critical kernel messages (out of memory, disk and file system errors, hardware errors; an empty CD or floppy drive complaining doesn't count). Without systemd's journal it still keeps the connection, but doesn't listen.
  - **Restarting:** systemd stops the service when the computer shuts down or restarts, and it says which it was.
  - **Its log:** the agent's own, `/var/lib/rollcall/agent.log`, and `journalctl -u rollcall-agent-live`. To stop it for now, `systemctl stop rollcall-agent-live` (the agent starts it again at its next run); to stop it for good, turn it off in Rollcall.
  - It needs systemd and Python 3 (the agent already does). OpenWrt's agent doesn't have it.
- **Keeping itself running:** Windows restarts the service if it stops (after 1 minute, again after 1, then after 5), including when it stops with an error rather than crashing, and the agent's next run starts it if it's still stopped. From Windows agent 1.0.82 the agent puts those settings back if they've gone (an older install, or changed by hand). On Linux, systemd restarts it (`Restart=always`). The Agent tab shows how many times it had to be restarted (Windows: in the last day; Linux: since the unit was last started), and the **Agent service** check goes amber if it was restarted 3 or more times in a day. This is only for Rollcall's own service: Rollcall never starts or stops anything else.
- **Blocked by Microsoft Defender:** <a id="defender-asr"></a>Defender's attack surface reduction rule *Block executable files from running unless they meet a prevalence, age, or trusted list criteria* stops the service, because the agent builds it on each computer: to Defender it's always a brand-new, unsigned program nobody else has run, and every agent update makes a new one. The agent spots Defender's block (Windows agent 1.0.82) and the **Agent service** check goes amber saying so. The checks still run every 5 minutes; only the live connection is missing. Allow it with an exclusion for the one file, `C:\ProgramData\Rollcall\RollcallService.exe` (not the folder; only SYSTEM and Administrators can change it, so nothing else can be put in its place):
  - **Group Policy:** Computer Configuration › Administrative Templates › Windows Components › Microsoft Defender Antivirus › Microsoft Defender Exploit Guard › Attack Surface Reduction › **Exclude files and paths from Attack Surface Reduction Rules**: add the path with value `0`.
  - **Intune:** in the attack surface reduction policy, the path as a per-rule exclusion on that rule only.
  - **One computer:** `Add-MpPreference -AttackSurfaceReductionOnlyExclusions "C:\ProgramData\Rollcall\RollcallService.exe"`, then let the agent's next run start the service.

  Rollcall doesn't change Defender's settings itself.
- **Things to know:** on Windows, it needs Windows 8 or Server 2012 or later for the connection kept open (older ones post every minute). Windows' Fast Startup turns "Shut down" into a kind of hibernation without telling services, so a laptop shut down that way shows as lost rather than restarting; restarts always say so. The program is built on each computer and isn't code-signed, so where AppLocker, WDAC or strict antivirus rules apply it may need allowing; if it's blocked, the agent says so in the device's details.

### Relays: devices on networks Home Assistant can't reach

A Windows or Linux device with the [agent service](#agent-service) on can check devices on its own network for Rollcall: a branch office's switch, printer or server, say, without a VPN to it or anything opened in its firewall.

- **Setting it up:** turn the agent service on for a Windows or Linux device at that site, then on each device to be checked from there choose it under **Checked from** (its Edit, **Device** tab).
- **What it does:** Rollcall still decides when each check is due and what the answer means; the relay only does the asking, on its network, over the connection its agent service already keeps open. It looks names up with its own DNS, pings, checks TCP ports and web pages (a status below 500 is up, as for Rollcall's own web check), and, when any of its devices has a syslog check, receives syslog on UDP 514 and passes it on. The agent adds a Windows Firewall rule letting the service receive syslog, and removes it when it's no longer needed; on Linux it opens UDP 514 in ufw or firewalld where either is on (and closes it again), and leaves any other firewall to you. On Linux the relay pings with the `ping` command.
- **When the relay isn't connected,** its devices show **Relay not connected**, aren't counted as down and don't alert; the relay itself alerts as usual if it goes.
- **SNMP (agent service 1.4.0):** a relayed device's SNMP check goes through the relay too, v1, v2c and v3 alike. Rollcall builds each request as usual (v3's authentication and encryption included); the relay only sends it to the device's SNMP port from its network and passes the reply back, so switch ports, iDRAC, UPS and firewall readings all work as for a device Home Assistant can reach.
- **Certificates and HPE iLO (agent service 1.5.0, Linux agent 1.0.31):** a relayed device's certificate checks (old TLS and weak ciphers included) and its iLO health are read from the relay too: the relay opens the TLS connection on its network and passes back the certificate, or the iLO's answer to Rollcall's request. Certificates on STARTTLS mail and FTP ports aren't relayed yet.
- **What it accepts:** a relay only checks when Rollcall has made it one: it pings, connects to ports, asks for web pages' status, sends UDP only to the SNMP port (for devices with an SNMP check), and opens TCP or TLS connections only to its devices' certificate ports and an iLO's HTTPS port. Other add-on specific checks (SIP, VMware, OPNsense, Plex/Jellyfin, Fire TV, Starlink) are still done from Home Assistant, so need it to be reachable.
- The relay's details (**Agent → Agent service**) list the devices it checks.
- **A device's web page (Windows agent service 1.8.1, Linux agent 1.0.36):** for a relayed device whose page you can only reach on its network, such as a printer at a customer's site. An administrator sets **Web page through its agent** in its Edit to the ports allowed (e.g. `443` or `80,443`; blank is off). Its details then have a **Web page** button, which opens the page in a new tab. Each request is signed by Rollcall for that relay with the exact address, so the relay only fetches that device's address on those ports. Links, forms and redirects are rewritten to come back through Rollcall, and the device's cookies are kept in your browser under that device's page only. The page's own headers (such as a login token) are passed on; Home Assistant's and Rollcall's own cookies and headers never are. The page can't call Rollcall's own API. It isn't in an origin of its own, though: it runs at Rollcall's address, which under Home Assistant is Home Assistant's own, so its scripts could read what your browser keeps for Home Assistant (your sign-in among it). Rollcall asks before you first open a device's page each session (1.150): open pages only of devices you trust. Its certificate is usually self-signed, so any is accepted, but Rollcall remembers the first and logs a warning if it changes. Each opening is logged. Simple device pages (printers, switches, UPS cards) work; some large script-heavy ones may not. Pages up to 5 MB.

### Agents on PCs you don't look after (WireGuard)

For a friend's or relative's PC, without opening the agent port to the internet ([#24](https://github.com/shoey79/rollcall/issues/24)). The PC connects to Home Assistant over WireGuard and its agent reports to Rollcall through the tunnel.

1. Set up a WireGuard server: Home Assistant's WireGuard add-on, or your own (on a firewall or router, say).
2. Fill in **Settings › Agents › Remote PCs over WireGuard**: the address PCs connect to (e.g. `home.example.com:51820`), the server's public key, the tunnel network, and Rollcall's address through the tunnel. With the add-on, that's Home Assistant's address in the tunnel (e.g. `10.10.10.1`). With WireGuard elsewhere, it's Home Assistant's address on your network (e.g. `192.168.1.20`): each PC's tunnel then carries that address too, and your WireGuard server must let tunnel traffic reach it.
3. In **Manage › Agents › Remote PCs over WireGuard**, enter the PC's name and press **Make its installer**. You get a zip, and the PC's peer (shown once) both as lines for the add-on's `peers:` and as a standard `[Peer]` section for any other WireGuard server.
4. On the PC, run `Install.cmd` from the zip as administrator. It downloads the official WireGuard for Windows, checks it's signed by WireGuard LLC, installs it, adds the tunnel and installs the agent pointed at Rollcall's tunnel address.

The PC's private key and preshared key are only in the zip and the peer lines: Rollcall doesn't keep them, so keep the zip safe or delete it once used. **Remove** takes the PC off the list; take its peer out of your WireGuard server too.

### Tuning

**From Details (admins):**

- **Ignore** appears next to anything that's flagged: stopped services (role or otherwise), stopped IIS app pools and sites, printers, VMs in a critical state, busy DHCP scopes, event IDs, whole disks and backup jobs. It applies to that server straight away and clears the alert.
- **Ignored on this server** (at the bottom of Details) lists everything ignored there. **Apply to all servers** makes an item global; **Stop ignoring** undoes it, and anything still wrong goes red again immediately.
- **Disks → Change** sets that disk's own amber and red levels (% free), e.g. amber below 8% and red below 3% for a large data volume. Leave a box blank to use the default, or enter 0 to turn that level off. **Use defaults** removes the override.
- **Acknowledge**: the Events and Security checks stay amber for 24 hours after something alert-worthy. **Acknowledge** (on the check's card in the Overview, or at the top of the Events or Security tab) turns them green without ignoring anything. The items stay listed, greyed out, and anything new turns the check amber again. On the Security tab it also covers a burst of failed logons, which turns Security red: acknowledging it turns the check green until a later report has another burst. It records who acknowledged it and when; **Undo** puts it back. To stop a recurring event alerting at all, use **Ignore** on it instead.

- **Security filters**: for security events and failed logons that are expected and low-risk, so they stop alerting. See below.

These settings are kept in the add-on's data folder (`agent_settings.json`), across restarts and agent updates.

#### Security filters

Some account and group changes are routine: LAPS recreating its managed account, a deployment tool adding a service account to a group, a helpdesk group that changes every week. A filter stops events like these from alerting, while everything else of the same kind still does.

![Making a security filter from an event on the Security tab](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/security-filter.png)

On the **Security** tab, choose **Filter…** next to an event (admins and editors). The form is filled in from that event, and an event has to match every part you leave in:

| Part | Matches | Example |
|---|---|---|
| The event | That event type. Untick it to match any security event | User account created (4720) |
| Account | The account the event is about | `*\LAPSAdmin`, `svc_*`, `CONTOSO\svc_deploy` |
| Group | The group it was added to or removed from | `Builtin\Administrators`, `CONTOSO\Helpdesk*` |
| Done by | Who made the change | `SYSTEM*` (Windows itself, e.g. LAPS or Group Policy), `CONTOSO\svc_deploy` |
| Applies to | This server, or all servers | |
| Note | Why it's expected; shown next to filtered events | "LAPS manages this account" |

- `*` stands for any run of characters and `?` for any one. Matching ignores upper and lower case. An empty box matches anything.
- For a local account on the device the event came from, the account is suggested as `*\name`, so one filter covers that account on every device.
- The form says how many of the listed events the filter matches before you save it, and warns if it would hide every event of a type.
- **What a filter does:** matching events don't notify and don't turn the Security check amber. They're still listed, greyed out, with the note. It applies straight away, including to events from the last 24 hours, so an alert it covers clears now.
- **Security filters**, under the events, lists every filter for this server and for all servers, with who added it and when. **Apply to all servers** widens one; **Remove** deletes it, and matching events from the last 24 hours count again.
- A filter needs at least an event type or one pattern. Each add and removal is logged with who did it.

**Failed logons** can be filtered the same way, for ones that are expected every time, such as a service that tries the wrong account, or a Remote Desktop Gateway that signs in to its own Remote Desktop service as the server's name and gets "user name doesn't exist" for each user who logs in. Choose **Filter…** next to a line in **Failed logons**:

| Part | Matches | Example |
|---|---|---|
| Account | The account in the failed logon | `CONTOSO\SRV01`, `*\scanner` |
| From | The address or device it came from | `::1` (the server itself), `192.168.1.*` |
| Reason | Windows' reason | `user name doesn't exist`, `wrong password` |
| Process | The program that asked for the logon (1.141) | `MSExchangeMailboxAssistants.exe`, `MSExchange*` |

Matching failed logons stay listed, greyed out with the note, and the count shows how many were filtered. They don't count towards `agent_failed_logons`, so they no longer turn Security red; failed logons that don't match still do, and the Security check names only those. They're listed under **Security filters** with the event filters.

The agent sends the five busiest groups of failed logons in each report, plus the total, so a filter works on those five. That suits expected noise, which is always among the busiest.

Keep filters narrow. "Added to Administrators, by anyone" would hide exactly the change you want to hear about; "LAPSAdmin added to Administrators by SYSTEM" doesn't. Filters work for the Linux agent's security events too.

**From the Configuration tab (all servers):**

- `agent_disk_warn` / `agent_disk_crit`: the default disk thresholds.
- `agent_ignore`: known noise. A service name (`MapsBroker`), or `event:10016` (the DCOM permission errors), `apppool:OldTestPool`, `site:Default Web Site`, `disk:E:`, `dhcp:10.0.6.0`, `printer:Old MFP`, `vm:TEST01`, `storage:E:` (a volume, disk or array), `backup:<job>`, `laps:laps`, `bitlocker:D:` (one drive) or `bitlocker:bitlocker` (the whole check), `cert:<thumbprint>` or `cert:certs`, `task:<name>` or `task:tasks`, `sqldb:<name>`, `sqljob:<name>` or `sqldb:sql`, `gpo:gpo`, `sysvol:sysvol`, `exchange:exchange`, `domain:domain`, `aduser:<name>`, `update:immich`.
  - A `*` matches any part of a name: `service:GoogleUpdaterService*` covers every version of a service whose name includes its version (it comes back under a new name after each update). **Ignore all versions**, next to **Ignore** on such a service, adds that for you, and the matches show as **Ignored (all versions)**.
- `agent_watch_services`: services to watch on every server, even manual-start ones (e.g. `AcmeBackupAgent`).
  - **Pick from a list** (Windows agent 1.0.69, Linux 1.0.27): agents send the names of every service their computer has (only when the list changes), so Settings (**Agents → Extra services to watch**) lists them to tick, with how many devices have each, searchable. Type others, by their service name, in the box under the list.
  - **On one server only:** in its details, **Services → All services**, search for it and tick **Watch here**. Services already watched (picked automatically, or on every server from Settings) say so. It alerts when it isn't running, on that server, from the agent's next report. Unticking it (here, or taking it off the Settings list) stops its alert straight away.
- `agent_event_alerts` / `agent_security_alerts`: turn those alert types off.

Pausing a device silences its agent alerts too.

### Passwords left in files

The agents can look for passwords saved in plain text: in scripts, configuration files, notes, spreadsheets, setup answer files and command histories. It's off unless you turn it on.

> **Passwords never leave the device.** The agent reads the files on the device itself. For each password it finds, it sends Rollcall only:
> - the file's path
> - the line number (for Word files, the paragraph number)
> - what kind of thing it is, e.g. *Password in a database connection string*
> - the name of the setting, e.g. `DbPassword` (letters, digits and `._-` only)
> - how many characters the password has
>
> It never sends the password, any part of it, a hash of it, or the text around it. The agent measures the value and then drops it; nothing it stores between runs holds it either. Rollcall keeps only those five details, whatever an agent sends, and only Home Assistant admins and Rollcall editors can see them. File and folder names are sent as they are, so you can find the file.

**Turning it on**

- The `agent_secret_scan` option picks which devices scan by default: `off` (the default), `servers`, `workstations` (Windows 10 and 11) or `all`.
- To change one device, open its Details → **Security** → **Passwords left in files** → **Scan settings for this device**. Choose **On** or **Off**, add extra folders (one per line, e.g. `D:\Shares\IT` or `/etc/myapp`), and choose how often a full scan runs (every 24 hours by default).
- It needs Windows agent 1.0.36 or Linux agent 1.0.17.

**Where it looks**

- **Windows:**
  - users' folders (Desktop, Documents, Downloads, OneDrive and so on, but not AppData);
  - PowerShell command histories;
  - Windows setup answer files (`unattend.xml`);
  - `C:\inetpub`, `C:\Scripts`, `C:\Temp`, `C:\Install` and `C:\Deploy`;
  - SYSVOL on domain controllers;
  - the automatic sign-in password (`DefaultPassword`) in the registry.
- **Linux:** `/home`, `/root`, `/opt`, `/srv` and `/var/www`, including shell histories, `.env`, `.netrc`, `.pgpass` and SSH keys.
- Plus any extra folders you add.
- It reads text files up to 2 MB (scripts, configuration, notes, CSV) and Word and Excel files (`.docx`, `.xlsx`) up to 10 MB. Older `.doc` and `.xls` files and PDFs are only checked by name.
- It skips program and system folders, `node_modules`, `.git`, the recycle bin, links and junctions, and cloud-only OneDrive files, so it never downloads anything.

**What it finds**

- Group Policy Preferences passwords (`cpassword`), which any domain user can decrypt.
- Passwords in setup answer files, the automatic sign-in password, and `ConvertTo-SecureString ... -AsPlainText`.
- Passwords on command lines: `-Password "..."`, `net use`, `net user ... /add`, `mysql -p...`, `sshpass -p`, `curl -u user:...`.
- Connection strings, `<add key="...Password" value="...">` settings, XML elements, and settings such as `password=`, `api_key:` or `client_secret`.
- User names and passwords in web addresses (`https://user:password@...`).
- AWS access keys, GitHub and Slack tokens, and Azure storage keys.
- Private keys with no passphrase (PEM, OpenSSH and PuTTY).
- "password: ..." written in notes and documents.
- Spreadsheets and CSV files with a password column (such as a browser's password export), and files with names like *Passwords.xlsx*.

Placeholders aren't counted, such as `${DB_PASS}`, `%PASSWORD%`, `$env:API_KEY`, `*****`, `null`, empty values and settings like `PasswordExpiryDays`. In program code (Python, JavaScript, C# and so on) only quoted text counts, so `password = get_password()` isn't flagged.

**How it runs and alerts**

- **It runs after each report**, so reports aren't slowed down. It spends up to 45 seconds per agent run at low priority and carries on where it left off. A full pass can take several runs on a big file server.
- After the first pass, only changed files are re-read.
- Findings go to Rollcall with the next report, and only when they've changed.
- **The check is amber at most** (*Passwords in files*) and never sends a notification.
- **Fix:** move the password into a password manager or the program's protected store, then remove it from the file. The finding clears after the next scan.
- **Ignore:** use **Ignore** on a row for a finding you've accepted (e.g. a test password). It stays ignored until that file, setting or kind of finding changes.
- **Folders that never count, on every device:** list them in Settings (**Agents → Passwords left in files**, `secret_ignore_folders`), one per line. `*` stands for any part of a folder's name, and a line starting `*\` can be at any depth: `D:\Logs` covers that folder and everything below it, `*\Logs` every folder called Logs on any drive, `D:\Apps\*\Logs` the Logs folder of every app under `D:\Apps`. Findings there are still listed, marked **Ignored (Settings)**, but never turn a device amber.
- **Ignore folder:** ignores everything found in that file's folder and the folders below it, including files that turn up later, such as a new log file every day. It shows in **Ignored on this server** as `D:\Logs\App\*` and, like any ignore there, can be applied to all servers or undone with **Stop ignoring**.
- **Ignore all:** accepts everything found so far on that device, e.g. after checking a first scan's false positives. Anything found later turns it amber again, marked **New**, and **Ignore all** accepts those too. A finding that only moves because lines were added or removed above it isn't new. **Undo** brings them all back.
- **Turning it off** for a device removes its check and Rollcall's findings straight away. The agent deletes its own scan files on its next run.
- To try it on a folder without sending anything:
  - Windows: `RollcallAgent.ps1 -SecretTest D:\Shares`
  - Linux: `python3 rollcall-agent.py --secret-test /srv`

  Each prints what would be reported.

### Agent security

- **The agents keep their own files locked down.** Each run, the Windows agent checks that its folder (`C:\ProgramData\Rollcall`) and everything in it still belong to SYSTEM or Administrators, give nobody else access and don't take permissions from the folder above. The Linux agent checks its script, settings, data folder and systemd units are root's and not open to others. Anything changed, e.g. someone giving themselves access to read the log, is put back. Rollcall's **Agent files** check then says who changed it and when it was put back, e.g. *Its folder's permissions were changed by CONTOSO\admin; the agent reset them at 14:32 on 19 Nov* (Windows doesn't record who changes permissions, so the "who" is whoever took ownership to change them; otherwise it names the accounts given access). The full list is under **What the agent found** in Details. It's amber for 24 hours or until you press **Acknowledge** (on the check, or in the Security tab), and visible to admins and editors only. A later change turns it amber again. The first check after the agent updates only tidies up, without the amber, as hand-installed agents on Windows 10/11 are owned by whoever installed them.
- **The password scan never sends passwords**, only where each one is (see [Passwords left in files](#passwords-left-in-files)).
- **Nothing runs on the servers at the add-on's request**, apart from an agent update you've turned on, signed with a key only Rollcall has (see [Updating agents automatically](#updating-agents-automatically)), messages to users' screens if you turn them on (see [Messages to users' screens](#messages-to-users-screens)), actions from a fixed list in the agent itself if you turn them on (see [Actions from Rollcall](#actions-from-rollcall)), and, with the [agent service](#agent-service) on, a request to run the agent's own checks now (Check now).
- **Limit who can reach the agent ports.** Allow TCP 8100 (and 8101 with HTTPS on) at your firewall only from the networks your agents report from.
- **Each server has its own token**, generated on the server and stored in `C:\ProgramData\Rollcall` (readable only by SYSTEM and Administrators). The add-on keeps only a hash of it.
- **The enrolment key only lets a server ask to join.** Nothing is accepted until an admin approves it, so a leaked key can't feed data in. **Rotate key** under Agents if needed; approved servers keep working.
- **Revoke** stops a server's reports. Deleting a device from the dashboard also revokes its agent. A revoked or rejected copy can't ask again; to re-add the server, run `-Uninstall` then `-Install` on it.
- **Reports can go over HTTPS with Rollcall's own certificate** (see [HTTPS for agents](#https-for-agents)). Without it they go over plain HTTP, readable on your network. Using your own certificate on the agent port instead (`agent_ssl`, with `agent_certfile` and `agent_keyfile` in Home Assistant's `/ssl` folder) still works; **Accept a self-signed certificate** then makes agents accept any certificate, so it keeps reports private but doesn't stop something else standing in for Rollcall. Rollcall's own HTTPS does.

---

## Linux agent

One Python file (`rollcall-agent.py`, Python 3.8+, standard library only, so nothing to install on Ubuntu 20.04 or newer). It uses the same enrolment, approval, alerts, Details, Ignore buttons and disk thresholds as the Windows agent, and shows as **Linux ✓** on the dashboard.

### Setting it up

1. In the dashboard, open **Manage → Agents** and use **Download rollcall-agent.py**. It uses the same address as the Windows script, so check that first.
2. Copy it to the server, e.g. `scp rollcall-agent.py admin@server:`
3. On the server, run `sudo python3 rollcall-agent.py --install`.
   - For Immich's job queues and statistics, add an API key created by an Immich admin with the `server.statistics`, `server.storage`, `job.read` (or `queue.read`) and `systemMetadata.read` permissions (Immich → Account Settings → API Keys; Immich before 1.138 needs `all`). Set it on the dashboard: in the device's **Immich** section, **API key → Set…** (admins; Linux agent 2.0.2 or later). Rollcall sends the key only to that device's agent, signed and over HTTPS, and only when the agent's own key differs. The agent reports a fingerprint of the key it has, never the key itself. The agent keeps the key in its settings file, which only root can read, and sends it only to Immich. **Change…** replaces the key, and **Remove** removes it from the agent too. The key is set on the dashboard only: the install command no longer takes one (Linux agent 2.0.4). A key given at install by an older agent is kept until one is set on the dashboard.
   - If Immich isn't in a local container, add `--immich-url http://host:2283`.
4. Approve it under **Agents → Waiting for approval**.

It installs to `/usr/local/lib/rollcall/` and adds a systemd timer (`rollcall-agent.timer`, every 5 minutes, at low CPU and disk priority). Its token and log are in `/var/lib/rollcall/`, and its settings, including the API key, in `/etc/rollcall/agent.conf` (all root only).

Agents installed before 1.0.25 used the old name (`pingmonitor-agent.py`, `/var/lib/pingmonitor`, `/etc/pingmonitor`, unit `pingmonitor-agent`). They move themselves when they update, as the Windows agent does: the new unit has to report before the old one is removed, and a failed move leaves the old one running and says why.

| Command | Does |
|---|---|
| `--install` | Installs or updates the agent |
| `--uninstall` | Removes it |
| `--report` | Prints what it would send |

`systemctl status rollcall-agent` and `/var/lib/rollcall/agent.log` show what it's doing.

### What it checks

| Check | Goes amber | Goes red (and alerts) |
|---|---|---|
| **Agent** | A run slower than `agent_slow_seconds` | No report for `agent_stale_minutes` |
| **Disk** | A mount point under its amber level | Under its red level (per mount, e.g. `/` or `/srv/photos`) |
| **Services** | A failed systemd unit | A Docker container that should be up is stopped, unhealthy or restarting, or docker, containerd, ssh or cron stopped (two reports in a row) |
| **Storage** | An array rebuilding | A degraded software RAID (mdadm, from `/proc/mdstat`) array or ZFS pool, or a failed member |
| **Updates** | Reboot required, security updates waiting with nothing installed for a week, or nothing installed for `agent_patch_days` | |
| **Vulnerabilities** | A known vulnerability scoring `vuln_min_score` (9) or more in a package that a newer version fixes (Debian, Ubuntu, AlmaLinux and Rocky Linux; agent 1.0.20 or later; see [Known vulnerabilities](#known-vulnerabilities)) | One that's known to be exploited |
| **Immich** | A job queue paused or with failed jobs, or a newer Immich release out | Immich's API not answering (two reports) |
| **Security** | Notable events in 24 h | `agent_failed_logons` or more failed SSH/sudo logins in one report |
| **Network** (adapters you tick) | A ticked adapter disabled, or its link slower than when it was ticked (e.g. 1 Gb/s down to 100 Mb/s) | A ticked adapter disconnected or gone (two reports) |
| **Journal** | Alert-worthy errors in 24 h | |

- **Containers:** every container that's running, has a restart policy, or belongs to a Compose stack is watched (Immich's server, machine learning, Postgres and Redis/Valkey included). A one-off container that exited cleanly isn't. Containers can be ignored like services.
- **Updates:** the last apt run (from apt's history), packages waiting and how many are security updates, and whether a reboot is required. Re-checked every 6 hours, after a restart, or straight after apt installs anything.
- **Immich:** found from its container (port 2283 unless mapped elsewhere). It always checks the API answers and reports the version. With an API key it also shows each job queue (active, waiting, failed, paused), the photo and video counts, and storage use.
- **Immich updates:** when a newer release is out, the Immich check turns amber ("update available: v2.2.3 (running v2.1.0)"), with one notification per release linking to its release notes. The newest release comes from Immich's own version check if the API key can read it (`systemMetadata.read`, and **Version check** on in Immich's Administration → Settings), otherwise from GitHub, at most every 6 hours. To stop flagging them, use **Ignore** next to the version in Details (`update:immich`).
- **Alerted as they happen:** out-of-memory kills, disk I/O and filesystem (ext4/XFS/btrfs) errors, any critical journal entry, users created or deleted, and users added to groups such as `sudo` or `docker`. SSH logins are listed in Details but not alerted.
- **Administrators** (Security tab, admins only, agent 1.0.11 or later): who can act as root. That's members of the `sudo`, `wheel` and `admin` groups (including users whose main group it is), other accounts with uid 0, and users and `%groups` given rules in sudoers (marked "some commands" if a rule doesn't allow everything). Additions and removals are tracked as on Windows.

### Proxmox VE and Backup Server

On a Proxmox VE host (agent 1.0.24 or later) the Linux agent adds a **Proxmox VE** check and section; on a Proxmox Backup Server, a **Proxmox Backup Server** one. Nothing to set up: it's found from `pvesh` and `proxmox-backup-manager`, and only read (`get`, never `set`).

- **The cluster:** quorum and each node online or not (a standalone host says so).
- **VMs and containers** on the cluster: state, node, uptime, CPU and memory, and HA state.
- **Storage** (enabled, active, how full, what it holds) and **ZFS pools** (health and how full).
- **Replication jobs**, **HA resources**, **Ceph**'s health if it's there, and the **subscription** and pending updates (from apt, like any Linux host).
- **Backups:** each vzdump job's result goes on the **Backups** tab, like Veeam's: a failed backup is red, with its log, and **Acknowledge** works the same.
- **Proxmox Backup Server:** each datastore's use, and the last verify, prune, garbage collection and sync jobs (shown with their results; only the datastores alert).

| | Amber | Red (and alerts) |
|---|---|---|
| **Proxmox VE** | A node offline (fewer than half); storage not active or 90% full; a ZFS pool DEGRADED; a replication job failing; Ceph HEALTH_WARN | Quorum lost; half the nodes or more offline; storage 97% full; a ZFS pool FAULTED or worse; an HA resource in error, fence or recovery; Ceph HEALTH_ERR |
| **Proxmox Backup Server** | A datastore 90% full | A datastore 97% full or with an error |

Install the agent on each node you want watched; a cluster's guests, storage and quorum show on every node that has it.

## OpenWrt agent

For routers and other small Linux that can't run Python: one shell script (`rollcall-agent.sh`) using only what OpenWrt has built in (BusyBox, `ubus`, `jsonfilter`, `uclient-fetch`), so there's nothing to install. It uses the same enrolment, approval, alerts, Details and Ignore buttons as the other agents ([#12](https://github.com/shoey79/rollcall/issues/12)).

### Setting it up

1. In the dashboard, open **Manage → Agents** and use **Download rollcall-agent.sh** on the OpenWrt card.
2. Copy it to the router, e.g. `scp -O rollcall-agent.sh root@192.168.1.1:/tmp/` (`-O` for routers without SFTP).
3. On the router run `sh /tmp/rollcall-agent.sh --install`.
4. Approve it under **Agents → Waiting for approval**.

It copies itself to `/etc/rollcall/` (with its token), adds that folder to `/etc/sysupgrade.conf` so it's kept through firmware upgrades, and adds a cron job that runs it every 5 minutes. Its log is `/tmp/rollcall-agent.log`, which is in memory and cleared on restart; once it passes 32 KB only the latest 16 KB is kept, so it can't fill a small router's memory. After joining it writes nothing to flash: what it keeps between runs is in `/tmp`. Only one run goes at a time: if a run is still going when cron starts the next, the new one is skipped, and a run stuck for 10 minutes is stopped. Each `ubus` call gives up after 10 seconds. The router agent doesn't update itself: to update it, download it again and repeat steps 2 and 3 (it keeps its token). For an HTTPS address the router needs `ca-bundle` and an SSL library for `uclient-fetch`, which recent OpenWrt includes; if `curl` is installed it's used instead. OpenWrt's `uclient-fetch` can't add request headers, so the router sends its token inside each report rather than in a header; as with the other agents, use an HTTPS address for routers that report over the internet.

It doesn't update itself: to update, download it again and run `--install` again. Approval is kept.

| Command | Does |
|---|---|
| `--install` | Installs or updates the agent |
| `--uninstall` | Removes it, its cron job and its `/etc/sysupgrade.conf` line |
| `--report` | Prints what it would send |

### What it checks

| Check | Goes amber | Goes red (and alerts) |
|---|---|---|
| **Agent** | A run slower than `agent_slow_seconds` | No report for `agent_stale_minutes` |
| **Disk** | A mount point under its amber level | Under its red level (the overlay, i.e. the router's free flash, and any USB or other storage) |
| **Services** | | An OpenWrt service that's enabled to start isn't running (two reports in a row) |
| **Internet (WAN)** | Only an IPv6 connection (e.g. `wan6`) down: many ISPs don't provide IPv6, so ignore it if yours doesn't | An internet connection (e.g. `wan` over DHCP or PPPoE) that's set to start is down (two reports), with OpenWrt's reason, e.g. `AUTH_FAILED` |
| **Security** | | `agent_failed_logons` or more failed SSH (dropbear) or LuCI sign-ins in one report |
| **Network** (adapters you tick) | A ticked interface disabled, or its link slower than when it was ticked | A ticked interface disconnected or gone (two reports) |

- **Resources:** memory and CPU are checked as on other agents (see [Resources](#resources-memory-and-cpu)), and the router is amber when its 15-minute load is above its number of CPU cores (router agent 1.0.2 or later).
- **Details** shows the model and OpenWrt version, uptime, CPU, memory and load, each interface's addresses, traffic, errors and drops, and the internet connections (protocol, address, gateway, DNS servers, how long they've been up) on the **Roles** tab.
- **Internet connections** are the interfaces named `wan…` or with a default route. One can be ignored by its name with **Ignore** in Details (`wan:wan6`).
- **Failed sign-ins** come from the system log (`logread`): who, from where and how many times, each counted once.
- Updates, vulnerabilities and the journal aren't checked: OpenWrt is updated by flashing new firmware.

## pfSense, OPNsense and FreeBSD agent

One shell script (`rollcall-agent-freebsd.sh`) for pfSense, OPNsense and plain FreeBSD, using only what they have built in, plus `curl` (pfSense and OPNsense include it; on FreeBSD, `pkg install curl`). Read only: it never changes the firewall's settings. For OPNsense without installing anything, see [OPNsense](#opnsense).

### Setting it up

1. In the dashboard, open **Manage → Agents** and use **Download rollcall-agent-freebsd.sh** on the pfSense / OPNsense / FreeBSD card.
2. Copy it to the firewall, e.g. `scp rollcall-agent-freebsd.sh admin@192.168.1.1:/tmp/` (pfSense: enable SSH under *System → Advanced*).
3. On the firewall, as root (pfSense: shell option 8), run `sh /tmp/rollcall-agent-freebsd.sh --install`.
4. Approve it under **Agents → Waiting for approval**.

It copies itself to `/usr/local/etc/rollcall/` (with its token) and adds a cron entry in `/usr/local/etc/cron.d/`, both under `/usr/local`, which pfSense and OPNsense keep through upgrades. Its log is `/var/log/rollcall-agent.log`. It doesn't update itself: to update, download it again and run `--install` again (approval is kept). After a major pfSense or OPNsense upgrade, check it's still reporting. With HTTPS on, reports go over HTTPS from the start, checked against Rollcall's own certificate authority built into the download.

| Command | Does |
|---|---|
| `--install` | Installs or updates the agent |
| `--uninstall` | Removes it and its cron entry |
| `--report` | Prints what it would send |

### What it checks

| Check | Goes amber | Goes red (and alerts) |
|---|---|---|
| **Agent** | A run slower than `agent_slow_seconds` | No report for `agent_stale_minutes` |
| **Disk** | A filesystem under its amber level | Under its red level |
| **Storage** | | A ZFS pool that isn't ONLINE |
| **Firewall** (pfSense, OPNsense) | Packet loss or high delay on a gateway; an IPsec tunnel or OpenVPN client down; a CARP address in INIT; the state table over 90% full | A gateway down (two reports) |
| **Temperature** | A sensor at 85 °C or more | 95 °C or more |
| **Network** (adapters you tick) | A ticked interface disabled or slower | A ticked interface down or gone (two reports) |

- **Gateways** come from the firewall's own monitoring (dpinger): delay, its variation and loss for each. One can be ignored by its name with **Ignore** in Details.
- **IPsec:** tunnels that are up, and site-to-site ones that aren't. Mobile-client (road warrior) connections aren't expected to be up, so they're counted but never alerted.
- **Updates** (pfSense) are checked once a day, because the check takes several seconds: shown, never alerted.
- **Temperatures:** a firewall in a virtual machine has no sensors, and the Details say so.
- Memory and CPU are checked as on other agents, and interfaces show their traffic and errors.

---

## macOS agent

One shell script (`rollcall-agent-macos.sh`) for Macs on macOS 10.15 or later, using only what macOS has built in (`curl`, `openssl`, `launchd`), so nothing needs installing.

### Setting it up

1. In the dashboard, open **Manage → Agents**, choose the **macOS** tab and use **Download rollcall-agent-macos.sh**.
2. Copy it to the Mac (into Downloads, say).
3. In Terminal run `sudo sh ~/Downloads/rollcall-agent-macos.sh --install` and enter your password.
4. Approve it under **Agents → Waiting for approval**.

It copies itself to `/usr/local/rollcall/` (with its token; `/usr/local` isn't touched by macOS updates) and adds a launchd job, `/Library/LaunchDaemons/com.rollcall.agent.plist`, that runs it as root every 5 minutes and at start-up. Its log is `/var/log/rollcall-agent.log`. `sh /usr/local/rollcall/agent.sh --report` prints what it would send; `sudo sh /usr/local/rollcall/agent.sh --uninstall` removes it.

### What it reports

- **The Mac:** macOS version and build, model (e.g. iMac16,2), serial number, uptime, CPU, memory (free as macOS counts it: free, inactive and speculative pages), load and addresses.
- **Disks:** the startup disk's space (its Data volume, where files are kept) and any other local disk under `/Volumes`. The system's own volumes share the startup disk's space, so they aren't listed.
- **Network interfaces:** each Ethernet and Wi-Fi port with its name (Ethernet, Wi-Fi), status, speed, traffic and errors. AirDrop, VPN tunnels and the loopback are left out.
- **Updates:** the macOS updates waiting, checked once a day (`softwareupdate -l` can take a minute), and when macOS's updater last installed one. Recommended updates count as security updates, warned of once nothing has been installed for a week, as on Linux.
- **Mac security:** FileVault, the firewall, Gatekeeper and System Integrity Protection, amber when any is off. Ignore one under the check's **Ignore** if it's off on purpose.
- **Installed applications** (1.2.0), on the **Software** tab: each application's name, version, publisher (from its signature: Apple, the Mac App Store or the developer), date, architecture and whether it's in one user's Applications folder. Applications that are part of macOS (under `/System`) and helpers inside other applications are left out. Read with `system_profiler` once a day, or when `/Applications` changes. It finds applications through Spotlight, so any in `/Applications` (and its folders) or a user's Applications folder that it misses are read from their own bundle (name and version; publisher only for Apple's). With Homebrew installed, its formulae and casks are listed too, with the newer version Homebrew already knows of (run as Homebrew's owner, from its own cache: nothing is downloaded or updated).
- **Compromise check** (1.1.0): launchd daemons and agents, cron jobs, SSH keys, sudo rules, configuration profiles, hidden administrators and the protections, compared with the Mac's normal (see [Compromise check](#compromise-check)).

**Agent service** (1.1.0): where it's on (the add-on option **Agent service**, or the Mac's **Agent** tab), the agent adds a second launchd job, `com.rollcall.agent.live`, running its own script in another mode. It posts a small status (uptime, CPU and memory) every 30 seconds, so Rollcall knows within a minute or two when the Mac has gone, shows a shutdown as **Restarting**, and **Check now** runs the checks within half a minute. It accepts nothing else from Rollcall, and isn't a relay for other devices. Macs count as workstations for the option.

**Its logs** (1.2.0): **Show the agent's logs** on the Mac's **Agent** tab (admins) asks for the agent's log (`/var/log/rollcall-agent.log`, its newest 200 KB), which comes with the Mac's next report: within seconds with the agent service on, else within 5 minutes. The dialog waits for it.

The Overview has a **macOS** tab when any Mac has an agent (Macs were under **Linux** before).

It's read only: it never changes the Mac's settings. It updates itself as the other agents do when **Update macOS agents automatically** is ticked, taking only an update signed with Rollcall's key (checked with macOS's own `openssl`).

## Known vulnerabilities

![A web server's Vulnerabilities tab: a program with a vulnerability known to be exploited, and a WordPress plugin](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/vulnerabilities.png)

Devices with an agent get a **Vulnerabilities** check: known vulnerabilities (CVEs) in what's installed, from public data the add-on downloads once a day. Only vulnerabilities that an update fixes count, so each one has something to do about it.

- **Amber:** a vulnerability scoring `vuln_min_score` or more out of 10 (its CVSS base score; 9 by default, which is "critical"). Amber isn't notified, like other amber checks.
- **Red, and notified:** any vulnerability, whatever its score (so it's listed even below `vuln_min_score`), on CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) list, or that Microsoft says is being exploited, whatever its score.
- The **Vulnerabilities** tab in Details has a heading for each kind, each saying whether it alerts:
  - **Operating system:** one line per CVE, worst first, linked to cve.org: its score, what it's in, the installed build or package version and the Windows build (with its KB) or package version that fixes it.
  - **Programs:** one line per program: installed version, the version that fixes it, how many CVEs, the worst score and whether one is exploited. Click the CVE count for the list.
  - **WordPress:** the same, by site, for WordPress itself, plugins and themes (linked to Wordfence for entries without a CVE).
  - **Exchange Server** is checked from the same Microsoft data as Windows: its build (from `ExSetup.exe`, which goes up with each security update) against the security updates Microsoft lists for its CU or SE release. Its CVEs are listed with the programs, by product (e.g. *Exchange SE*), and can be quietened the same way.
  - Each heading says what was checked. Vulnerable programs and packages are marked on the **Software** tab, with **Only the N with known vulnerabilities** to filter, and **Find software** marks them too.
- **Acknowledge** keeps it green while the list stays the same; a new vulnerability alerts again. It clears by itself once the update is installed.
- **Feature update** (Windows agent 2.1.22, PCs): the edition and version (e.g. Pro 24H2) and when its updates end, as a check. Amber once they've ended, or within 60 days of it: Home and Pro editions get two years of updates for each version, Enterprise and Education three. It says what's holding the next version back: a Group Policy that keeps it on its version, defers or turns off feature updates, or pauses them; updates from WSUS or Configuration Manager; and Windows' own verdict on each newer version (its compatibility check: requirements it doesn't meet, such as the TPM, Secure Boot or the processor, and Microsoft safeguard holds, by ID), free space, TPM and Secure Boot. The device's **Feature update** section lists them all, with **Start the feature update…**. **Ignore** on the check keeps it from going amber, and so does excluding the device's operating system as end of life (below): kept on purpose, it isn't alerted about its feature update either. When the version is out of support and its Windows vulnerabilities still alert, the Vulnerabilities check says those fixes only come with the feature update.
- **End-of-life systems kept on purpose** (e.g. Windows 10 without extended security updates): in Settings, **End-of-life operating systems**, tick their releases, or tick **Treat this device as end of life** in one device's Vulnerabilities tab. The operating system's own vulnerabilities are still listed, with a note saying why, but never turn the device amber or red or notify, known-exploited ones included. Other programs and WordPress keep alerting, as they can usually still be updated. The list starts folded under a one-line summary (how many, how many known exploited, the highest score); **Show list** opens it, and Rollcall remembers your choice.
  - **Their programs too:** when programs can't be updated on an old system either, tick its release under **End-of-life systems: their programs too** (`vuln_skip_os_programs`), or, on one device, **…and its programs too** under **Treat this device as end of life**. WordPress still alerts.
  - **Don't alert** on one program's row (or a WordPress item's) quietens just that one on that device, e.g. an application that has to stay on an old version. It's marked **Not alerted**, listed under **Ignored on this server** on the Agent tab, and **Alert again** undoes it.
  - The ticks are the releases your agents report, each with how many devices run it and when its standard security updates end (paid extensions such as ESU or Ubuntu Pro aren't counted; Windows 11 is listed by feature update and edition, e.g. *Windows 11 24H2 Home/Pro* and *Windows 11 24H2 Enterprise/Education*, as that's what its support depends on, and Enterprise and Education get a year longer). Releases that are out of support are marked. A `Windows 11` line or tick from before still takes in every feature update.
  - LTSC, LTSB and IoT editions are releases of their own, worked out from the build number: Windows 10 Enterprise LTSC 2019 is supported until 2029, so ticking **Windows 10** leaves it alone.
  - For a release no agent reports yet, type it under **Others**, one per line. It's matched as whole words against the OS the agent reports: `Ubuntu 20.04` matches `Ubuntu 20.04.6 LTS`, `Windows 10` doesn't match Windows 11 or Windows 10 LTSC (name `LTSC` to take those in), and `Windows Server 2012` includes 2012 R2. In the add-on's Configuration tab, `vuln_skip_os` is the same list, ticks included.
- Like other security details, the list is only shown to Home Assistant admins and editors; others see the check's colour.
- Turn it off with `vuln_checks`. Its alerts are emailed under **Security**.

**Windows** (any agent version): Microsoft publishes, for each CVE, the Windows build that fixes it, e.g. `10.0.17763.6414`. Rollcall downloads the last 12 months of Microsoft's security update data (the MSRC API, `api.msrc.microsoft.com`) and compares each device's build, which the agent already reports with its update revision. Desktop Windows and Windows Server are compared separately: some share a build number (Windows 11 24H2 and Server 2025 are both 26100; Windows 10 1809 and Server 2019 are both 17763) but are updated separately, with their own revisions. A device further behind than 12 months is flagged by the **Updates** check anyway; a Windows version that's out of support says so, with the date its updates ended (for a version Rollcall doesn't know the dates of, one Microsoft hasn't updated in that time is shown as probably out of support). A device on a Windows 11 feature update that has just gone out of support, and is still in those 12 months, shows *out of support* next to its result. A Windows version that's out of support turns the **Vulnerabilities** check amber, as it gets no more fixes, until it's upgraded or ticked under **End-of-life systems** as kept on purpose. Office, SQL Server and Exchange aren't checked yet. Devices that get hotpatch updates are compared with the monthly updates, so they may show fixes as missing until their next baseline update.

**Linux** (Linux agent 1.0.20 or later, which sends each package's source package and the distro's release): Debian, Ubuntu (not the Pro or FIPS streams), AlmaLinux and Rocky Linux, using [OSV.dev](https://osv.dev)'s data. A package counts when a newer version fixes a vulnerability, not for issues the distro hasn't fixed. Where several versions of a package are installed (e.g. an old kernel left beside the running one), the newest counts. Scores come from the CVSS 3 vector in OSV's record; a vulnerability without one counts only if it's known to be exploited. `vuln_linux_source` chooses where the matching is done:

- `local` (the default): the add-on downloads OSV's data for each distro your agents run, once a day (`storage.googleapis.com`), and matches it itself. Nothing about your devices is sent anywhere. These downloads are larger, and building the index takes a little while on slow hardware.
- `online`: the add-on sends OSV.dev's API (`api.osv.dev`) one combined list of the package names and versions across all your Linux devices, once a day and when a list changes, and fetches the details of what applies. No device names, addresses or which device has which package are sent. Downloads are small.
- `off`: Linux devices aren't checked.

**Other Windows programs** (`vuln_third_party`, on by default): programs Windows itself doesn't update, from the agent's software list, checked against the US [National Vulnerability Database](https://nvd.nist.gov). Matching a program's Windows name to the NVD's name for it is where tools like this go wrong, so only programs on Rollcall's own list are checked: Chrome, Edge, Firefox (and ESR), Thunderbird, 7-Zip, WinRAR, WinZip, Notepad++, VLC, PuTTY, WinSCP, FileZilla, KeePass, Wireshark, TeamViewer, AnyDesk, ScreenConnect, TightVNC, UltraVNC, Zoom, Adobe Acrobat and Reader, Foxit, LibreOffice, GIMP, Greenshot, Git, Python, Node.js, Visual Studio Code, PowerShell 7, .NET and ASP.NET Core, VMware Tools, VirtualBox, Docker Desktop, OpenVPN, Cisco Secure Client, GlobalProtect, FortiClient, Veeam Backup & Replication, Openfire, Tomcat, MySQL, MariaDB, PostgreSQL and Dell's Command Update and SupportAssist.

- **Adding your own:** `vuln_software_extra` (**More programs to check for vulnerabilities** in Settings), one per line as `program name = vendor:product`, where `vendor:product` is the product's name in the NVD (its CPE, e.g. `igniterealtime:openfire`; search for it at [nvd.nist.gov/products/cpe/search](https://nvd.nist.gov/products/cpe/search)). The program name is matched as whole words at the start of the name Windows shows.
- **What's sent:** only the NVD product names in use (`services.nvd.nist.gov`), never device names, versions or addresses. Each product is fetched once, then daily only what's changed; the NVD limits requests without a key, so the first fetch of many products takes a few minutes.
- **What counts:** the versions the NVD's own analysis says are affected. CVEs the NVD hasn't analysed yet can't be matched, so a brand-new one may take a while to show; Java isn't on the list because its version numbers don't line up.
- The Software tab marks the affected programs, and the Vulnerabilities tab lists which programs were checked.

**WordPress** (with a Wordfence API key): a WordPress site's core, plugins and themes against [Wordfence Intelligence](https://www.wordfence.com/threat-intel/), a free vulnerability feed (register for a key at wordfence.com and put it in `wordfence_api_key`). See [WordPress sites](#wordpress-sites). All of a site's vulnerabilities show on its WordPress tab; the Vulnerabilities tab and check take the ones at or above `vuln_min_score`, like everything else.

The add-on needs to reach `api.msrc.microsoft.com`, `www.cisa.gov`, and `storage.googleapis.com` or `api.osv.dev`; for other programs `services.nvd.nist.gov`; for WordPress `api.wordpress.org` and `www.wordfence.com`. If one can't be reached, the Vulnerabilities tab says so, and the data already downloaded is used until it can. Offline, other programs and WordPress aren't checked (the offline bundle doesn't carry their data yet).

## WordPress sites

![A WordPress tab: two sites on one IIS server, with an update waiting, a plugin closed on wordpress.org and known vulnerabilities](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/wordpress.png)

On a Windows server running IIS (agent 1.0.61 or later), the agent finds every WordPress install from IIS's own list of sites and virtual directories, including installs one or two folders below a site's root. On Linux (agent 1.0.26 or later), it finds them from Apache's and nginx's site configs (each site's `DocumentRoot` or `root`, and `Alias` folders), named by `ServerName` or `server_name`, and also under `/var/www`, `/srv/www` and `/usr/share/nginx/html`, named after their folder; again including installs one or two folders down. WordPress in Docker or Podman containers (agent 1.0.28 or later) is found too: the agent asks `docker inspect` (or Podman's) which folder or volume on the server each running container keeps its web folder in (`/var/www/html` in the official image), and reads the files there, named after the compose service or the container. It never looks inside a container or runs anything in one. Without either command, it looks for WordPress in Docker's volumes folder, named after the volume. A **WordPress** tab shows each one: its WordPress version, and each plugin's and theme's name and version (must-use plugins and child themes marked).

- **Read from files only:** `wp-includes/version.php` for the version, and the header at the top of each plugin and theme. `wp-config.php` (with the database password) and the database are never opened. So which plugins are switched on isn't known: every plugin present is listed, which is the safer view, as a switched-off plugin can often still be reached from the web.
- **Updates:** wordpress.org's public API says what's newest, asked daily about the plugin and theme names only, never site names or addresses. Plugins and themes that aren't on wordpress.org (paid ones, your own) are marked as not checked.
- **Closed plugins:** a plugin wordpress.org has closed (often for a security problem) is marked, with the date and reason.
- **The WordPress check** goes amber when updates are waiting or a plugin is closed. It's never red.
- **Known vulnerabilities** with a Wordfence API key; see [Known vulnerabilities](#known-vulnerabilities).
- Sites are looked for hourly, and the list is only sent when something changes. Turn it all off with `wordpress_checks`.
- Not yet: WordPress running in Docker containers on Linux (its files are in the container's volumes).

## Offline use

For a network without the internet (an airgapped one), turn on `offline` (**Offline (no internet)** in Settings). Rollcall then downloads nothing and doesn't warn that it can't:

- **Vulnerability data** (Microsoft, CISA, OSV.dev) and **the winget catalogue** (for software updates on Windows) come from a bundle you import instead.
- Jellyfin's latest release isn't looked up, so its "update available" can't show. (Immich's is looked up by the Linux agent on the Immich server, not by the add-on; without the internet it simply finds nothing.)
- Hints from AI need the internet, so leave them off.
- Nothing else changes: checks, agents, alerts and the dashboard need no internet.

**Getting the data in:** on a Rollcall that has the internet, open **Manage → Offline data** and **Download offline data**. That file holds only the vulnerability lists and the winget catalogue: no devices, settings, keys or anything about that network. Take it to the offline Rollcall and **Import** it under the same menu. Devices are checked against it straight away. The Vulnerabilities and Software tabs say the data is offline and how old it is, so refresh it as often as you'd like it to be current.

**Installing the add-on without the internet:** the add-on is built from Home Assistant's base image and a few Alpine packages (`python3`, `py3-aiohttp`, `py3-cryptography`, `py3-regex`, `iputils`, `tzdata`, `msitools`), so a Home Assistant with no internet needs those from a local mirror, or the add-on's image copied in. Once it's running it needs nothing from outside.

---

## Agent addresses and updates

### Inside and outside addresses

Under **Agents → Where the agents report to** there are two addresses: **Inside your network** (e.g. `http://192.168.1.5:8100`) and, optionally, **From outside** (e.g. `https://rollcall.example.com:8100`).

- Downloads have both built in. Agents try them in order and remember which one worked, so a laptop away from the office goes straight to the outside address next time. An address that can't be reached is skipped after 3 seconds.
- **Internal networks** (recommended when you use both addresses): list your internal subnets, e.g. `10.0.1.0/24, 192.168.1.0/24`. If none are set yet, Rollcall offers Home Assistant's own networks. Each agent then chooses at every report, going by its own IPv4 addresses: on one of those networks, the inside address first; anywhere else, the outside one first. If that doesn't answer, it uses the other, and goes back to its usual one at the next report. Without them, one failed attempt at the inside address (e.g. during a restart) can leave an agent on the outside address until that stops working. Needs Windows agent 1.0.42 or Linux agent 1.0.19.
- The **Approved** list shows which address each agent last reported through, **internal** or **external**. With internal networks set, it's marked ⚠ when that doesn't match the agent's own address (an older agent, or one that had to fall back).
- Changes are saved straight away and sent to every agent with its next report (Windows agent 1.0.15 and Linux agent 1.0.9 or later), so installed agents follow them without a new download. Each agent also keeps the address it was installed with as a last resort, so a mistake here can't cut it off.
- Each report records which address it was sent to and where it came from, shown in the agent's Details.

For the outside address to work, forward its port on your firewall to Home Assistant's agent port, or publish it through a reverse proxy, and use HTTPS (`agent_ssl`). Otherwise reports and each server's token cross the internet unencrypted. Servers still have to be approved, and every report is checked against that server's own token.

### HTTPS for agents

Rollcall can secure agent reports itself, with nothing to buy or install. Under **Agents → Where the agents report to → HTTPS**, choose **Turn on HTTPS** (admins only). New installs start with it on; existing ones are offered it on the dashboard.

- **Rollcall makes its own key and certificate** (a P-256 key, kept in its data folder and in exports) and listens for agents over HTTPS on **port 8101**, beside plain HTTP on 8100. Nothing goes into Windows' certificate store.
- **Agents trust exactly that key** ("pinning"), not names or certificate authorities, so a certificate for the right name from anyone else is refused, before anything, the token included, is sent. That's stronger than **Accept a self-signed certificate**, which accepts any certificate.
- **Agents move across by themselves.** At its next report each agent gets the port and the key's fingerprint, signed with the key that signs updates (so even that hand-over can't be changed on the way), and from the run after it reports to `https://<the same address>:8101`. The address it had stays as the fallback. Agents downloaded while HTTPS is on have it built in and use it from their first report, so a new agent joins with plain HTTP turned off (Mac, FreeBSD and router agents from Mac 1.2.1, FreeBSD 2.0.5 and router 2.0.4; older copies of those sent their first report over plain HTTP). Needs Windows agent 1.0.54, Linux agent 1.0.22 or router agent 1.0.3. **Routers need TLS support** for HTTPS: `curl` built with TLS, or `uclient-fetch` with its TLS library (`libustream-mbedtls`, `-openssl` or `-wolfssl`), which many routers don't have room for. Without it a router can only use plain HTTP, so leave plain HTTP on; router agent 1.0.4 and later doesn't try HTTPS then, and tells Rollcall, which lists it under **Manage → Agents** and asks before plain HTTP is turned off.
- **Routers** can't check a key or a signature: the router agent is given Rollcall's certificate and trusts only that (`uclient-fetch --ca-certificate`, or curl), so the certificate lists every address agents use; Rollcall adds new ones as agents report from them. It's kept on the router's flash, written only when it changes. A router without TLS support for uclient-fetch (the `libustream-*` package) stays on HTTP.
- **Rollcall's authority has its own key** (1.140). The router and firewall agents trust Rollcall's certificate authority, which signs the certificate Rollcall serves. Before 1.140 the authority was made with the HTTPS key itself; now it has a key of its own, used only to sign certificates. The HTTPS key, and so what Windows and Linux agents check, stays the same, so they notice nothing. Existing installs move in two steps: router and firewall agents that can check Rollcall's signature (usign or openssl) update themselves to a copy that trusts both authorities, and once none is left trusting only the old one, Rollcall issues its certificate from the new authority and they update again to trust only that. Until then the **HTTPS** section under **Manage → Agents** lists the agents still to move. **Move now…** (admins) switches straight away: agents that can't update themselves must then be downloaded again. New installs start with the separate key.
- **Once an agent has reported over HTTPS it never sends its token over plain HTTP again** (router and firewall agents 2.0.1; Windows 1.0.95 and Linux 1.0.35). If HTTPS stops answering, an agent that can check Rollcall's signature asks Rollcall, signed, whether HTTPS was turned off or moved. One that can't check signatures can't be told that safely, so it waits for HTTPS to answer again. If you turn Rollcall's HTTPS off or change its port, download those agents again.
- **Plain HTTP stays on** until you choose **Turn off plain HTTP**. Rollcall judges each agent by the port its reports actually arrive on, so an agent behind a reverse proxy that forwards to plain HTTP counts as plain HTTP, whatever address it was given. The HTTPS section lists agents still reaching Rollcall over plain HTTP, ones that haven't reported since Rollcall started checking, and ones quiet for over 2 days; turning plain HTTP off asks first if any active agent isn't on HTTPS. Once every agent that reported in the last 2 days did so over HTTPS, admins see a reminder on the Overview with a button to turn it off. If agents that were reporting stop for half an hour after it's turned off, the Overview names them with a button to turn plain HTTP back on. Off stays off across restarts and updates, and **Settings → Agents → Agent port** shows it. Leave it on if a reverse proxy forwards to port 8100 over plain HTTP: agents that reach Rollcall through one with its own certificate (e.g. Let's Encrypt on a firewall) carry on as they are.
- **Port 8101** must be open under the add-on's **Configuration → Network** (it is by default). If it's closed, the HTTPS section says so and agents stay on HTTP.

### Devices that report over the internet

A device that reports through the outside address usually can't be pinged from Home Assistant. **Tell it's up by** (in Edit) handles this:

- **Automatic** (the default): it's up while it answers ping or, if it has an agent, while the agent has reported in the last 10 minutes. The status then says **Up (agent)**, and the list shows "report 2 min ago" instead of a ping time. It's only treated as down when both fail: no ping reply and no report for over 10 minutes.
- **Ping only**: the fastest down alerts, for servers that are always on the network. With Automatic, a crashed server with an agent can take up to about 10 minutes to show as down.
- **Agent only**: never pinged. It's up while reports arrive, amber ("Report late") once a report is over about 11 minutes old, and down with a notification after `agent_stale_minutes` (at least 12).
- **Home Assistant app**: never pinged, for phones (an address that only works at home, and Android ignores ping with the screen off). Link the phone's Companion app device under **Link a Home Assistant device**; it's up ("Reporting") while the app keeps reporting to Home Assistant, at home or away, and amber ("Gone quiet") after the hours you set (24 by default) without a report. Never red, as a phone switched off or flat is normal.

With the [agent service](#agent-service) on (Windows or Linux), Rollcall knows much sooner either way: a connected service is up, and one that's gone without a word is amber after about 90 seconds and down after 6 minutes.

In each case it's up again as soon as a report arrives. Port, web and certificate checks still have to reach the device from Home Assistant, so leave those off for devices only reachable over the internet.

### Updating agents automatically

Each add-on release carries the latest agents. Under **Agents → Download and install**, tick **Update Windows agents automatically** and/or **Update Linux agents automatically**. At its next report, any agent older than the add-on's copy downloads it and replaces itself; the new version runs from the report after that. To update just one server, use **Update** next to it in the Approved list. Both are off by default, and the Agent column shows which servers are out of date.

**Agent 2.0** (Rollcall 1.140): the Windows, Linux, router and firewall agents all moved to version 2.0.0, with one rule for what they can do: **agent 2.0 or later** for actions from Rollcall, system file repair and its weekly check, and fetching an agent's logs. An older agent keeps reporting and alerting as before; it just updates itself to 2.0 first (or, if it's too old to, is listed for reinstalling). The Windows agent service keeps its own version number (1.8.x).

**New versions go to one device first.** With automatic updates on, a new agent version is sent to one device first, preferably a server. Every other agent only gets it once that device has reported on the new version, usually within 5–10 minutes. If it hasn't reported within 20 minutes of fetching the update, the rollout stops: no other agent is updated, you get a notification, and Agents shows the device concerned with two choices:
- **Retry** tries it on a different device first.
- **Update the rest** sends it to every agent anyway.

**Scanned by Defender first** (Windows, 1.148): under Agents, choose up to two Windows devices to fetch a new agent and scan it with their own Microsoft Defender before it goes to any device. A threat stops it, and you're told. If neither can scan it (both off, say), **If neither can scan it** decides (1.150): **send it anyway, saying it wasn't scanned** (the default), or **hold it until it's scanned, or I let it go**. Held, nobody gets it, you're told, and Agents offers **Scan again** and **Send it anyway**; both are logged with who chose them.

If the first device is switched off before it fetches the update, another one is chosen after an hour. With only one agent of a kind, it's updated straight away as before; if it goes quiet afterwards you're still told why. **Update** next to a single server always sends it straight away.

An agent only installs an update if all of these pass; otherwise it keeps its current version and logs why:

- It's signed with Rollcall's own key (RSA, 3072-bit). The add-on makes the key the first time it starts, keeps it in its data folder, and never sends it anywhere; each agent script carries only the public half, built in when you download it. So nothing on the network can sign an update, even someone able to read and change plain-HTTP reports (Windows agent 1.0.53, Linux agent 1.0.21 or later).
- Before those versions, updates were signed with the agent's own token, which goes with every report. From **Agent 2.0** (Rollcall 1.140) Rollcall no longer sends updates that way, so agents older than Windows 1.0.53 or Linux 1.0.21 can't update themselves. **Manage → Agents** lists them as too old to update; they keep reporting until you reinstall them with the install script or MSI. A reinstalled agent may ask to be approved again.
- It's the version offered, and newer than the one running. Agents never downgrade.
- It parses (PowerShell) or compiles (Python).

The addresses Rollcall tells agents to report to (under **Agents → Where the agents report to**) are signed the same way, so a changed reply can't send an agent somewhere else. An agent that gets addresses without a good signature keeps the ones it has, and says so in its log. A failed check never stops an agent reporting.

The previous copy is kept next to it (`RollcallAgent.ps1.old`, `rollcall-agent.py.old`). Only installed agents update themselves; a copy run by hand from a share doesn't. A Group Policy startup script pointing at an older copy won't undo an update, because `-Install` never replaces a newer installed copy with an older one. From Windows agent 1.0.64, an agent installed with the MSI also updates the version Programs and Features shows for it, so it shows the version that's running rather than the one the MSI installed. Only the version shown changes: the MSI's own version number is left alone, so installing a newer MSI, or reinstalling, works as before.

### Messages to users' screens

Admins can put a short message on the screens of agent devices, e.g. *The file server restarts at 6pm today: please save your work.* It's **off by default**: turn on **Messages to users' screens** (`messages`) under **Manage → Settings → Agents** (admins only). Off by default because anyone who could get into Home Assistant could otherwise put a message on your users' screens.

- **Manage → Messages** (admins only). Under **Who can receive messages**, choose **Choose…** and tick the devices that may get them; only those can, whoever sends.
- Write the message (plain text, up to 500 characters and 12 lines), choose who it goes to (every included device, a tab, or one device) and how long it stays (1 hour to 3 days), and **Send**.
- A device running the agent service is asked to run straight away, so it shows the message within a minute, and again a minute later so **Shown** comes back then too. Others show it at their next report, within about 5 minutes. It appears under the heading **Message from the Rollcall Administrator**, which the sender can't change. Each message is signed with Rollcall's own key, so a reply changed on the way can't put words on anyone's screen.
- **Windows** shows it as a message box in every signed-in session, console and Remote Desktop alike, as `msg *` does. **Linux** sends it to terminals and SSH sessions (`wall`), so a desktop user without a terminal open won't see it. Routers can't receive messages.
- Each device shows it once. With nobody signed in, it waits and shows it at a later report, until the message stops being shown.
- **Sent** lists each message with who sent it and, for each device, whether it was shown and to how many sessions. **Withdraw** stops devices that haven't shown it yet. Sending, withdrawing and changing who can receive are in Rollcall's log.
- Needs Windows agent 1.0.54 or Linux agent 1.0.22.

For a message every user sees when they sign in, Group Policy's *Interactive logon: Message text for users attempting to log on* is the better tool.

### Compromise check

Tripwires for a break-in, on Windows agent devices (agent 1.0.89). Every 15 minutes the agent lists the ways an intruder stays in and the protections one switches off. The first list is that device's **normal**; after that, anything new is listed on its **Security** tab until someone marks it **Expected**. On by default (`compromise_check`, **Manage → Settings → Agents → Compromise check**). Read only: nothing on the device is changed, and no file contents are read.

- **Compared with the normal:** services and the program each runs (a service pointed at a different program counts as new), scheduled tasks in every folder (intruders like `\Microsoft\Windows\` too) and what they run, Run keys (the computer's and each signed-in user's), files in Startup folders, WMI event subscriptions, debuggers attached to programs (Image File Execution Options, SilentProcessExit), Defender exclusions set on the device (ones from Group Policy aren't compared), and enabled local accounts whose names end in `$`.
- **Protections switched off:** Defender's real-time or tamper protection, a firewall profile, or Remote Desktop turned on, compared with how each was in the normal. Switched back, it clears by itself.
- **Red whenever found**, normal or not: the setting that keeps Windows passwords readable in memory (`WDigest\UseLogonCredential = 1`), and an accessibility tool at the sign-in screen (Sticky Keys, Utility Manager and others) that isn't Microsoft's own or is really `cmd.exe` or similar: both are almost never done on purpose.
- **Amber** for anything else new, saying what stands out: an encoded PowerShell command, a hidden window, a program in Temp, ProgramData or the Public folder, downloading something, or a program that isn't signed (a program in a Microsoft Store package under `C:\Program Files\WindowsApps` counts as signed by Microsoft, as the package is, even when the file isn't). Each finding shows its name, what it runs, its details (such as start type and account) and why it stands out, one per line, then when it was found. **Three or more new things on one device within an hour go red together.** The Overview has a **Possible compromise** tile.
- **Expected** makes it part of that device's normal. **Expected everywhere** does it for its kind and name on every device (e.g. `service:VeeamDeploySvc`); the list is under the findings (**Expected on every device**, folded, grouped by kind, with **Remove** on each). **Start this device's normal again** makes the agent's next list the normal (after rebuilding a server, say).
- **Web pages** (agent 1.0.90; IIS servers, Exchange's OWA and ECP included, and WordPress sites): every 6 hours the agent looks at the script pages (`.aspx`, `.ashx`, `.asmx`, `.asp`, `.php`, `.jsp` and similar) in each IIS site's and virtual directory's folder. New or changed pages are listed (amber); pages that match a web shell rule are red, whenever found, even in the first look: handing what's sent to `eval`, loading a program sent in Base64, starting cmd or PowerShell with what's sent, PHP `eval`/`assert` on what's sent or on hidden code, PHP running commands it's sent, and any PHP in WordPress's uploads folder. The rules are matched on the server: only each page's name, size, time and the rule's name leave it. Many pages changing at once in one folder (an Exchange CU, a WordPress or plugin update) is taken as an update and noted, not listed page by page, unless a page in it matches a rule. A big site is read a few minutes at a time, carrying on at the next look.
- **Suspicious PowerShell** (agent 1.0.91): PowerShell writes script blocks to its own Operational log (event 4104): every one where script block logging is turned on (Group Policy: *Turn on PowerShell Script Block Logging*), and ones it finds suspicious anyway. The agent matches them on the device against a short list: credential dumping (Mimikatz, dumping LSASS), switching off AMSI (antivirus scanning of scripts), injecting code, downloading and running code, loading a program from Base64, switching Defender off, and Active Directory attack tools (Kerberoasting, BloodHound). Only the rule's name, the script's path, the time and the count are sent, never the script; the agent's own scripts are skipped. The first three are red, the rest amber; one finding per rule and script, counted while it's listed.
- **Known-bad addresses:** every 6 hours Rollcall downloads abuse.ch's [Feodo Tracker](https://feodotracker.abuse.ch/) list of botnet controllers (free, no key), and with a free abuse.ch Auth-Key (`threatfox_api_key`) ThreatFox's addresses from the last week too. It matches them with the public addresses each Windows device is connected to (agent 1.0.91; only the addresses are sent) and with every line a firewall sends Rollcall by syslog, as it arrives. A match is red on the device on your side of it (found by its address in the line), saying whether the firewall allowed or blocked it; for a device without an agent it's in Rollcall's log. Without internet the last lists downloaded are kept.
- **Known-bad files** (agent 1.0.94): the agent works out the SHA-256 of each program that starts by itself (services, scheduled tasks, Run keys, Startup folders, WMI subscriptions, debuggers), remembering each file so it's read once (up to 64 MB, and 400 new files a run). Only the hash and the file's path are sent. With the abuse.ch Auth-Key set, Rollcall downloads ThreatFox's file hashes from the last week and MalwareBazaar's recent additions (the last two days each time, kept for 30 days), and a program on either list is red on the device: **Known-bad program starts by itself**. When the lists change, every device's programs are looked at again. Without the key there's no file list.
- **Requests to flagged web pages** (agent 1.0.94): for a page that matches a web shell rule, the agent reads that site's IIS logs from the last week, hourly, for requests to it, and the finding says how many, how many sent something (POST), from which addresses and when. A page that was sent something, or asked for by a known-bad address, goes red. Exchange's OWA and ECP are IIS sites, so they're covered. Only the counts, times and addresses leave the server.
- **Linux and macOS** (Linux agent 2.0.7, macOS agent 1.1.0): the same idea, with what an intruder uses there. Compared with the normal: systemd services and timers that are switched on (the system's and each user's), cron jobs (the system's tables, each user's, and the hourly/daily/weekly/monthly folders), launchd daemons and launch agents (`/Library` and each user's), sign-in and start-up scripts (`/etc/profile.d`, `/etc/rc.local`, a Mac's login hook), SSH keys allowed to sign in (each user's `authorized_keys`, sent as fingerprints, never the keys), sudo rules and a Mac's configuration profiles. Red whenever found: a library in `/etc/ld.so.preload` (loaded into every program, a rootkit's favourite) and a second account with root's user ID. Protections: the firewall (ufw or firewalld; a Mac's own), SELinux or AppArmor, System Integrity Protection and Gatekeeper switched off, and Remote Login (SSH) or Screen Sharing turned on, each compared with the normal. Commands that run from `/tmp` or `/dev/shm`, download and run something, decode hidden text or open a shell over the network are called out. The router and firewall agents don't have it.
- **Seen together:** the Overview lists the same finding on two or more devices within a day of each other: one known-bad address, one file, one new service, task or Run key, or one PowerShell rule. Something spreading looks like that; so does software you've just rolled out, which you can mark **Expected everywhere**. Editors and admins only.
- **Offline (no internet):** the known-bad addresses and files go in the offline data bundle (**Manage → Offline data**), so a Rollcall without internet can use the lists of one that has it.
- Apps that update themselves (Edge, Chrome, OneDrive, Teams, Copilot, Office and so on) put version numbers, IDs (`{…}`) and users' SIDs in their tasks', services' and Run keys' names and paths. These are taken out before comparing, so a new version of the same thing isn't new; but the same thing no longer signed by whoever signed it in the normal is listed ("no longer signed by …").
- Windows' per-user services (`AarSvc_216594`, `CDPUserSvc_216594` and so on: a copy of a template service for each person who signs in, with a new number each time) aren't compared one by one: Windows' own (known by name, running a program from Windows' System32 folder), or any whose template is listed too. A name like one of Windows' running a program from somewhere else still counts.
- Rollcall's own scheduled tasks and service aren't compared: the ones that run from its folder (which only SYSTEM and administrators can change), and the few-second tasks it uses to close and reopen a browser. A task merely *named* like Rollcall's, running something elsewhere, still counts.
- The web shell and PowerShell rules are kept in Rollcall and sent to agents (1.0.92 on) signed with its key and Base64-encoded, and only read into memory when used: written out in the agent, their words make antivirus block the agent script as malicious. Until an agent has them, pages are listed but not read.
- A device's normal is in the export, so it survives a move to a new install.
- It's a second opinion and a set of tripwires, not an EDR: someone with full control of a machine can also change what its agent says, and a quiet check means nothing obvious, not proven clean. Defender, Sophos or your EDR still come first.

### Actions from Rollcall

Admins can ask a Windows agent device to do one of a fixed list of things from its page: useful for a PC whose Chrome has an update waiting because Chrome is never closed, or one that's rarely used. It's **off by default**: turn on **Actions from Rollcall** (`agent_actions`) under **Manage → Settings → Agents** (admins only).

- Open the device and choose **Actions** (beside Check now), or a button by the issue: **Update…** by a browser on the Software tab, **Restart…** by a waiting restart, **Install waiting updates…** under Updates (MECM).
- What it can do:
  - **Check for updates**: Configuration Manager's update scan and deployment check where its client is installed, otherwise Windows Update; says how many are waiting.
  - **Install updates**: what's waiting in Software Center (through the Configuration Manager client, so its deployments decide what), otherwise everything Windows Update offers. It doesn't restart: that's a separate action. Says how many installed, failed or wait for a restart or a maintenance window.
  - **Restart**: *when nobody's using it* (nobody signed in; a disconnected session counts as in use) or *tell whoever's signed in, then restart* after 1 to 60 minutes, with Windows' own countdown too.
  - **Update Google Chrome / Microsoft Edge**: asks the browser's own updater to check now and install, as its About page does (agent 1.0.88; before, it only woke the updater, which could skip the check). Then *finish the next time it's closed* (nothing interrupts anyone; if it isn't open it's finished straight away), *close and reopen it, telling them first* (closed the way they would close it, the new version put in place, and opened again for each person with their tabs), or *only when it isn't open*. If the browser's updates are turned off by policy it says so rather than going round it: install it from Software Center.
  - **Update Defender definitions** and **Defender quick scan**.
  - **Media library** (**Manage → Media library**, admins): Windows ISOs kept on Rollcall for the agents, up to 20 of up to 12 GB each, with your own installers (not in exports). **Upload an ISO…** sends it in 1 MB pieces (Home Assistant won't take large requests), twelve at once, retrying a piece that fails or hangs (a dropped connection or Home Assistant restarting is waited out, with the bar saying when it'll try again); a bar at the bottom shows how far it's got, the speed over the last 10 seconds and on average, and how many pieces were tried again, with **Cancel**, and you can keep using Rollcall meanwhile. Closing the page stops it, and it's then listed as unfinished: **Carry on…** asks for the same file and sends just the pieces still missing, **Discard** throws it away, and unfinished uploads are removed after 7 days. The same ISO added twice is kept once. Use ISOs in the language and edition of the PCs they're for: setup only upgrades keeping apps and files when they match.
  - **Upgrade from the ISO** (Windows agent 2.1.25, PCs only), for a PC no enablement package can take on (Windows 11 21H2, say) on a processor Windows 11 doesn't support: choose an ISO from the **media library** in the PC's **Feature update** section (or in Actions). The agent fetches it over Rollcall's HTTPS (only while that PC has the upgrade on its way, carrying on from where a broken download stopped), checks it's the file you uploaded (SHA-256), sets `AllowUpgradesWithUnsupportedTPMOrCPU` = 1 under `HKLM\SYSTEM\Setup\MoSetup`, mounts it, and checks it can keep apps and files: the ISO must be in the PC's own Windows language (en-GB and en-US are different) and have its architecture and edition, then setup's own compatibility scan (`/compat scanonly`) must pass. Only then does it run setup (signed by Microsoft) as an upgrade that keeps apps and files: `setup.exe /auto upgrade /quiet /eula accept /dynamicupdate disable /compat ignorewarning`. `/auto upgrade` never falls back to a clean install: if apps and files can't be kept, setup refuses (0xC1900204) and nothing changes, and the result says why. About an hour, then setup restarts the PC itself; its logs are in `C:\$WINDOWS.~BT\Sources\Panther`. The PC needs the ISO's size plus about 20 GB free; the ISO is removed from it after three days. One PC at a time.
  - **Start the feature update** (Windows agent 2.1.22, PCs only): straight away or once nobody is signed in. Windows Update first: the feature update it offers (from Microsoft, Windows Update for Business, or WSUS once approved there). On 24H2 or 25H2, Microsoft's **enablement package**, the small update that switches on the next version with one restart: 26H2's (KB5121794) once the September 22, 2026 update (KB5124010, build .9546) or a later one is installed, otherwise, on 24H2, 25H2's (KB5054156). The agent downloads it from Microsoft's own address (enablement packages aren't listed in the Microsoft Update Catalog) and installs it only if it's the file Microsoft published (its SHA-1) and Windows confirms it's signed by Microsoft. It has no hardware check, so it's also how a PC that doesn't meet the requirements (an older processor, say) moves on, which Windows Update won't offer it; the registry value `AllowUpgradesWithUnsupportedTPMOrCPU` only helps setup run from installation media. Otherwise, on a PC that gets its updates from Microsoft and isn't offered one, Microsoft's **Windows 11 Installation Assistant**: the agent downloads it from Microsoft's own address and runs it only if Windows confirms it's signed by Microsoft. It installs the newest Windows 11 in the background, usually in an hour or two, then restarts the computer by itself. Nothing is started while a Group Policy holds feature updates back, updates are paused, Windows has recorded that the PC doesn't meet the next version's requirements (unless the enablement package applies) or has a Microsoft safeguard hold, or there's less than 20 GB free; the result says which. PCs under Configuration Manager are left to it, and under WSUS to what's approved there.
  - **Update an app** (agent 1.0.98): turn on **Update apps from Rollcall** under **Settings → Vulnerabilities and software → Other programs**. Out-of-date apps on its list (see *Which apps* below) get an **Update** button on the device's Software tab: straight away (closed if open), or once nobody has it open. Rollcall takes the newest version's installer from Microsoft's winget catalogue; the agent downloads exactly that file, checks its SHA-256 and installs it silently, with the address, fingerprint and options all signed by Rollcall. Apps installed per user, or with no silent install, aren't offered. One device at a time.
    - **Which apps:** **Apps that may be updated** in the same place lists every program on your devices that the winget catalogue knows (1.144), with how many devices have it and how many of those are behind, the out-of-date ones first: tick the ones Rollcall may update. Below the tick boxes, add winget IDs for apps no device has yet. Until you change it, the standard list is used (VLC, 7-Zip, Notepad++, Firefox, Zoom, Adobe Reader, Java, WinSCP, PuTTY, WinRAR and the Visual C++ runtimes, x64 and x86), and those are shown ticked. Only programs installed for the whole computer are listed: the agent can't update one installed for one person.

      ![Apps that may be updated: the programs on your devices that winget knows, ticked or not, with how many are behind](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/app-updates.png)
    - **Which installer:** the one for the kind of copy installed (64- or 32-bit), so updating never adds a second copy beside it. A package made for one kind (e.g. `Microsoft.VCRedist.2013.x64`) is that kind wherever Windows lists it; and a 64-bit copy may use the maker's only installer when that's a 32-bit one, as Microsoft's VSTOR bootstrapper is. A lone 64-bit installer is never used for a 32-bit copy.
    - **When the newest has no installer the agent can run** (1.147): some versions only come as an MSIX package, installed per user (PowerShell 7.7 and later, say). Rollcall then uses the newest earlier version with the same major number that has one (PowerShell 7.6, its long-term release, which still has an MSI), and says so if that's already installed. The list of versions comes from GitHub (winget-pkgs), only in this case.
  - **Uninstalling a program** (Windows agent 2.1.12): **Uninstall** by a program on the device's **Software** list, straight away (closing it if open) or once nobody has it open. Rollcall sends only which entry it is (its Uninstall key, name and version, 64- or 32-bit); the agent checks it's still that version, then removes it silently with Windows Installer (MSI), the program's own quiet uninstall command, or NSIS's or Inno Setup's silent switch. Anything else would wait for someone to click, so it isn't started. It's done once the entry has gone. Programs installed for one user only, and Rollcall's own agent, can't be removed this way.
  - **Installing an app** (Windows agent 2.1.12): **Install an app…** on the device's **Software** list opens Rollcall's list of well-known apps (browsers, media players, compression and password tools, document and PDF tools, email and meetings, graphics, remote support, utilities, development tools and runtimes), showing which are installed already. Each is installed silently for everyone on the computer: the newest version in winget's catalogue, downloaded from its publisher, checked against its SHA-256 and run by the agent, as app updates are. Only apps with a silent installer for the whole computer are listed; 64-bit where there is one.
  - **Updating WordPress** (Windows agent 2.1.13): **Update** by a plugin, theme or WordPress itself in a site's WordPress section, or **Update all** for a site's plugins and themes. Rollcall downloads the release from wordpress.org and checks every file against wordpress.org's checksums for that version (themes have none, so they're taken as served over HTTPS), then signs the zip's SHA-256. The agent checks the download against it, unpacks it next to the old folder, swaps them with the site in maintenance mode for a few seconds, and loads the home page through IIS: if it errors where it didn't before, the old version goes back. The database and wp-config.php are never opened; a new WordPress that needs a database update asks the next admin who signs in. The old files are kept for a day in the agent's folder. Must-use plugins, single-file plugins and plugins not on wordpress.org are updated in WordPress.
  - **A failed install, uninstall or WordPress update** turns the device's **Software changes** check amber (1.144), with what failed and why (e.g. *Uninstall of … failed: This program is blocked by group policy*), for up to a week. **Acknowledge** clears it until something else fails; a later attempt that works for the same app clears it too.
  - **Group Policy update (gpupdate /force)** (agent 2.1.8): the computer's settings, then each signed-in user's own in their session, as the Group Policy console's *Group Policy Update* does. A console window may show for a moment.
  - **Turn on Wake-on-LAN** (Windows agent 2.1.16; on one device from its Network tab, or on many at once): on each wired card, "wake on magic packet" in the driver (and its wake-from-shut-down and PME settings where the driver has them), Windows allowed to let the card wake the computer, and Fast Startup off (with it on, a shut-down computer is really hibernated, and most cards won't wake it). The card's settings take effect at the next restart; it isn't restarted there and then, so the agent keeps its connection. The BIOS or UEFI has a setting of its own (often *Wake on LAN* or *Power on by PCI-E*) that Windows can't change. The device's Network tab says, for each wired card, whether Wake-on-LAN is on, and whether Fast Startup is. Physical computers only: a virtual machine is started by its host.
  - **Turn on a fix** (agent 1.0.101): from a row under **Installed but not turned on** on the Vulnerabilities tab, for a computer Group Policy can't reach. The confirmation shows what it writes or removes, that fix's warning and whether it needs a restart, and you must tick that you've tested it on another computer first (once per fix: after that, the confirmation shows who ticked it and when). Rollcall sends only the fix's name; the agent has its own list of what each writes and checks the fix applies there (domain controller fixes only on a DC, Spectre only on a server). It keeps the old values, and **Undo** under **Turned on from Rollcall** puts them back (not the Secure Boot certificates: once in the firmware, they stay). After you send it, the fix's row shows how it's going: waiting for the agent, turning on, done (with a restart button if it needs one) or failed. The row goes once the agent's next report shows the fix on; Secure Boot certificates take Windows a few restarts. If a fix that was turned on is off again later (for example after an in-place upgrade), the row says so and shows **Turn on** again; a done **Undo** brings the button back too. If Windows can't finish them, the row says so and **Now** shows the error code and what it means (e.g. *0x80070005 (access denied)*: on a Hyper-V VM, the VM and its host both need updates from March 2026 or later). One device at a time, never from Actions on many devices.
  - **Force AD replication** (agent 1.0.105, domain controllers only): from **Force replication…** in the DC's **Active Directory** section, or its Actions. The agent runs `repadmin /syncall /AdeP` (every partition, pushed from this DC to all its partners, across sites) and reports "no errors" or each partner that failed with its error (e.g. *DC02: 1722 (0x6ba): The RPC server is unavailable.*). One DC at a time.
  - **DC health checks** (agent 1.0.107, domain controllers only): from **Health checks…** in the DC's **Active Directory** section. Tick the checks to run: `dcdiag /q`, `repadmin /replsummary`, `repadmin /showrepl /errorsonly`, `repadmin /queue`, `netdom query fsmo`, `w32tm /monitor` and `nltest /dsgetdc:<domain>` are ticked to start with; `dcdiag /test:dns /e /q` and `dcdiag /v` can each take several minutes. Rollcall shows how each went in a line ("No replication errors", "dcdiag: 2 tests failed: SystemLog, DNS", "DC02 is +412.5s out (Kerberos allows 300s)"), and **Output** opens what the tool printed, with a filter, **Warnings only** and **Download**. The last 5 runs are kept for each DC. The agent only runs tools from its own list; each stops after 10 minutes. One DC at a time.

    ![DC health checks on a domain controller: the checks to tick, and the last two runs](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/dc-health.png)

    ![What repadmin /replsummary printed, in the log-style view](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/dc-health-output.png)

- Each action is signed with Rollcall's own key, names the one device it's for and expires (1 hour to 3 days: if it can't be done by then, it isn't). The agent has its own copy of the list and the code for each action, so Rollcall can only choose from it: nothing Rollcall sends is run as a command. An action that doesn't match the list, has the wrong signature or is for another device is refused, and the refusal is reported.
- With the agent service on it starts within a minute; otherwise at the next report. It runs in its own scheduled task (**Rollcall Agent (actions)**, as SYSTEM), so a long update never holds up reports, and the device reports as soon as each one finishes.
- The device's **Actions** window lists everything asked of it, who asked, and what happened ("3 of 3 update(s) installed; waiting for a restart", "Updated from 158.0.8127.70 to 158.0.8127.120; reopened for 1 user(s)"). **Withdraw** stops one the device hasn't started. While one is on its way it updates itself every 10 seconds, and **Refresh** reads it again straight away. Up to 5 can wait on a device at once, one of each kind. Each request is in Rollcall's log with who made it.
- Needs Windows agent 1.0.87, or Linux agent 1.0.35 for the actions below. Not for routers and firewalls.

#### Linux

Linux agents (1.0.35 on) take **Check for updates**, **Install updates**, **Install security updates only** and **Restart**, with apt, dnf, yum or zypper, whichever the computer has. Security only uses `dnf upgrade --security`, `zypper patch --category security`, or on Debian and Ubuntu `unattended-upgrade` (which needs the unattended-upgrades package). Updates keep your changed configuration files. **Restart** waits until nobody is signed in, or tells everyone signed in (wall) and restarts after the minutes chosen. The same rules as Windows: each action is signed for that one computer, runs in its own process, and the next report says how far it got.

#### Shutting down

**Shut down** (Windows agent 2.1.28, Linux agent 2.0.8) works like **Restart**, when nobody's using it or after warning
whoever is, but turns the computer off: it stays off until someone starts it, Wake-on-LAN does, or (for a virtual
machine) its host does. So before it's sent, Rollcall shows a number to type back, as for resetting all uptime. Rollcall
makes the number for you, that action and those devices; it works once, runs out after three minutes, and Rollcall checks
it itself, so nothing is sent without it. The device is then paused until it's back (up to 30 days), so it doesn't
alert as down. It isn't offered for scheduled actions or Self Service.

#### On many devices at once

**Manage → Actions on many devices** (admins, with actions on) asks the same thing of many Windows agent devices together, such as *Update Google Chrome* on every workstation whose Chrome is behind.

- Choose the action, then the devices: **Suggested** (the ones whose checks say they want it: a browser behind, updates waiting or known vulnerabilities, a restart waiting, Defender needing attention), **All that can**, your current search, any of your tabs, or ticked one by one. Devices that can't (not Windows, an agent older than 1.0.87, or it's already on its way there) are shown but can't be ticked.
- When, and how long each may wait, are chosen once for all of them. It asks you to confirm, naming the devices.
- Each device is sent its own action, signed for it alone, exactly as when you ask one device. Its own Actions list shows it too.
- The progress page counts how many are sent, waiting, running, done, failed or not done in time, device by device, and updates itself every 10 seconds while open. **Withdraw the … not started** takes it back from every device that hasn't begun. **Earlier requests** lists the last 50, with who asked and how far each got.
- Up to 500 devices at once.


---

#### Scheduled actions

**Manage → Scheduled actions** (admins) sends one of these actions again and again at a time you set: check for updates,
install updates (all or security only), restart, update Chrome or Edge, update Defender's definitions or run a Defender
scan, refresh Group Policy, or change the Windows LAPS password.

- **Which devices:** a group (the **Group** set in a device's Edit), looked up at each run so devices added to it later
  are included; or chosen devices, which you can tick one by one or add a tab's devices to (as they are then).
- **When:** every week on chosen days; every month on a day from 1 to 28; or every month on the 1st to 4th or last
  weekday, up to 14 days after it (the 2nd Tuesday is Patch Tuesday). At a time in Home Assistant's time zone.
- **On each device:** the same choices as asking one device (now, when nobody's using it, or warning whoever is), and how
  long a device may take to pick it up before it's given up.

Each run is sent as **On many devices at once** is, under the schedule's name: each device its own action, signed for it
alone, in its Actions list, and devices that can't (no agent, an older agent, a virtual machine for a physical-only
action) are listed as skipped. The list shows each schedule's next run and its last, which opens how far that run got.
**Run now** sends it straight away, **Pause** stops it running until resumed. Nothing is sent while actions are turned
off. If Rollcall wasn't running at the time, a run up to an hour late still goes; later than that it's noted as missed
and the next one waited for.

#### Monthly report

**Manage → Monthly report** (admins) makes a PDF for a month: uptime (each device with time down, worst first, with its
outages and the longest), patching and backups (devices whose check was red for part of the month or isn't OK now, and
for how much of the month it wasn't red), feature updates, certificates due within 60 days, known vulnerabilities, the
actions from Rollcall that finished, changes to devices' Administrators groups, and the [security score](#security-score)
(overall, each area, and the devices with the lowest).

History is kept for a week by default (Settings), so a few minutes after midnight each day that's finished is rolled up
for the report: the month's figures don't depend on how long history is kept. The first time, it goes back as far as
history still has. What's waiting, certificates and vulnerabilities are as they are when the report is made.

**Download PDF** makes it for any month with days (this month: the days so far). **Email it each month** sends it on
the 1st at the time you set, for the month before, with the PDF attached, to the addresses in **Email settings** or the
ones you give; if Rollcall isn't running then, it's sent when it next is. **Email it now** sends a month's straight away.
The last 13 months are kept.

### Remote control

Off by default: an admin turns on **Remote control** in **Settings → Agents**. Then a Windows, Linux or Mac agent
device's page has a **Remote** button (admins only) with two choices:

- **Command line**: PowerShell on Windows (as the computer's own account, SYSTEM), a shell as root on Linux, zsh as root
  on macOS. Each line runs when you press Enter; programs that take over the whole window (editors, top) don't work.
  **Ctrl+C** stops what's running (on Windows, PowerShell is started again).
- **Screen**: the screen, with the mouse and keyboard. **Type text…** types what you paste; **Full screen** fills your
  screen. On Windows, **Ctrl+Alt+Del** sends it for the sign-in and lock screens (Windows' own SendSAS; the policy
  that lets a service send it is turned on only for that moment, then put back).

It goes through the agent's own connection to Rollcall: nothing on the device listens for it, and no ports are opened.
The agent service must be on (a Mac's picks a session up within 30 seconds), and connected over **Rollcall's HTTPS**
(1.150): over plain HTTP, what's typed and shown could be read, or a session taken over, by someone on the way, so
neither Rollcall nor the agent (Windows service 1.9.13, Linux agent 2.0.10, macOS agent 1.3.1) opens one, and a session
ends if its agent reconnects over plain HTTP. Turn HTTPS on under **Manage → Agents**. Each session is opened by a message
Rollcall signs for that one device, with an expiry, and only the admin who opened it can use it.

For the **screen**, whoever is signed in can see that a session is on: on Windows a red bar across the top of the
screen for as long as it lasts; on Linux a notification when it starts and ends; on macOS a notification that repeats
every 5 minutes. A **command line** isn't shown to them; it's in Rollcall's log and the device's list like any other
session. The device's **Remote** window lists its earlier sessions: who, when, for how long and how each ended.

**Sound** (Windows agent 2.1.42 with service 1.9.12, Linux agent 2.0.9): hear what's playing on the computer's speakers,
in your browser, about a fifth of a second behind the picture. It's off until you press it, and only ever what's playing,
never a microphone. While it's on, the red bar on Windows says the computer can be heard as well as seen, and on Linux
the signed-in user gets a notification. Rollcall's log and the device's list of sessions say it was used. On Linux it
needs `parec` (`pulseaudio-utils`), which works with PulseAudio and PipeWire. A Mac has no built-in way to share its
sound, so there's no button there.

**On record** (1.150): everyone who gets Rollcall's alerts is told on their phone when a command line or screen session
opens, who opened it and on which device (and in the daily email). Each command typed on a command line is kept with the
session (the device's **Remote** window, Earlier sessions) and in Rollcall's log, without passwords: a line typed at a
password prompt, or after a command that asks for one (`Read-Host`, `sudo`, `ssh`, `runas`...), isn't kept at all;
in the rest, anything that looks like a password, key or token is replaced with `***` (`-Password x`, `password=x`, a
quoted value given to a variable, `net user NAME PASSWORD`, `user:password@`, long key-like strings), and a line that
builds a password from plain text (`ConvertTo-SecureString`) isn't kept. A screen session's keys and pasted text are
never recorded. The 50 most recent commands are kept with each session.

**Minimise** (beside the window's close button) puts the session in a bar at the bottom right, so you can look at
alerts or another device and **Restore** it as it was. If the page goes away (you go to another part of Home Assistant,
or reload), the session waits 5 minutes if it was minimised, otherwise 30 seconds; the device's **Remote** button then
offers to **rejoin** it. Only the admin who opened a session can rejoin it. A session ends when you disconnect, when the
page doesn't come back in that time, after 30 minutes with nothing done, or after 8 hours.

What each needs:
- **Windows** (agent 2.1.28, service 1.9.0): nothing more. The screen is the console session's, including the sign-in
  and UAC screens; a Remote Desktop session isn't shown.
- **Linux** (agent 2.0.8): for the screen, an X11 desktop signed in, with **xdotool** and **ImageMagick** (or ffmpeg)
  installed. Wayland isn't supported yet.
- **macOS** (agent 1.2.3): for the screen, allow **Screen Recording** and **Accessibility** for the agent in System
  Settings, Privacy & Security; macOS asks the first time.

### Deployment groups

**Manage → Deployment groups** (admins, with Actions on; 1.146) keeps chosen software on chosen Windows agent devices. Rollcall comes with no groups, apps or rules of its own: you make each group, tick its devices and tick its software.

- **Devices:** tick them from the Windows agent devices (search by anything, or tick all on a tab or all that match). Only ticked devices are in the group; a new PC isn't added by itself. Taking a device out, or deleting the group, leaves its software where it is.
- **Software:** search the winget catalogue and your own installers (until you search, it lists your installers and the programs already on your devices that the catalogue has) and tick as many as you like. For each, choose **Install and keep up to date**, **Keep up to date where installed (never installs)**, **Install this version only** (never downgraded), **Install once, leave updates to it**, or **Uninstall**.
- **Install options** (Windows agent 2.1.15): `NAME=value` pairs added after an app's silent switches, such as Duo's `IKEY=… SKEY=… HOST=… AUTOPUSH=#1 FAILOPEN=#1`. Kept as a secret: never shown on the page again, left out of exports (enter them again after moving Rollcall), sent only in a step signed for one device and only over Rollcall's HTTPS, and not kept by the agent once the step has run. No quotes, spaces in a value or other characters; `TRANSFORMS` and `PATCH` aren't allowed (they'd load a file nothing checked): upload a transform with your own installer instead. An app that installs only with its settings (Duo) should be **Keep up to date where installed** unless it has its install options.
- **When:** straight away, or in a time window (e.g. 19:00 to 07:00, by Rollcall's clock). **Run now** sends outside the window for the next hour.
- **If an app to update or remove is open:** wait until it's closed, or warn whoever is using it and close it after 10 minutes.
- **Try one device first:** the first device (by name) that needs a step gets it; the rest an hour after it worked there. If it failed there, the rest wait.
- **Alert me when one fails:** a notification for each failed step.

How it works: every couple of minutes Rollcall compares each device's software list with the group and sends the next step it needs, **one at a time on each device**, as the actions it already sends (Windows agent 2.1.12 or later): the installer from the app's winget manifest, checked by its SHA-256 and run silently, signed for that one device. A failed step is tried again after 6 hours, up to 3 times, then waits for **Retry**. A step that says it worked, but whose app the next software list still shows as before, isn't sent again until **Retry**. Each step is listed on the device's Actions too, "by Deployment group: *name*".

**Your installers** (the second tab; Windows agent 2.1.15): for apps the catalogue hasn't got, or that need your settings. Upload an `.msi`, with a transform (`.mst`, e.g. made in Orca) if you like, or an `.exe` with its silent switches, and say which version it installs and its name in Apps & features (or an `.msi`'s product code), which is how Rollcall knows it's installed. Devices with an older version get it. The files stay on this Rollcall (not in exports) and agents fetch them from Rollcall's own HTTPS with their token, only while their device has a step for that installer, checking each file's SHA-256 before anything runs: `msiexec /i … TRANSFORMS=… [install options] /qn /norestart`. An installer can't be deleted while a group uses it.

![Your installers: an MSI with its transform, and an EXE with its silent switches](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/deploy-installers.png)

![One of your installers: its file, version, transform, install options and how it's found](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/deploy-installer.png)

Only admins see or change deployment groups. An app must be in the winget catalogue, and its name is the catalogue's (it's how its copies are found in each software list). Its installer comes from the app's manifest in Microsoft's winget-pkgs repository, as for updates, and one that only installs per user can't be deployed (the agent would install it for SYSTEM). Rollcall's own agent is never uninstalled this way.

![Deployment groups: the groups an admin made, with how far each has got](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/deploy-groups.png)

![A group: its apps, and each device against each app](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/deploy-group.png)

![Editing a group: tick its devices and its apps, and choose when](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/deploy-edit.png)

### Self Service

![The Self Service window: on or off, which computers, what users can do](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/selfservice.png)

**Manage → Self Service** (admins) puts a Rollcall icon by the clock on the Windows workstations you choose (Windows agent 2.1.0 or later). It's off until you turn it on, and never goes on a server, Remote Desktop and shared servers included.

- **What users see.** The icon is green when there's nothing to do and amber when there's something they can fix. Clicking it opens a window with three tabs:
  - **To fix:** what's wrong on their computer, in plain words, with one button each: Windows updates, Chrome or Edge out of date, virus protection out of date. Anything they can't fix, or that you haven't allowed, says "IT has been told". Chrome or Edge with its own updates turned off by policy is IT's to deliver through Software Center, so it has no button. Restarting isn't part of Self Service.
  - **Software:** each out-of-date app and how they can update it: **Update** when Rollcall can update it, "IT delivers this update through Software Center" (no button) when it's published there, "An update is on its way from IT" when it's yours to publish, or "IT has been told". After an update, its button stays away until the computer's next software check confirms it.
  - **Tools:** Windows' own tools, one button each, only those you allow: a quick virus scan, updating virus protection, checking for updates, getting the latest settings from IT (policy refresh), fixing the network connection (a new address, saved names cleared), and checking system files (a check only: repairs are left to you).
  - When the computer has used its presses for the hour, the window says so, and when they can ask again.
- **Files holding passwords** are listed to the user only when they're in that user's own profile, by where they are, never what's in them. **Show files** lists every one, each with a button to show it in its folder. **Ignore** keeps them as they are and tells IT (it's on the computer's page, "jsmith chose to keep files holding passwords"); a new file asks again. Files anywhere else (shares, other profiles, system folders) stay for admins only.
- **Which computers:** whole groups (new members get it by themselves), single computers, or every workstation on a tab at once (**Add tab** and **Remove tab**). **Clear all** takes every computer off, **Undo changes** goes back to what's saved, and you can search or show only those chosen. Nothing changes until you save. A computer taken off loses the icon, its task and its folders at its next report.
- **What users can do:** tick the actions and tools allowed, and set how many presses an hour each computer may make (5 to start with).
- **How it stays safe.** Rollcall decides everything, and signs it with its own key: with each report reply it sends the computer's list, and one single-use, signed offer for each thing its user may do. A press only queues one of those offers, which the agent checks and runs exactly as it runs an action from Rollcall. The tray program runs as the user with no special rights; each user's list is in a folder only they (and the system) can read, and their requests go in a folder only they can write to.
- **What IT sees:** every press, on the computer's page and in the Self Service window ("jsmith on PC01 installed Windows updates", and how it went), and **Updates users can't get yet**: each out-of-date app, how many computers are below it, how many have it in Software Center, and how users may update it (Detect, Updates itself, Software Center only, Never by users).
- The icon appears straight away for anyone signed in when Self Service is turned on, and for each user as they sign in.
- **Its folders** (Windows agent 2.1.2 on) are in `C:\ProgramData\Rollcall Self Service`, beside the agent's own folder, never inside it. The agent makes that folder, owned by Administrators, with only SYSTEM and Administrators allowed. If a folder of that name is already there that the agent didn't make, the agent replaces it. Each user can read only their own folder, and can only add files to its `requests` folder. The agent only ever reads those files, never through a link, and the icon deletes its own once they're handled. When Self Service is taken off a computer, the folders are removed without following any links.

## Alerts and quiet times

### Notifications

- **Phone and other notifications** go to each service in `notify_services` (without the `notify.` prefix, e.g. `mobile_app_your_phone`). Tapping one opens the dashboard, or `notification_url` if set.
- **A bell notification** in Home Assistant stays while something is down, if `persistent_notification` is on.
- **Recovery** ("back up") notifications are sent if `notify_recovery` is on.
- **Red notifies; amber doesn't.** Most problems go red only if they're still there at the next check, so a single blip doesn't alert.
- **Acknowledge** (1.144): a red alert's notification in the Home Assistant app has an **Acknowledge** button, and the alert on the dashboard has one too. Acknowledging says you've seen it: each phone's notification is replaced by "Acknowledged by Lee at 16:40", the dashboard shows who, and it isn't escalated. It still shows until it clears.
- **Escalation** (1.144): with **Escalate after** (`escalate_minutes`) and **Escalate to** (`escalate_services`) set in Settings, Phone and Home Assistant, a red alert nobody has acknowledged after that many minutes is sent once to the people in Escalate to, with its own Acknowledge button. An alert that clears (back up, paused, removed) is never escalated, whether or not a "back up" notification went out.

### Voice announcements

A phone notification read out by a speaker ("red circle, SRV01 is down, SRV01, 192.168.1.10, is DOWN, no reply to ping on two consecutive checks...") is no use in a kitchen. **Settings → Alerts → Voice announcements** says a short sentence instead: *"Rollcall: SRV01 is down."*

- **Speakers:** an Alexa through the Alexa Media Player integration (`notify.alexa_media_kitchen`, said as an announcement: its chime, then the words), any media player (`media_player.lounge_speaker`, spoken with the text-to-speech engine you pick, e.g. `tts.google_translate_en_com` or `tts.piper`), or a Home Assistant Voice device (`assist_satellite.office`). Rollcall suggests the ones Home Assistant has. **Announce a test** tries them, whatever the time.
- **Which devices:** only those with **Announce on speakers** ticked (Edit, **Schedule and alerts**), so the house hears about what matters and nothing else.
- **What:** problems only (a device down, a check gone red), not amber warnings or update notices; **Announce when things come back** adds recoveries. Alerts within 20 seconds of each other are one announcement (*"Rollcall: two alerts. SRV01 is down and NAS01's Disk D, 96 percent full."*), the first four by name and the rest counted.
- **When:** **Announce from** and **Announce until** (07:00 to 22:00 to start with; past midnight works, and both blank is any time). Outside them nothing is said; phone and email alerts carry on as usual. Pausing, maintenance and devices set never to alert apply as everywhere else.
- An Alexa set up as a phone notification (`notify_services`) still reads the whole notification: take it off that list once it's a speaker here.

### Email alerts

Set up under **Manage → Settings → Alerts → Email**. One list of addresses gets everything. Alerts that arrive within a minute of each other come in one email.

**What to email** (tick any):

- **Red alerts** (on): problems as they happen, such as a device down, a check gone red, a failed backup or a Defender threat that wasn't removed.
- **When things come back** (on): when something that was red works again.
- **Amber warnings and events** (off): as they happen, e.g. a late or missed backup, Windows log and security events, or a threat Defender removed. Left off, these go in the daily summary instead.
- **Daily summary** (on), at **Daily summary at** (08:00 by default, in Home Assistant's time zone): everything that isn't responding, red, amber or paused, plus the warnings and events not already emailed. If Home Assistant was off at that time, it's sent when it starts, up to an hour late; after that, that day is skipped.

**Email about** (all on to start with): untick any you don't want emailed. Phone notifications aren't affected.

| Tick | Covers |
|---|---|
| Devices not responding | A device that stops replying, and when it's back |
| Service checks | Ports, websites, certificates, SIP and Home Assistant sensors |
| SNMP and syslog | Firewalls, VPNs and REDs, switches, iDRACs and syslog alerts |
| Agent checks and log events | Disks, services, Windows updates and the other agent checks, Windows or Linux log events, and new agents waiting for approval |
| Backups | Backup jobs that failed, were missed or are overdue |
| Security | Security events, Defender, passwords found in files, privileged group changes and agent file changes |
| Updates | A new app version (e.g. Immich), or an agent update rollout that stopped |

These also decide what's in the daily summary.

**The daily summary** lists what needs attention now (not responding, red, amber, paused), then **every red of the last 24 hours**, cleared or not, with when it happened and how long it lasted, so something that went red overnight and recovered still shows. Reds are recorded whether or not red emails are on, and kept across restarts. Last come the warnings and events that weren't emailed at the time.

**Pauses, schedules and "never alert"** apply to email the same as to notifications. **Send a test email** tries the settings on the screen before you save them; it says what you'll get with the ticks as they are, or shows the mail server's answer if it fails. A send gives up after 30 seconds and says which step failed: looking up the server's name (and how long that took), each of its addresses in turn (a name with an address at each site doesn't get stuck on one that doesn't answer), TLS or signing in. Failed sends are also written to Rollcall's log.

Choose how Rollcall sends with **Send email with**:

**An internal relay** (`smtp`, no user name). For example, an Exchange receive connector that allows Home Assistant's address to relay. Set **SMTP server** and **SMTP port** (usually 25). Leave **SMTP security** on `starttls` if the relay offers it, or `none` if it doesn't. If the relay uses Exchange's own self-signed certificate, turn off **Check the server's certificate**; the connection is still encrypted.

**A mail server that needs signing in** (`smtp` with a user name). Usually port 587 with `starttls`, or 465 with `ssl`. Fill in **SMTP user name** and **SMTP password**. For a mailbox with multi-factor sign-in, use an app password if the provider offers one, or use Microsoft 365 below.

**Microsoft 365** (`microsoft365`). Sends through Microsoft Graph, so no SMTP sign-in or relay is needed:

1. In the Microsoft Entra admin center, go to **App registrations → New registration**. Name it (e.g. `Rollcall`), single tenant, no redirect URI.
2. **API permissions → Add a permission → Microsoft Graph → Application permissions → Mail.Send**, then **Grant admin consent**.
3. **Certificates & secrets → New client secret**. Copy the secret's **Value** (not its ID) straight away; it's only shown once.
4. In Rollcall, fill in **Microsoft 365 tenant ID** (Directory (tenant) ID on the app's Overview page), **Microsoft 365 application (client) ID** and **Microsoft 365 client secret**.
5. Set **Send email from** to the mailbox Rollcall sends as, e.g. `rollcall@example.local`. A shared mailbox works and needs no licence.

Mail.Send lets the app send as any mailbox in the organisation. To limit it to Rollcall's mailbox, add an [application access policy](https://learn.microsoft.com/en-us/graph/auth-limit-mailbox-access) in Exchange Online PowerShell. Client secrets expire (up to 24 months); when one does, the test email says so, and you add a new one.

**Passwords and secrets** are stored with the add-on's other settings, shown as "Saved" afterwards and never sent back to the browser. **Export** leaves them out, so enter them again after an import.

### Acknowledging

Some amber states clear themselves after a while. **Acknowledge** clears them now. A new occurrence still alerts.

You're asked why (1.149): **Doesn't apply here**, **Held back on purpose** or **Accepted risk or fixing it later**, with a
note if you like. The reason decides how it counts in the [security score](#security-score); see
[Acknowledging alerts](#windows-agent) for what each does, and what each kind of check remembers.

- **Syslog alerts**: in the Logs tab or on the Overview.
- **Agent Events and Security**: on the check's card or at the top of its tab, including Security's red for a burst of failed logons. **Undo** puts it back. For security events that are expected every time, use a [security filter](#security-filters) instead.
- **An SNMP device's restart**: in the SNMP tab or on the Overview.
- **Group Policy changes, Privileged access and Software changes**: on the check's card or its tab.
- **A red alert itself** (1.144): **Acknowledge** on the alert in the Home Assistant app on your phone, or on the dashboard. Acknowledging a check on the dashboard does the same for its phone alert, and isn't followed by a 🟢 "OK" (1.146). Everyone's notification is replaced with who acknowledged it, and it isn't escalated (see **Escalate after** and **Escalate to** in [Notifications](#notifications)).

Problems that clear themselves once fixed, such as a reading over its limit or a SIP line not registered, can't be acknowledged; they turn green when they're resolved. To stop something alerting at all, use **Ignore** (agents), a [security filter](#security-filters) (security events and failed logons) or **Never alert on these words** (syslog).

### Pausing for reboots (maintenance mode)

![The Pause window: time limit, reason, and staying paused through restarts](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/pause.png)

![With No time limit ticked, the time limit is greyed out](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/pause-open.png)

Choose **Pause** on a row, or in Details, before rebooting or working on a machine. You're asked for a time limit (default `maintenance_minutes`, 30) and, if you like, a reason. While paused, the machine is still pinged but shows blue **Paused**, with who paused it and why, and sends no alerts:

- When it has gone down and replies again, monitoring resumes by itself, with a "back online" message if `notify_recovery` is on.
- If it isn't back by the time limit, it goes red and you're alerted.
- While it's waiting for the machine to go down, it's checked every 5 seconds, so a quick reboot isn't missed.
- A device with an agent normally counts as up for 10 minutes after each report, even if ping fails. While it's paused, if it usually answers ping, a missed ping counts as it going down, and it's back when ping answers again.
- A restart is also spotted from the agent's uptime: if the device booted after the pause began, it counts as having gone down and come back. This covers devices that don't answer ping. The Windows agent (1.0.37 or later) also runs a minute after Windows starts, so this is noticed straight away rather than up to 5 minutes later.
- If it never appeared to go down or restart, it resumes quietly at the time limit.
- **Resume** ends the pause early.
- **No time limit: paused until I resume it**: for a device that's being rebuilt, moved or taken out of service. It stays paused, through any restarts, until someone presses **Resume**, and is listed as **Paused**, "no time limit", until then.
- **Decommissioned: alert me if it ever comes back online** (with no time limit): for a device that's been switched off for good, or is waiting to be removed. It stays paused with the reason "Decommissioned", and if it ever answers again (after a power cut turns it back on, say) you get a red alert once, with when it was last patched if it has an agent. It's an alert each time it comes back, until it's resumed or removed.
- **Stay paused through restarts until I resume it**: for updates that restart more than once. It stays paused however many times it goes down and comes back, until **Resume** or the time limit. If it's down at the time limit, you're alerted.
- Each device's page lists its last pauses under **Pauses**: when, who, why, and how each ended (resumed, back up, or the time limit). A patching tool can pause and resume devices through the [API](#api).

Paused time doesn't count towards uptime, and pauses survive an add-on restart. An agent isn't flagged for not reporting while its server is paused, and gets a full `agent_stale_minutes` after the pause ends. To pause a whole tab at once, see [Tabs](#tabs).

### Usual restarts

Some devices restart by themselves at the same time every day or week (a DVR or router on a timer, say). Rollcall
finds these in each device's history (1.149): short outages, from 30 seconds to 15 minutes, that start within about 5
minutes of the same time on most days (at least 4 days, and 7 in 10 of those it has history for), or on the same day
each week for at least 3 weeks (history kept longer than the default week).

When the device then stops answering, from 2 minutes before its usual time, it stays amber ("Didn't reply at its usual
restart") instead of alerting. If it's still down after its longest restart so far, twice over, plus 3 minutes (30
minutes at most), it alerts as usual. A miss at any other time alerts as before. The device's page lists what was found,
**Usual restarts**, with when it's next due. **Alert on these too** turns it off for that device; **Expect them again**
turns it back on. It's for devices checked by ping. The outage still counts towards uptime, as the device really was
down.

### Backup windows

![A file server's Backup window section: its last backup and its usual time](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/backup-window.png)

Snapshots freeze a VM for a moment, and every night the servers being backed up show it: a missed ping, DFS-R losing its partners ("connection to a partner interrupted", then "restored"), disk retries, VSS warnings. Rollcall knows when each server is being backed up, so these don't alert.

- **Where it comes from:** the Windows agent on a Veeam Backup & Replication server (agent 1.0.70+) reads when each job started (event 110 in the *Veeam Backup* log) and when each VM's part of it finished (event 150). That stretch is the VM's backup window: its snapshot is taken and removed in between. Rollcall keeps eight days of them.
- **Matching:** a VM goes with the device whose name, agent computer name or host name is the VM's name (without a domain, or its first word: *FS01 - File server* is FS01).
- **Its usual time:** a VM backed up at about the same time on at least 3 of the last 7 days has a usual window. That counts too, so a blip just after midnight is understood before the Veeam server's next report says the job has started.
- **What changes, while it's being backed up and for 15 minutes after:**
  - A device that stops answering stays **amber** ("being backed up; re-checking") for up to 20 minutes instead of going down. Still not answering after that, it alerts as usual.
  - Events a snapshot causes are shown with a *during backup* tag and don't alert: disk retries and resets (153, 129), VSS and volume shadow copy, the clock jumping (Time-Service 50), SQL Server freezing its writes (833, 3197, 3198), DFS-R partner interruptions (5002, 5008, 5014).
  - A busy CPU doesn't turn **Resources** amber.
![DFS-R's partners interrupted and restored during the backup, folded into one muted line](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/backup-dfsr.png)

- **DFS-R's events** fold each interruption and its restore into one muted line (several partners at once, one line), with the backup it happened in. One that took over an hour to come back stays highlighted, and one that never came back still turns the check amber after an hour.
- **Hyper-V hosts:** a VM's backup checkpoint (a *Recovery* checkpoint, or one named after Veeam or a backup) still there after its backup finished turns **Hyper-V** amber: it should have been merged away, and left alone it grows until the disk fills. Only for VMs Rollcall has Veeam's backup windows for; replicas (Veeam's or Hyper-V Replica's), whose restore points are checkpoints by design, are left alone.
- **See it:** the device's Overview has a **Backup window** section (being backed up now, the last backup and the usual time), and its CPU, memory and other graphs shade when it was being backed up (24 hours and 7 days).
- **Not covered:** a failed or warning backup job still alerts on the Veeam server as before. Veeam Agent backups of physical computers, and VMware snapshots, aren't windows yet.

### Monitoring schedules

By default every device is monitored all the time. For one that's only meant to be on at certain times, open **Edit → Monitoring schedule**, choose **Only at set times** and add one or more windows, each with its days and times, e.g. Mon–Fri 07:00–19:00, or Sat 22:00–06:00 for an overnight job. A window can run past midnight; it belongs to the day it starts.

- **Outside its windows** the device shows as **Off schedule** (grey), with when monitoring resumes. It's still pinged: if it's on anyway, the dot turns half green, half grey and it shows **On · off schedule**. Nothing alerts either way, and off-schedule time doesn't count against uptime.
- **When a window opens** it shows **Starting up** until it replies, for up to the allowance you set (15 minutes by default, 0–240). If it hasn't replied by then, you get the usual down alert. Its services and agent checks get the same allowance: one that fails while it's starting shows as *starting up* (blue) and doesn't alert. Anything still failing when the allowance ends alerts straight away. A check that was already red before it was switched off (vulnerabilities, say) stays red, so it isn't cleared and alerted again.
- **When a window closes**, it goes back to Off schedule without an alert.
- **Problems its agent reported stay on the Overview.** A failed backup, a full disk or a stopped service from the last report is still listed outside the window, marked *off schedule; from the report …*, and the tile says how many checks need attention. They clear when a later report says they're fixed.
- **Backup results still notify.** A failed or overdue Veeam job is sent even if the report arrives outside the window (e.g. a backup server that's only on overnight). Only a manual **Pause** holds them back.

Times are in Home Assistant's time zone (Settings → System → General) and follow daylight saving. The schedule shows under the device's name, and its sensor has `off_schedule` and `schedule` attributes. A manual **Pause** still works on a scheduled device and takes priority while it lasts.

**Devices that are usually off.** For something that's only switched on now and then (cold storage, a monthly backup target), choose **Whenever it's switched on**. Being off is then normal: it shows as **Off** (grey), never alerts for it, and off time doesn't count against uptime. While it's on, it's monitored like any other device, so a failed disk or stopped service still alerts during that monthly run.

**One PC, several operating systems.** For a PC that starts Windows, Linux or macOS (dual or triple boot), each operating system with its own agent is a device of its own. Combine them so they're one PC: open one, and on its Overview choose **Same PC as another device? → the other operating system → Combine**. The device you choose stays the main entry.
- **Suggested from the hardware:** Rollcall suggests devices that look like one PC: the same serial number, or the same physical network card (its MAC address; virtual adapters and made-up addresses don't count). Names and addresses aren't used, as each operating system may have its own or share them. Suggestions show on the Overview (**Same PC?**) and in the device's **Same PC as another device?**, with **Combine** and **Not the same PC** (never suggested again). Two devices reporting at the same time aren't suggested, as one PC runs one operating system at a time (a docking station's network card, shared by laptops, looks like that). Virtual machines are never suggested (a VM doesn't dual-boot, and cloned VMs can share a serial or a MAC address), and hypervisors' own MAC prefixes (VMware, Hyper-V, VirtualBox, Xen, Parallels, QEMU) never count.
- **A tab for each operating system** along the top of each one's page, the running one with a green dot: choose one to open its page, on the same tab you were on.
- **Only the main entry is listed** (and counted). Its row shows whichever operating system is running, with "Running Ubuntu · also Windows 11" under its name; click either to open it.
- **The one running is monitored as usual**, its services included. The others show as not running, which is normal: they never alert for being off. Rollcall knows which is running from their agents, since both usually share the PC's address and a ping answers for either: the one whose agent is connected or reported most recently. Without agents, the first that answers ping.
- **When none is running** the main entry stands for the PC and alerts by its own monitoring schedule (set it to **Whenever it's switched on** if the PC is often off). The others stay quiet.
- **Not needed?** **Not needed here** hides the offer on that device; **Hide on every device** turns it off everywhere. To bring it back: **Manage → Settings → Dashboard and access → Display → Offer "Same PC as another device?"**. Turning that on also brings it back where Not needed here was pressed.
- **Each keeps its own agent, checks, software list and history.** Combining only changes how they're listed and alerted on, so **Separate again** (on any of them) puts things back as they were. Up to four operating systems per PC.
- **Start-up allowance:** each time it's switched on, its services and agent checks get time to start before anything alerts (**Allow … minutes**, 15 by default, 0–240). Until then a failed check shows as *starting up* and the device as **Starting up**, with the time the allowance ends. Anything still failing after that alerts straight away. A check that was already red before it was switched off (vulnerabilities, say) stays red, so it isn't cleared and alerted again. Restarting the add-on while it's on doesn't start a new allowance.

**Never alert.** **Never alert for this device** (Edit → Monitoring schedule) turns off every notification for it: down, checks, agent, events and updates. The dashboard still shows its real status, it still counts in tabs such as Needs attention, and its entities and events still update, so your own automations keep working. A 🔕 next to its name shows it's set. It can be combined with any schedule.

**Critical alerts.** **Critical** (Edit → Monitoring schedule) is for devices that should wake you, such as a mail server. When it goes down, one of its checks goes red, or a Veeam backup job fails, the notification sent to the Home Assistant app is a critical alert:
- **iPhone:** a critical alert, which plays a sound even when the phone is muted or on Do Not Disturb. iOS asks you to allow critical alerts for the Home Assistant app the first time.
- **Android:** a high-priority notification on the `alarm_stream` channel, which plays as an alarm even on vibrate or silent. To get through Do Not Disturb too, allow that channel to override it in Android's notification settings for the Home Assistant app.

"Back up" messages, amber warnings, certificate reminders and syslog alerts stay normal. Only `mobile_app_…` notify services get critical alerts; others get the normal message. Pauses and monitoring schedules still apply. A 🚨 next to its name shows it's set, and it can't be combined with **Never alert**.

---

## Administration

### Settings

![Settings: seven tabs, each in titled sections, with a search box across them all](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/settings.png)

**Manage → Settings** (admins and editors) changes the add-on's settings from the dashboard: check intervals, notifications, alert limits, agent options, the agent port and who can make changes. They're the same settings as the add-on's **Configuration** tab, saved to the same place, so the two always agree. They're grouped into seven tabs (**Checking**, **Alerts**, **Agents**, **Vulnerabilities and software**, **Device limits**, **AI hints** and **Dashboard and access**), and within each tab into titled sections with a line on what each is for, such as **Agents → Passwords left in files**. The search box looks across every tab.

- **No restart.** Changes take effect as soon as you save. A shorter check interval starts straight away; new limits apply from each device's next check or agent report; turning **Use your own certificate on the agent port** on or off switches the agent port over at once.
- **Checked as you type.** A value out of range is marked and **Save** waits until it's fixed. If Home Assistant turns a change down, nothing is changed and the reason is shown.
- **Who can make changes** (`admin_only_changes`, `editors`), **Messages to users' screens**, **Actions from Rollcall** and **AI hints** can only be changed by Home Assistant admins, not by editors.
- **The Configuration tab still works.** Settings saved there are picked up within about 10 seconds without a restart, even though Home Assistant offers to restart the add-on.
- Devices aren't listed here; add and edit them on the dashboard.

### Get more from Rollcall

Not everyone reads the manual or the changelog, so things can stay off just because nobody knew they were there. **Get more from Rollcall** (admins only: the **N more to try** button by **Manage**, or in the menu) lists what Rollcall can do that isn't in use here yet: email, phone and voice alerts, the daily summary, agents, the agent service, relays, the passwords-in-files scan, the system file check, HTTPS for agents, Action1, WordPress vulnerabilities and hints from AI.

- Each row ticks itself once the feature is in use: it's worked out from the settings and from what's been found, never ticked by hand.
- A row shows only where it would help: Relays only when some devices haven't answered Home Assistant for over an hour (or a relay is already set), WordPress only when an agent found sites, the system file check only with Windows agents.
- **Set up** opens the exact setting; **Not needed** hides a row for every admin (**Not needed** tab, **Show again** to bring it back).
- The What's new pop-up says how many things aren't in use yet, with **Show me**.

### What's new

After Rollcall is updated, each admin gets a short pop-up the first time they open it, listing what changed since the version they last saw: each change's headline, newest first, covering every version they skipped, with **Full changelog** to read the details in the dashboard (or on GitHub). It shows once per admin, wherever they sign in, because the version each admin last saw is kept by the add-on, not in the browser. It isn't shown to other users, or at all after a fresh install. **What's new** under the version in the menu opens it again.

### Who can see and change things

The **Rollcall** sidebar panel is visible to every Home Assistant user.

- **Admins** (and the owner) can do everything: add, edit and delete devices, pause and resume, acknowledge, approve agents, use linked devices' controls and reset uptime.
- **Everyone else** gets a **View only** dashboard, with status, checks, uptime and **Check now**. The editing buttons are hidden, and the add-on itself refuses changes from non-admins, so typing the URLs directly doesn't get around it.
- **`editors`**: Home Assistant usernames (or display names) of non-admins who may also make changes, e.g. `editors: [sam]`.
- **`admin_only_changes: false`** lets anyone who can open the panel make changes.

The add-on reads Home Assistant's user list to find out who's an admin. If it can't (the log will say so), only names in `editors` can make changes until it can, and the dashboard shows **View only for now**. Before 1.92.1 everyone could make changes then if `editors` was empty; the panel is open to every Home Assistant user, so that's no longer allowed. To make changes while the list can't be read, add your Home Assistant username to `editors` in the add-on's **Configuration** tab (outside Rollcall, so you can't be locked out).

To hide the panel from some non-admins, remove it from their sidebar under their **Profile → Change the order and hide items from the sidebar**. That only hides it; anyone who can sign in could still open the view-only page by URL.

### Security score

The Overview's **Security** section (1.149) scores your estate out of 100, overall and in seven areas: **Updates**,
**Antivirus**, **Disk encryption**, **Accounts and passwords**, **Network and TLS**, **Backups** and the **Compromise
check**. Each device's score is the share of its security checks that pass, and the estate's is all of them together.
The ring and bars are green at 90 or more, amber at 70 or more, and red below that. Choose an area to see the devices
and the **biggest gaps** in it.

- **Only the checks a device can do count.** A Mac isn't marked down for BitLocker, or Linux for Defender: a check that
  isn't in a device's report isn't counted. Grey checks (not checked yet, or unknown) don't count either.
- **Acknowledging** with a reason (see [Acknowledging](#acknowledging)): **Doesn't apply here** and **Held back
  on purpose** count as passed; **Accepted risk or fixing it later** still counts against it.
- **Security** is also a column you can add to any tab, and the [monthly report](#monthly-report) has each month's
  scores and the devices that need the most work.

### Lockdown

**Manage → Lockdown** (admins, 1.149) is for when something looks wrong and you want time to look. For 1, 6 or 24
hours it turns off:

- **Remote control:** open sessions end now, and no new ones can start.
- **Actions:** nothing new is sent; ones sent but not started are withdrawn; scheduled actions skip their runs.
- **The API:** every key is refused, read only ones too.

Monitoring, alerts and agent reports carry on as normal. A red chip at the top of the dashboard shows it's on, and how
long is left; admins can end it early there. When it ends, each thing goes back to how it was. Starting and ending it
go in Rollcall's log and to your alerts, with who did it.

### API

Other programs (Grafana, a script, another dashboard) can read Rollcall's devices and alerts, and a patching tool can pause and resume devices. Turn on **API** under **Settings → Dashboard and access** and make a key there: it's shown once, kept only as a fingerprint, and listed with what it can do, who made it and when it was last used, with **Remove**. A key is **Read only** or **Read and pause**.

- It's on Rollcall's HTTPS agent port only (1.150): a key sent over plain HTTP could be read on the way, so the API
  refuses it there with 403. Programs don't need a Home Assistant sign-in: `/api/v1/devices`, `/api/v1/devices/{key}` with its `history`, `software` and `vulnerabilities`, and `/api/v1/alerts`, sent with `Authorization: Bearer rc_…`. A device read over SNMP also lists its interfaces' `addresses`.
- 120 requests a minute per key. Answers are built from a fixed list of fields, so passwords, tokens and keys never leave.
- A device can be named by Rollcall's key for it, or its name, host name or address (`SRV01`, `srv01.contoso.local` or `10.0.1.5`).
- **Pausing** (read and pause keys only; nothing else can be changed through the API), e.g. at the start and end of a patching window:
  - `POST /api/v1/devices/{device}/pause` with `{"minutes": 180, "reason": "patching"}`, and `POST /api/v1/devices/{device}/resume`.
  - `POST /api/v1/pause` and `POST /api/v1/resume` for several at once: `{"devices": ["SRV01", "SRV02"], ...}`, `{"group": "Servers", ...}` or `{"all": true, ...}`. The answer lists what was paused or resumed, and any names it didn't find.
  - `{"until_resumed": true}` in place of `minutes`: no time limit, paused until resumed (also through restarts).
  - The time limit is 1 to 1440 minutes (default `maintenance_minutes`). An API pause stays paused through restarts until it's resumed or reaches the time limit; send `"hold": false` to have it resume by itself once the device is back, like the dashboard's Pause.
  - The device shows "Paused by <key name>: <reason>", and the pause is listed under its **Pauses**.
  - A pause with no time limit, of a group or all, or of 5 devices or more, alerts everyone who gets alerts (1.150), so a
    stolen key can't quietly silence monitoring.

  ```
  curl -X POST https://<Home Assistant>:<agent HTTPS port>/api/v1/pause -H "Authorization: Bearer rc_..." \
       -H "Content-Type: application/json" -d '{"devices": ["SRV01", "SRV02"], "minutes": 180, "reason": "patching"}'
  ```
- **Unused keys:** a key not used for 90 days (or never used, and made that long ago) is flagged in the list, with **Remove both…** to take them away together, and on [Home Assistant itself](#home-assistant-itself)'s API keys check.
- During a [lockdown](#lockdown) every key is refused, read only ones too.
- Its Swagger page is at `/api/v1/docs` (served by Rollcall, nothing from the internet), and the OpenAPI description at `/api/v1/openapi.json`.

### The database

**Manage → Database** (admins and editors), or the **Rollcall** tile on the Overview, shows how much room Rollcall takes and whether its database is healthy.

- **Sizes:** the database, Rollcall's whole data folder, and the free space on Home Assistant's disk.
- **What takes the room:** check history, agent readings (for the graphs) and syslog messages, each with its size, how many entries, the oldest, and how long it's kept. History and syslog follow **History (days)** (`history_days`); agent readings are kept for every report for 2 days, hourly for a month and daily for **Agent graphs (days)** (`metrics_days`). Below that, every file and folder in the data folder with its size, biggest first. A `before_import_<date>` folder is what an import replaced, kept in case it was needed; you can delete it once you're happy.
- **Health:** SQLite's integrity check (`quick_check`) runs once a day in the early hours, and on **Check now**. Damage is red, with an alert: restore from a Rollcall export (**Export / import**) or a Home Assistant backup of the add-on. Free space on Home Assistant's disk below 10% is amber, below 5% red with an alert (Home Assistant and Rollcall stop saving history once the disk is full; old Home Assistant backups are the usual culprit).
- **Compact now** (admins only) rewrites the database without the free space that old history leaves behind, which SQLite otherwise keeps for reuse. It needs free space of about twice the database's size, and Rollcall holds its writes while it runs (seconds for most databases, a minute or so for a big one). Nothing is deleted. Usually it isn't needed: the space is reused.

### Export and import

**Manage → Export / import** (Home Assistant admins only, not editors: an export holds private keys) moves everything to another install of the add-on, for example from a local copy to one installed from GitHub.

- **Export** downloads one zip: devices and their checks, tabs, pauses, agent approvals, ignores and thresholds, uploaded icons, each agent's last report, installed software (with its Recent changes) and password-scan findings (where, never the passwords), uptime history, messages (who's included and what was sent), backup windows, the last network scan, the Fire TV pairing key, the HTTPS settings and the Configuration-tab settings. **With a passphrase** (1.140) the whole file is encrypted (a `.rcx` file, AES-256-GCM with a key made from the passphrase by scrypt), and it also holds the enrolment key, device passwords (SNMP, iLO and others) and the key that signs agent updates (so agents go on accepting updates from the install you import it into). Only Rollcall can open it, and only with the passphrase: if the passphrase is lost, so is the export. Anyone with the export and its passphrase could sign an agent update, so keep both as safe as a password. **Without a passphrase** it's an ordinary zip, not encrypted, with the private keys, passwords and enrolment key left out: keep it safe all the same, as it holds device names, addresses and agents' reports. That's why export and import are for Home Assistant admins only (since 1.97.0; before that, editors named in `editors` could use them too). The keys have to be in it: without them, agents wouldn't trust updates or HTTPS from the install you import into. 
- **The enrolment key** (1.140) is in an export only locked with a passphrase, like the private keys, never in its plain files. Imported without it (no passphrase), the new install keeps its own enrolment key: agents already installed carry on (they use their own tokens), but scripts and installers downloaded from the old install can't enrol new devices there, so download them again.
- **Passwords and API keys** in the Configuration tab (the email password, the Microsoft 365 client secret, the AI providers' keys and the Wordfence key) are left out, unless you tick **Include the Configuration tab's passwords and API keys** and choose a passphrase (at least 10 characters). They're then in the export encrypted with it (scrypt, then AES with an HMAC, so a wrong passphrase or a changed file is caught), and never in plain text. The passphrase isn't kept anywhere: without it they can't be got back.
- **Import** on the new install replaces everything there with the export and restarts the add-on. Tick **Also restore the Configuration-tab settings** to bring notifications, thresholds and agent options across too, and enter the passphrase if the export includes passwords and keys. A wrong passphrase stops the import before anything changes. The data it replaced is kept in a `before_import_<date>` folder in the add-on's data folder. Anything an older export doesn't have (a Fire TV key, say) is left as it is on the new install.

Agents keep reporting without being reinstalled, as long as they reach the new install on the same address and port. Stop the old copy once the new one is running, since both can't use port 8100.

**Reset all uptime** (Manage menu) clears the uptime history for every device. It asks you to type a 4-digit code first, so it can't be clicked by accident.

### Hints for errors

Amber and red checks with a well-known error show **💡**: on the Overview next to the alert, and in Details under the check. It explains what the error usually means and what to try.

**Built-in hints** cover common codes and messages: finding or signing in to the domain (`0x8007054B`, `0x8007051F`, `0x800706BA`, wrong or expired passwords, locked or disabled accounts, access denied), Group Policy failures, LAPS (no password in AD, overdue rotation), the clock and the PDC emulator, Windows Update and WSUS (`0x80244022`, `0x8024401C`, `0x80073712`, `0x800F081F` and others), certificates, DFS Replication (4012, 2213) and backups (VSS). They're part of Rollcall: free, and nothing leaves your network.

**Hints from AI** are optional and **off by default**. An admin turns them on under **Manage → Settings → AI hints**, chooses who answers, and enters their own API key for it:

| Provider (`ai_provider`) | Key from | Default model |
|---|---|---|
| Claude (`anthropic`) | console.anthropic.com | `claude-haiku-5-5` |
| ChatGPT (`openai`) | platform.openai.com | `gpt-5.4-mini` |
| Gemini (`gemini`) | aistudio.google.com | `gemini-3.5-flash-lite` |

Then **💡** also offers **Ask Claude** (or ChatGPT, or Gemini) for any amber or red check, including errors the built-in table doesn't know. **Test the saved key and model** sends one tiny question to check they work; model names change over time, so if a default stops working, enter the provider's current small model.

- **On request only.** Nothing is sent until someone who can make changes clicks **Ask**. The answer is marked as a suggestion from that provider and model: advice only. It can't change anything.
- **What's sent:** the check's name, what it looks at (e.g. *a reading from a Starlink satellite dish: Obstructed, the share of the time something blocked the dish's view of the satellites, in %*), the limit you set if it has one, whether it's amber or red, its error text, the related check's state for a reading (e.g. the Starlink check's), the kind of device (e.g. *Microsoft Windows 11 Pro (workstation)*), whether it's on a domain, and how long ago its agent reported. **What's sent?** shows exactly that before you ask, and each answer keeps a copy.
- **Names and addresses are replaced first:** every device name Rollcall knows, the domain's names, signed-in users, `DOMAIN\account` names, email addresses, IPv4 and IPv6 addresses, host names, UNC paths, SIDs, MAC addresses and user profile folders become stand-ins such as `PC01`, `CONTOSO\user1` and `192.0.2.1`. Windows' own names (`NT AUTHORITY\SYSTEM`, `C:\Windows\...`) and error codes are kept, since they're what the answer depends on.
- **Never sent:** security events, domain security (privileged groups and accounts), agent file changes, known vulnerabilities and anything from password scanning. Those checks don't offer **Ask** at all.
- **Cost:** a small, fast model answers in a few sentences, a fraction of a penny each, on your account with that provider. The same error is only asked about once per provider (answers are kept for 30 days in `claude_hints.json`), and **AI hints per day** (`claude_hints_per_day`, 30) caps the rest.
- **The keys** are stored with the add-on's settings like the email password: never shown again, left out of exports, and each only ever sent to its own provider's API (Gemini's in a header, not the address).

### Add-on security

Rollcall runs with the least access it needs, which gives it Home Assistant's top security rating of 8:

- **No extra privileges.** Ping uses unprivileged ICMP sockets, which Docker allows by default, so the add-on doesn't need `NET_RAW`. If a system doesn't allow them, Rollcall says so in its log and on the dashboard, and checks whether each host is up over TCP instead: a host counts as up if any common port (or one of its check ports) answers, even by refusing the connection.
- **AppArmor profile** (`apparmor.txt`): no mounting, no tracing other processes, and no capabilities beyond ordinary file ownership.
- **Ingress:** the dashboard is only reachable through Home Assistant, with Home Assistant's login.
- **Supervisor API** with the default (lowest) role, to read the add-on's own details, restart it after an import, update its own options (from **Manage → Settings**), and read what [Home Assistant itself](#home-assistant-itself) reports (Supervisor health, backups and add-ons). It never changes anything there.
- **Repeated bad logins** (1.149): 10 or more wrong agent tokens, enrolment keys or API keys from one address within 10 minutes is an alert, on Home Assistant itself's **Logins to Rollcall** check, and the address is refused (API reads included) for the time in **Settings → Dashboard and access → API → Refuse an address after repeated bad logins**: off, 15 minutes, 1 hour (the default) or 24 hours. **Settings → Dashboard and access**, under the API, lists refused addresses with **Let it in again**. An approved agent behind that address (an office's shared address, say) still gets in with its own token. Spread over many addresses (300 or more in 10 minutes in all), it's alerted as one, with nothing to refuse; Rollcall tracks at most 5,000 addresses at once, dropping the oldest quiet ones first and never one it's refusing. The count is kept in memory, so a restart starts it afresh.
- **Home Assistant API:** reading states, devices and users, sending notifications, and pressing a linked device's buttons or switches when an admin asks.

---

## Reference

### Options

Set these under **Manage → Settings** on the dashboard, or in the add-on's **Configuration** tab. Either way they apply without a restart.

| Option | Default | What it does |
|---|---|---|
| **Checking** | | |
| `interval` | 300 | **Check interval (seconds)** (How often). How often each device and service is checked, from 30 to 3600 seconds. |
| `retry_interval` | 300 | **Re-check after a miss (seconds)** (How often). How soon something that didn't answer is checked again before it goes red. Lower it (e.g. 60) to find out sooner. |
| `ping_count` | 3 | **Ping packets per check** (How often). How many pings to send each check. Any reply counts as up. |
| `ping_timeout` | 2 | **Ping timeout (seconds)** (How often). How long to wait for each ping reply. |
| `service_timeout` | 5 | **Service check timeout (seconds)** (How often). How long to wait for a port, web page, SIP or certificate check to answer. |
| `service_concurrency` | 64 | **Service checks at once** (How often). How many port, web page, SIP and other service checks can run at the same time, across all devices (8 to 512). The rest wait their turn, so many devices due together don't open hundreds of connections at once. |
| `history_days` | 7 | **Keep history for (days)** (History and graphs). How long check results and syslog messages are kept, from 1 to 90 days. |
| `metrics_days` | 365 | **Keep graphs for (days)** (History and graphs). How long disk, network, CPU and memory history from agents is kept for graphs, from 7 to 1825 days (5 years). After two days it's kept as hourly figures, and after a month as daily ones. |
| `maintenance_minutes` | 30 | **Default pause length (minutes)** (Maintenance). The time limit offered when you pause a device for a reboot or maintenance. |
| `offline` | off | **Offline (no internet)** (Internet access). For a network without the internet. Rollcall downloads nothing (vulnerability lists, the winget catalogue, Jellyfin's latest version) and stops warning that it can't; it uses data imported under Manage, Offline data instead, and says how old it is. |
| **Alerts** | | |
| `notify_services` | `[]` | **Phone or other notifications** (Phone and Home Assistant). Home Assistant notify services to alert, without the "notify." part, e.g. mobile_app_my_phone. |
| `persistent_notification` | on | **Home Assistant bell notification** (Phone and Home Assistant). Show a notification in Home Assistant's sidebar while something is down. |
| `notify_recovery` | on | **Notify when things come back** (Phone and Home Assistant). Also send a notification when something that was down is working again. |
| `escalate_minutes` | 0 | **Escalate after (minutes)** (Phone and Home Assistant). A red alert nobody has acknowledged (from the phone notification's Acknowledge button, or on the dashboard) is sent to the people below after this long. 0: never. |
| `escalate_services` | `[]` | **Escalate to** (Phone and Home Assistant). Home Assistant notify services for the second person, without the "notify." part, e.g. mobile_app_second_phone. |
| `notification_url` |  | **Notification link** (Phone and Home Assistant). Where tapping a notification goes. Leave blank to open the Rollcall dashboard. |
| `voice_targets` | `[]` | **Speakers** (Voice announcements). What to announce on: an Alexa (notify.alexa_media_kitchen, from the Alexa Media Player integration), a media player (media_player.lounge_speaker, spoken with the text-to-speech below) or a Home Assistant Voice device (assist_satellite.office). Only devices with "Announce on speakers" ticked are announced, and only when they go down or a check goes red. |
| `voice_tts` |  | **Text-to-speech for media players** (Voice announcements). The text-to-speech entity media players speak with, e.g. tts.google_translate_en_com or tts.piper. Not needed for Alexa or Home Assistant Voice. |
| `voice_from` | 07:00 | **Announce from** (Voice announcements). HH:MM: no announcements before this (phone and email alerts carry on). Blank, with "until" blank, is any time. |
| `voice_to` | 22:00 | **Announce until** (Voice announcements). HH:MM: no announcements after this, e.g. 22:00. A window past midnight works too (22:00 to 07:00). |
| `voice_recovery` | off | **Announce when things come back** (Voice announcements). Also say when a device or check that was announced as down is working again. |
| `email_send` | off | **Send email with** (Email). "smtp": any mail server, such as an internal relay (e.g. an Exchange receive connector that allows Home Assistant's address) or one that needs a user name and password. "microsoft365": Microsoft 365 through Microsoft Graph, with an app registration. "off": no email. |
| `email_to` | `[]` | **Send email to** (Email). Addresses that get email alerts and the daily summary. |
| `email_from` |  | **Send email from** (Email). The sender address. For Microsoft 365, the mailbox the app sends as. |
| `email_red` | on | **Red alerts** (Email). Problems as they happen: a device down, a check gone red, a failed backup. |
| `email_recovery` | on | **When things come back** (Email). When something that was red is working again. |
| `email_warnings` | off | **Amber warnings and events** (Email). As they happen: late backups, log and security events, threats Defender removed. Untick to get them in the daily summary instead. |
| `email_digest` | on | **Daily summary** (Email). Once a day: everything that's amber or red, plus warnings and events not already emailed. |
| `email_digest_time` | 08:00 | **Daily summary at** (Email). HH:MM in Home Assistant's time zone, e.g. 08:00. |
| `email_about_devices` | on | **Devices not responding** (Email). A device that stops replying, and when it's back. |
| `email_about_services` | on | **Service checks** (Email). Ports, websites, certificates, SIP and Home Assistant sensors. |
| `email_about_network` | on | **SNMP and syslog** (Email). Firewalls, VPNs, switches, iDRACs and syslog alerts. |
| `email_about_agents` | on | **Agent checks and log events** (Email). Disks, services, Windows updates and the other agent checks, Windows or Linux log events, and new agents waiting for approval. |
| `email_about_backups` | on | **Backups** (Email). Backup jobs that failed, were missed or are overdue. |
| `email_about_security` | on | **Security** (Email). Security events, Defender, passwords found in files, privileged group changes and agent file changes. |
| `email_about_updates` | on | **Updates** (Email). A new app version, or an agent update rollout that stopped. |
| `smtp_host` |  | **SMTP server** (Email). The mail server's name or address, e.g. mail.example.local. |
| `smtp_port` | 25 | **SMTP port** (Email). Usually 25 for an internal relay, 587 with STARTTLS, or 465 with SSL. |
| `smtp_security` | starttls | **SMTP security** (Email). "starttls" (port 587, or 25 if the relay offers it), "ssl" (port 465), or "none" for a relay on your own network that doesn't offer encryption. |
| `smtp_check_certificate` | on | **Check the server's certificate** (Email). Turn off for an internal mail server whose certificate Home Assistant doesn't trust, such as Exchange's own self-signed one. The connection is still encrypted. |
| `smtp_username` |  | **SMTP user name** (Email). Leave blank for a relay that doesn't need signing in. |
| `smtp_password` |  | **SMTP password** (Email). Only needed with a user name. Stored with the add-on's settings and never shown again. |
| `m365_tenant_id` |  | **Microsoft 365 tenant ID** (Email). Your directory (tenant) ID, from Microsoft Entra ID. |
| `m365_client_id` |  | **Microsoft 365 application (client) ID** (Email). From the app registration that has the Mail.Send application permission (with admin consent). |
| `m365_client_secret` |  | **Microsoft 365 client secret** (Email). The app registration's client secret. Stored with the add-on's settings and never shown again. |
| **Agents** | | |
| `agent_auto_add` | on | **Add approved servers automatically** (Joining and reporting). When you approve an agent, add its device to the dashboard straight away. |
| `agent_stale_minutes` | 15 | **Agent not reporting after (minutes)** (Joining and reporting). An agent goes red when it hasn't reported for this long. |
| `agent_slow_seconds` | 120 | **Slow agent run (seconds)** (Joining and reporting). An agent goes amber when one run takes longer than this. 0 turns it off. |
| `agent_service` | off | **Agent service (Windows, Linux and macOS)** (Agent service and relays). Which Windows, Linux and macOS devices' agents also run the agent service, which keeps a connection open to Rollcall. Rollcall then knows within a minute or two when a device has gone, even one that doesn't answer ping, shows a restart the computer announced as Restarting rather than down, and Check now runs the agent's checks straight away. The checks still run every 5 minutes as before. The service comes from inside the agent itself (built on Windows, a systemd unit or launchd job running the same script on Linux and macOS), so nothing is downloaded. Linux devices count as servers, Macs as workstations. Each device can be turned on or off in its details (Agent tab). |
| `wg_endpoint` |  | **WireGuard's address from the internet** (Remote PCs over WireGuard). Where remote PCs reach your WireGuard server (Home Assistant's add-on or your own, e.g. on a firewall), e.g. home.example.com:51820. |
| `wg_server_public_key` |  | **WireGuard server's public key** (Remote PCs over WireGuard). The server's public key (for the add-on: from its log or /ssl/wireguard). Rollcall never needs its private key. |
| `wg_subnet` |  | **Tunnel network** (Remote PCs over WireGuard). The network the WireGuard server hands out, e.g. 10.10.10.0/24 (for the add-on: as in its server.addresses). |
| `wg_rollcall_addr` |  | **Rollcall's address through the tunnel** (Remote PCs over WireGuard). Where remote agents report to. WireGuard on Home Assistant: its address in the tunnel, e.g. 10.10.10.1. WireGuard elsewhere (a firewall, say): Home Assistant's address on your network, e.g. 192.168.1.20, and let the tunnel reach it. |
| `agent_ssl` | off | **Use your own certificate on the agent port** (Agent port). Serve the agent port over HTTPS with your own certificate from Home Assistant's /ssl folder, instead of Rollcall's own HTTPS (Manage → Agents). |
| `agent_certfile` | fullchain.pem | **Agent HTTPS certificate** (Agent port). The certificate file in Home Assistant's /ssl folder. |
| `agent_keyfile` | privkey.pem | **Agent HTTPS private key** (Agent port). The certificate's private key file in Home Assistant's /ssl folder. |
| `agent_disk_warn` | 15 | **Disk space warning (% free)** (Disks, memory and CPU). Disks go amber at or below this much free space. Each disk can have its own limits in the device's details. |
| `agent_disk_crit` | 5 | **Disk space alert (% free)** (Disks, memory and CPU). Disks go red at or below this much free space. |
| `agent_memory_warn` | 90 | **Memory warning (% used)** (Disks, memory and CPU). The Resources check goes amber at or above this much memory in use. Each device can have its own limits in its details. 0 turns it off. |
| `agent_memory_crit` | 95 | **Memory alert (% used)** (Disks, memory and CPU). The Resources check goes red, and alerts, at or above this much memory in use (two reports in a row). 0 turns it off. |
| `agent_cpu_warn` | 90 | **CPU warning (% busy)** (Disks, memory and CPU). The Resources check goes amber when the CPU is at or above this in several reports in a row (below). Amber only: busy isn't broken. 0 turns it off. |
| `agent_cpu_reports` | 3 | **CPU warning after (reports in a row)** (Disks, memory and CPU). How many reports in a row the CPU must be that busy. Agents report every 5 minutes, and each reading is a moment, so one spike doesn't count. |
| `agent_watch_services` | `[]` | **Extra services to watch** (Services). Windows or Linux services to watch on every server, as well as the ones Rollcall picks automatically. Tick them from the services the agents have reported, or type a service's name. To watch one on a single server, use its details (Services, All services). |
| `agent_ignore` | `[]` | **Ignore everywhere** (Services). Things to ignore on every server, e.g. a service, event or disk. Most ignores are easier to add with the Ignore buttons in the dashboard. |
| `agent_sql_backup_hours` | 36 | **SQL Server backup age (hours)** (Updates and server roles). A database goes amber when it has had no full or differential backup for this long. |
| `agent_exchange_queue_warn` | 250 | **Exchange queue warning (messages)** (Updates and server roles). The Exchange check goes amber when this many messages are waiting to be delivered. |
| `agent_time_warn_seconds` | 60 | **Clock out by (amber, seconds)** (Updates and server roles). A domain device's Time check goes amber when its clock is this far from its domain controller's. |
| `agent_time_crit_seconds` | 240 | **Clock out by (red, seconds)** (Updates and server roles). The Time check goes red at this. Kerberos sign-ins fail at 300 seconds (5 minutes). |
| `agent_patch_days` | 60 | **Windows updates overdue (days)** (Updates and server roles). The Updates check goes amber when nothing has been installed for this long. 0 turns it off. |
| `action1_region` | off | **Action1 region** (Action1). "off", or the region your Action1 account is in: "na" North America (app.action1.com), "na2" North America 2, "eu" Europe, "uk" United Kingdom, "au" Australia. Rollcall reads your endpoints every 30 minutes and never changes anything in Action1. Needs internet access. |
| `action1_client_id` |  | **Action1 API client ID** (Action1). From Action1: Configuration, API Credentials, Add API Credentials (a read-only role is enough). |
| `action1_client_secret` |  | **Action1 API client secret** (Action1). The secret shown once when the API credentials are made. Stored with the add-on's settings and never shown again. |
| `action1_org` |  | **Action1 organization ID (optional)** (Action1). Blank for every organization the key can see; or one organization's ID, from the address bar in Action1 (org=...). |
| `agent_event_alerts` | on | **Alert on System log events** (Event and security logs). Alert when one of the watched System log events below appears (unexpected shutdowns, crashes, disk errors and so on). |
| `agent_event_watch` | Kernel-Power:41, EventLog:6008, BugCheck:1001, disk:7, disk:51, disk:153, Ntfs:55, Ntfs:98 | **Watched System log events** (Event and security logs). System log events that alert, written as "Source:ID" or just an ID, e.g. Kernel-Power:41. |
| `agent_event_logs` | `[]` | **Other event logs to bring in** (Event and security logs). Other Windows event logs the agents read, e.g. AppLocker, shown on each device's Events tab, with an alert for any event IDs you choose. Tick them in Rollcall's Settings, from the logs your computers have; written out, one per line: "Log name\|problems, all or ids\|IDs\|IDs that alert". |
| `agent_security_alerts` | on | **Alert on Security log events** (Event and security logs). Alert when one of the watched Security log events below appears (lockouts, new accounts, group changes, cleared logs). |
| `agent_security_alert_ids` | 4740, 4720, 4726, 4728, 4732, 4756, 1102, 4719 | **Watched Security log event IDs** (Event and security logs). Security log event IDs that alert, e.g. 4740 for an account lockout. |
| `agent_failed_logons` | 20 | **Failed logons that count as an attack** (Event and security logs). This many failed logons in one agent report turns the Security check red. With the agent service on, this many in 5 minutes also starts the agent's run straight away. |
| `agent_laps_overdue_days` | 3 | **LAPS overdue (days)** (LAPS, BitLocker and key ages). The LAPS check goes red once a password rotation is this many days overdue. |
| `agent_krbtgt_days` | 180 | **KRBTGT password age (days)** (LAPS, BitLocker and key ages). Domain security goes amber once the KRBTGT password is older than this. Checked on the domain controller holding the PDC emulator role. |
| `agent_gpo_alert` | on | **Alert on Group Policy changes** (LAPS, BitLocker and key ages). A domain controller's Group Policy changes check goes amber for 24 hours when a GPO is created, edited, deleted or linked, until it's acknowledged. Off: the changes are still listed, without the amber. Needs Audit Directory Service Changes (Success) on the domain controllers. |
| `agent_priv_alert` | red | **Additions to privileged groups** (LAPS, BitLocker and key ages). Someone added to Domain Admins, Enterprise Admins, Schema Admins, a computer's Administrators group (sudo or root on Linux) or another privileged group: "red" alerts on servers (amber on workstations), "amber" only goes amber, "off" lists them without alerting. Until acknowledged, for 24 hours. |
| `agent_sso_key_days` | 30 | **Seamless SSO key age (days)** (LAPS, BitLocker and key ages). Domain security goes amber once the Entra Seamless SSO key (the AZUREADSSOACC computer account) hasn't been rolled over for this long. Microsoft recommends at least every 30 days. Only where Seamless SSO is set up. |
| `agent_machine_key_days` | 180 | **ASP.NET machine key age (days)** (LAPS, BitLocker and key ages). On IIS servers, a site with a fixed ASP.NET machine key goes amber once the file holding it hasn't changed for this long. 0 turns the age check off; a fixed key is still reported. |
| `agent_bitlocker_require` | workstations | **Require BitLocker on** (LAPS, BitLocker and key ages). Which physical devices with a TPM must use BitLocker. "workstations" means Windows 10 and 11. Devices that already use BitLocker are always checked, virtual machines included; virtual machines that don't are never expected to. |
| `agent_sfc` | off | **System file check (Windows)** (System file check (Windows)). Which Windows devices' agents run a weekly read-only system file check (sfc /verifyonly), which never repairs anything. It takes 10 to 30 minutes of CPU and disk, in the background. Each device can be turned on or off, or run now, in its details, where Repair appears if it finds a problem. |
| `agent_sfc_day` | sunday | **System file check day** (System file check (Windows)). The day of the week the system file check runs, in Rollcall's time (with agents before 1.0.74, each device's own). |
| `agent_sfc_hour` | 3 | **System file check hour** (System file check (Windows)). The hour it starts (0 to 23), in Rollcall's time. VMs on the same Hyper-V host, and the host itself, take turns: one at a time, each starting as soon as the last one has finished, so they don't all load the host's disks at once. A device that's off then runs it when it's next on. |
| `agent_sfc_spread` | 120 | **System file check spread (minutes)** (System file check (Windows)). Devices that aren't VMs on a Hyper-V host Rollcall sees start at the hour plus their own steady offset within this many minutes, so they don't all start together either (0: all at the hour). Needs Windows agent 1.0.74 or later; older agents start at the hour. |
| `agent_sfc_dism` | off | **Also check the component store (DISM)** (System file check (Windows)). After the system file check, run DISM /ScanHealth (also read only), which checks the store Windows repairs system files from. Takes a few more minutes. |
| `agent_sfc_ignore` | LServer_PKConfig.xml, tls_branding_config.xml | **System files that don't count** (System file check (Windows)). One file name per line. If the system file check flags one of these, it's still listed, marked ignored, but doesn't turn the device amber or offer Repair. * stands for any part of a name. For files Windows flags that never repair, such as LServer_PKConfig.xml and tls_branding_config.xml on Windows Server. A file can also be ignored on just one device from its details. |
| `agent_weak_tls` | warn | **Old TLS and weak ciphers (agents)** (Old TLS and weak ciphers). What Windows and Linux agents do about old protocols and weak algorithms the computer still allows: SSL 3, TLS 1.0 and 1.1, RC4, 3DES, DES, NULL, EXPORT and anonymous cipher suites (Windows), and weak SSH ciphers, MACs and key exchanges, or OpenSSL set to allow TLS below 1.2 (Linux). warn: a Weak TLS check that goes amber, saying what to turn off; show: the same check, never amber; off: not checked. Windows Server 2019 and older still have TLS 1.0 and 1.1 on by default, so expect those to show. |
| `agent_secret_scan` |  | **Scan for passwords left in files** (Passwords left in files). Which devices' agents look for passwords saved in plain text (scripts, notes, setup files). Only where each one is reaches Rollcall, never the password. Each device can be turned on or off in its details. |
| `secret_ignore_folders` |  | **Folders whose password findings don't count** (Passwords left in files). One per line. Anything the password scan finds in these folders, and the folders below them, is listed but never alerts, on every device (for example a folder of daily log files). * stands for any part of a folder's name, and a line starting *\ can be at any depth: "*\Logs" is every folder called Logs. A single folder can also be ignored on one device with Ignore folder in its details. |
| `messages` | off | **Messages to users' screens** (Messages to users' screens). Lets admins send a short message to the screens of agent devices they include (Manage → Messages). Off by default. |
| `compromise_check` | on | **Compromise check** (Compromise check). Windows agents list the ways an intruder stays in (services, scheduled tasks, Run keys, startup folders, WMI subscriptions, debugger entries) and the protections one switches off; anything new since each device's normal is listed until marked Expected. Read only. |
| `threatfox_api_key` |  | **abuse.ch Auth-Key (ThreatFox)** (Compromise check). Optional. The compromise check matches devices' connections and firewall logs with abuse.ch's Feodo Tracker list of botnet controllers (free, no key). With a free abuse.ch Auth-Key, ThreatFox's addresses from the last week are added. Stored with the add-on's settings and never shown again. |
| `agent_actions` | off | **Actions from Rollcall** (Actions from Rollcall). Lets admins ask a Windows agent device to do one of a fixed list of things from its page: check for or install updates, restart, update Chrome or Edge, update Defender or run a quick scan. Each is signed and for that one device only. Off by default. |
| `remote_control` | off | **Remote control** (Actions from Rollcall). Lets admins open a command line, or see the screen and use the mouse and keyboard, on a Windows, Linux or Mac agent device from its page, through the agent's own connection to Rollcall (nothing is opened on the device's network), only when that connection is over Rollcall's HTTPS. For the screen, whoever is signed in is told when it starts and sees a banner while it's on; a command line isn't shown to them. Each session is signed for that one device, and who connected, when and for how long is kept. Off by default. |
| **Vulnerabilities and software** | | |
| `vuln_checks` | on | **Vulnerability alerts** (Vulnerability alerts). Check Windows builds and Linux packages against public lists of known vulnerabilities (CVEs), downloaded daily: Microsoft's security updates, OSV.dev for Linux, and CISA's list of exploited vulnerabilities. Amber when one scores at or above the level below; red when one is known to be exploited. |
| `vuln_min_score` | 9 | **Vulnerability score to alert on (CVSS)** (Vulnerability alerts). Vulnerabilities scoring this much or more out of 10 go amber. 9 means "critical"; 7 includes "high" too. Known-exploited ones always count. |
| `vuln_linux_source` | local | **Linux vulnerability data** (Vulnerability alerts). "local": download each distro's data from OSV.dev daily and match it here, so nothing about your devices is sent anywhere (larger downloads). "online": send OSV.dev one combined list of package names and versions and let it match (small downloads; no device names or addresses). "off": don't check Linux. |
| `vuln_skip_os` | `[]` | **End-of-life operating systems (no vulnerability alerts)** (End-of-life systems). Devices running these operating systems are kept on purpose though out of support (e.g. Windows 10 without ESU): the operating system's own vulnerabilities are still listed in the device's Vulnerabilities tab, but never alert, known-exploited ones included. In Rollcall's Settings, tick the releases your agents report; others go one per line, matched as whole words against the OS the agent reports ("Ubuntu 20.04" matches "Ubuntu 20.04.6 LTS", "Windows 10" doesn't match Windows 11). LTSC, LTSB and IoT editions are supported for longer, so they're only taken in when named: "Windows 10" leaves Windows 10 LTSC alone. A single device can be excluded from its Vulnerabilities tab too. |
| `vuln_skip_os_programs` | `[]` | **End-of-life systems: their programs too** (End-of-life systems). Releases from the list above whose programs don't alert either (browsers, archivers and the like), for when they can't be updated on an old system. Ticks as above, or one per line, matched the same way. Without this, only the operating system's own vulnerabilities are quietened; other programs and WordPress keep alerting. A single program can also be quietened on one device from its Vulnerabilities tab. |
| `software_updates` | on | **Highlight newer software versions** (Other programs). Mark installed programs that have a newer version. Windows uses the winget catalogue, downloaded once a day; Linux uses the package manager. Never alerts. |
| `vuln_third_party` | on | **Vulnerabilities in other programs** (Other programs). Also check common programs the agents find installed (browsers, 7-Zip, Notepad++, Adobe Reader, VLC, PuTTY, remote-access tools and more; Rollcall keeps the list) against the US National Vulnerability Database, which Microsoft's and the Linux distros' data don't cover. Only the names of the products in use are sent to the NVD, never device names or versions. |
| `vuln_software_extra` | `[]` | **More programs to check for vulnerabilities** (Other programs). Programs not on Rollcall's own list, one per line as: program name = vendor:product, where vendor:product is the product's name in the National Vulnerability Database (its CPE), e.g. "Openfire = igniterealtime:openfire". The program name is matched as whole words at the start of the name Windows shows. |
| `app_updates` | off | **Update apps from Rollcall** (Other programs). An Update button for out-of-date apps on the list below: the agent fetches the newest installer named in Microsoft's winget catalogue, checks its SHA-256 and installs it silently. Needs Actions from Rollcall on. Admins only. |
| `app_update_allow` | `[]` | **Apps that may be updated** (Other programs). Tick the apps found on your devices that the winget catalogue knows, or add winget IDs (e.g. VideoLAN.VLC). Empty: VLC, 7-Zip, Notepad++, Firefox, Zoom, Adobe Reader, Java, WinSCP, PuTTY, WinRAR and the Visual C++ runtimes (x64 and x86). |
| `wordpress_checks` | on | **WordPress sites** (WordPress). On servers whose agent finds WordPress sites (Windows with IIS, or Linux with Apache or nginx), show each site's WordPress, plugin and theme versions on a WordPress tab, and go amber when updates are waiting or a plugin has been closed on wordpress.org. Read from the site's files only: wp-config.php and the database are never opened. Only plugin and theme names are sent to wordpress.org, never site names or addresses. |
| `wordfence_api_key` |  | **Wordfence API key (WordPress vulnerabilities)** (WordPress). Optional. With a free key from wordfence.com (Wordfence Intelligence), the plugins, themes and WordPress versions your sites run are checked against Wordfence's list of known vulnerabilities, downloaded daily; findings show in each server's Vulnerabilities tab. Stored with the add-on's settings and never shown again. |
| **Device limits** | | |
| `cert_warn_days` | 30 | **Certificate warning (days before expiry)** (Certificates). Certificate checks go amber this many days before the certificate expires. |
| `cert_crit_days` | 7 | **Certificate alert (days before expiry)** (Certificates). Certificate checks go red, with a notification, this many days before expiry or once expired. |
| `cert_weak_tls` | on | **Flag old TLS and weak ciphers** (Certificates). Certificate checks also go amber when the service still accepts SSL 3, TLS 1.0 or 1.1, or RC4, 3DES, DES, NULL, EXPORT or anonymous cipher suites, and say which, so you know what to turn off. Asked once a day per service, with a few short connections that never complete a handshake. |
| `ups_runtime_warn_minutes` | 15 | **UPS runtime warning (minutes)** (UPS). A UPS goes amber when its battery would last less than this. 0 turns it off. Each UPS can have its own limits in its details. |
| `ups_runtime_crit_minutes` | 5 | **UPS runtime alert (minutes)** (UPS). A UPS goes red when its battery would last less than this. 0 turns it off. |
| `ups_load_warn` | 80 | **UPS load warning (%)** (UPS). A UPS goes amber at this load or more. 95% or more is always red. |
| `printer_supply_warn` | 10 | **Printer supplies warning (%)** (Printers). A printer goes amber when a toner, ink or other supply is at or below this level. |
| **AI hints** | | |
| `claude_hints` | off | **Hints from AI** (Hints from AI). Adds an Ask button to amber and red checks, for a few sentences from the AI you choose below on what the error usually means. Off by default. Only the check and its error are sent, with computer, account and domain names and addresses replaced; security events, account lists and password-scan results are never sent. Uses your own API key, so you pay for what's asked (a fraction of a penny each). |
| `ai_provider` | anthropic | **AI provider** (Hints from AI). Who writes the hints: anthropic (Claude), openai (ChatGPT) or gemini (Google). Each uses its own API key and model below. |
| `claude_hints_per_day` | 30 | **AI hints per day** (Hints from AI). At most this many questions to the AI a day. The same error is only asked about once (answers are kept for 30 days). |
| `claude_model` | claude-haiku-5-5 | **Claude model** (Hints from AI). The Claude model that writes the hints. A small, fast one keeps each hint cheap. |
| `claude_api_key` |  | **Anthropic API key** (Hints from AI). For Claude, from console.anthropic.com. Stored with the add-on's settings, never shown again, and only ever sent to Anthropic's API. |
| `openai_model` | gpt-5.4-mini | **OpenAI model** (Hints from AI). The OpenAI model that writes the hints. A small, fast one keeps each hint cheap. |
| `openai_api_key` |  | **OpenAI API key** (Hints from AI). For ChatGPT, from platform.openai.com. Stored with the add-on's settings, never shown again, and only ever sent to OpenAI's API. |
| `gemini_model` | gemini-3.5-flash-lite | **Gemini model** (Hints from AI). The Gemini model that writes the hints. A small, fast one keeps each hint cheap. |
| `gemini_api_key` |  | **Gemini API key** (Hints from AI). For Gemini, from aistudio.google.com. Stored with the add-on's settings, never shown again, and only ever sent to Google's Gemini API. |
| **Dashboard and access** | | |
| `overview_cards` | disks, backups, certs, signins | **Overview cards** (Overview: Keep an eye on). The Keep an eye on cards on the Overview, for everyone: disks, backups, outages, restarts, replication, agents, signins, vulns, email, firewall, defender, certs, software, patches, support, power, printers, dhcp, vpn. Tick them in Rollcall's Settings. Anyone can still hide a card for themselves with its ×, and a card with nothing to show stays hidden. |
| `name_line` | auto | **Line under each name** (Display). What the dashboard shows under each device's name, unless the device has its own choice. "auto" shows the make and model, or else the operating system. |
| `ip_ranges` | `[]` | **Named IP ranges** (Display). Names for parts of your network, shown next to each device's address, e.g. Servers=10.0.1.0/24 or IoT=192.168.20.10-200. A range can be a subnet, a span (10.0.1.10-50) or end in a wildcard (10.0.1.*); separate several with commas. Where ranges overlap, the smallest one wins. |
| `rdp_links` | on | **Remote Desktop buttons** (Display). A Remote Desktop button on Windows devices that have it turned on. It downloads a small .rdp file with only the device's name in it: no user name, no password. |
| `multiboot_offer` | on | **Offer "Same PC as another device?"** (Display). On: devices' pages offer combining them with another device, for a PC that starts more than one operating system. Turning it on again also brings it back on devices where Not needed here was pressed. |
| `rdp_gateway` |  | **Remote Desktop Gateway** (Display). Your RD Gateway's name, e.g. rdgw.example.local, added to the .rdp file so connections go through it. Leave empty to connect directly. |
| `log_level` | info | **Log level** (Rollcall's own log and troubleshooting). How much the add-on writes to its Log tab. "info" is right for everyday use; "debug" helps when troubleshooting. |
| `admin_only_changes` | on | **Only admins can make changes** (Who can make changes). Only Home Assistant administrators (and the people listed under Editors) can add, change, pause or delete things. Everyone else can look. |
| `editors` | `[]` | **Editors** (Who can make changes). Home Assistant usernames of people who aren't administrators but may make changes. |
| `api_enabled` | off | **API** (API). Turns on the API on Rollcall's HTTPS agent port (not plain HTTP), at /api/v1 (its page: /api/v1/docs). Each program needs a key from API keys below: read only, or read and pause. Off: every API request is refused. |
| `bad_login_block` | 1 hour | **Refuse an address after repeated bad logins** (API). When one address sends 10 or more wrong agent tokens, enrolment keys or API keys in 10 minutes, Rollcall alerts (on the Home Assistant device's Logins to Rollcall check) and refuses everything from that address for this long, the API included. An approved agent behind that address (an office's shared address, say) still gets in with its own token. Off: it still alerts, but refuses nothing. |
| **Other** | | |
| `ingress_only` | on | **Dashboard only through Home Assistant**. Only Home Assistant (its sidebar and ingress) can open Rollcall's dashboard, not other add-ons or containers on Home Assistant's internal network. Turn off only if the dashboard stops opening after an update, and say so on GitHub. |
| `hosts` | `[]` | **Import devices**. Optional bulk import of devices; see [Adding and editing devices](#adding-and-editing-devices) |

### Ports

| Port | Used for | Change it under |
|---|---|---|
| TCP 8100 | Agent reports | Configuration → Network |
| TCP 8101 | Agent reports over HTTPS (Rollcall's own certificate) | Configuration → Network |
| UDP 514 | Syslog | Configuration → Network |

The dashboard itself uses Home Assistant's ingress, with no port of its own.

### What it creates in Home Assistant

**Device sensors:** `sensor.ping_monitor_<name>`, with state `green` / `amber` / `degraded` / `red` / `maintenance`, and attributes `ip`, `ip_range`, `host`, `upstream_device`, `unreachable`, `uptime_24h`, `latency_ms`, `consecutive_failures`, `last_check`, `last_change`, `maintenance_until`, `services` (each check's status), `off_schedule` and `schedule`.

**Check sensors:** `sensor.ping_monitor_<name>_<check>` (e.g. `sensor.ping_monitor_sql01_sql`), with state `green` / `amber` / `red` / `unknown`, and attributes `target`, `detail` (e.g. `HTTP 503`, `connection refused`), `uptime_24h`, `latency_ms`, `last_check` and `last_change`.

**Agent sensors:** each agent check as `sensor.ping_monitor_<name>_agent_<check>` (e.g. `sensor.ping_monitor_dc01_agent_disk`), plus graphable numbers: `sensor.ping_monitor_<name>_cpu`, `_memory` and `_disk_<letter>_free` (Linux: `_disk_root_free`, `_disk_srv_photos_free`; all %).

All sensors are refreshed every 60 seconds, so they come back within a minute of a Home Assistant restart. They're pushed through the API, so they can't be renamed or given an area in the UI.

**Events:** `ping_monitor_status_changed` on every device status change (`name`, `host`, `ip`, `old_status`, `new_status`, `entity_id`, `unreachable`, `upstream`), and `ping_monitor_service_changed` on every check change (adds `service`, `target`, `detail`, `host_entity_id`). For example:

```yaml
automation:
  - alias: Server down - flash office light
    trigger:
      - platform: event
        event_type: ping_monitor_status_changed
        event_data:
          new_status: red
    action:
      - service: light.turn_on
        target: { entity_id: light.office }
        data: { color_name: red, flash: long }
```

**Dashboard card (optional).** The add-on's own page is the main dashboard, but this Markdown card lists the devices on any Home Assistant dashboard:

```yaml
type: markdown
title: Devices
content: >
  | | Name | IP | Uptime 24h | Checks down |
  |---|---|---|---|---|
  {% for s in states.sensor
       | selectattr('entity_id', 'search', '^sensor\.ping_monitor_')
       | selectattr('attributes.services', 'defined')
       | sort(attribute='name') -%}
  | {{ {'green':'🟢','amber':'🟡','degraded':'🟠','red':'🔴','maintenance':'🔵'}.get(s.state, '⚪') }}
  | {{ s.name }} | {{ s.attributes.ip or '—' }}
  | {{ s.attributes.uptime_24h if s.attributes.uptime_24h is not none else '—' }}%
  | {{ s.attributes.services | dictsort | selectattr(1, 'eq', 'red') | map(attribute=0) | join(', ') or '—' }} |
  {% endfor %}
```

### Files

In the add-on's data folder (included in Home Assistant backups). Everything in it is readable by the add-on only (files 0600, folders 0700): set as each file is written, and put right when the add-on starts. The history database (`ping_monitor.db`) runs in WAL mode, so `ping_monitor.db-wal` and `-shm` beside it are part of it.

| File | Holds |
|---|---|
| `hosts.json` | Devices and their checks |
| `views.json` | Tabs |
| `ui_prefs.json` | Each person's dashboard choices: style, light or dark, the tab it opens on |
| `agents.json` | Agent approvals, token hashes and the enrolment key |
| `agent_settings.json` | Ignores, thresholds, acknowledgements, agent addresses |
| `backup_windows.json` | When each server was being backed up, from Veeam servers' agents (8 days) |
| `vulns/` | Downloaded vulnerability data (Microsoft, CISA, OSV.dev), refreshed daily |
| `secrets/` | Where each agent's password scan found passwords: path, line, kind, setting name and length (never the passwords) |
| `icons/` | Uploaded icons |
| `db_health.json` | The last database check and compaction |
| `claude_hints.json` | Hints from AI: answers (30 days) and today's count; never the API keys |
| SQLite database | Uptime history, agent readings and syslog messages (see [The database](#the-database)) |

In the repository:

```
rollcall/              the add-on (its internal ID is ping_monitor)
├── config.yaml        add-on manifest, options and schema
├── build.yaml, Dockerfile, run.sh, apparmor.txt
├── CHANGELOG.md
├── DOCS.md            this documentation (the add-on's Documentation tab)
├── icon.png, logo.png
└── app/
    ├── main.py        scheduler, checks, history, Home Assistant API, web server
    ├── agents.py      agent enrolment, tokens and report evaluation
    ├── snmp.py        SNMP client and device readers
    ├── syslogrx.py, syslogreadings.py   syslog receiver and readings
    ├── ilo.py         HPE iLO health over RIBCL
    ├── vmware.py      ESXi, vCenter and Aria, read only
    ├── opnsense.py    OPNsense through its API, read only
    ├── netvendor.py   Cisco and Juniper over SNMP
    ├── offline.py, whatsnew.py   offline data bundles; the What's new pop-up
    ├── vulns.py       known vulnerabilities: Microsoft, OSV.dev and CISA data
    ├── dbhealth.py    Manage > Database: sizes, integrity check, compacting
    ├── hints.py       hints for errors: the built-in table, and Claude (optional)
    ├── certcheck.py, sipcheck.py, hadevice.py, msi.py
    ├── agent/RollcallAgent.ps1          the Windows agent
    ├── agent/rollcall-agent.py          the Linux agent
    ├── agent/rollcall-agent.sh          the OpenWrt agent
    ├── agent/rollcall-agent-freebsd.sh  the pfSense, OPNsense and FreeBSD agent
    └── web/index.html dashboard (served through ingress)
```

### The name change

Rollcall was called Ping Monitor until 1.6.0. Only the visible name changed, so nothing already set up breaks:

- The add-on's ID is still `ping_monitor`, so entities keep their `sensor.ping_monitor_*` names, and automations and cards carry on working.
- The agents kept their old file names, folders and tasks until 1.99.0 (Windows agent 1.0.60, Linux agent 1.0.25), which renamed them: `RollcallAgent.ps1` in `C:\ProgramData\Rollcall` with the task **Rollcall Agent**, and `rollcall-agent.py` with `/var/lib/rollcall` and the unit `rollcall-agent`. Installed agents move themselves safely when they update (see [Setting it up](#setting-it-up)); there's no need to redeploy them. The port (8100) is unchanged.

---

## Languages

Rollcall's dashboard, notifications and Home Assistant entities are in English. Dates and times follow the browser's own settings, e.g. 11.11.2026 14:05 in a German browser.

The agents work on Windows and Linux in any language:
- Text that comes from the system, such as Windows event messages, service names and program names, is shown as the system wrote it, so it may be in another language.
- Anything the agents read to make decisions doesn't depend on the system's language. Linux commands run in the C locale. On Windows, the agents use IDs and values rather than translated labels, and the signed-in user check understands the common languages' words for an active session.

## Log and tools

**Manage → Log and tools** (admins and editors) has Rollcall's own log and a set of tools for looking into a problem. Nothing a tool finds is kept: the page shows the last ten answers until it's closed. Each run is written to Rollcall's log with who ran it (an SNMP community never is). Anyone is limited to 30 runs a minute.

| Tool | What it does | From a device? |
|---|---|---|
| **Ping** | Up to 10 pings: replies, fastest, average and slowest, and the TTL | Yes (up to 5) |
| **Traceroute** | The route, hop by hop (* where a hop doesn't answer), up to 30 hops | Yes (agent 1.0.93 / Linux 1.0.33) |
| **Port** | Whether a TCP port is open, refused or dropped, and what the service says first (an SMTP or SSH banner) | Yes |
| **Web page** | Its answer, redirects, where it ends up and its server; for HTTPS, the certificate (names, issuer, expiry) and TLS version | Yes (the answer only) |
| **DNS** | A name's addresses, with the DNS settings Rollcall uses and how long it took; an address gives its name (reverse DNS) | No |
| **Whois** | Who a public address or domain is registered to, from the registry that holds it (RDAP, found through IANA's list as whois does; rdap.org if that list can't be had), which is sent what you type | No |
| **SNMP** | A device's name, description, location and up time over SNMP v1/v2c, or up to 200 values under an OID | Yes |
| **Wake-on-LAN** | Wakes a device by its MAC address | Yes (agent 1.0.93 / Linux 1.0.33) |
| **Subnet** | A network's mask, range, broadcast and size, and which of your devices are in it | No |
| **MAC maker** | Who made a network card, from the IEEE's public list (downloaded the first time, then once a month; Wireshark's copy of it if the IEEE turns the download away), and which of your devices has it | No |

- **Who:** Subnet and MAC maker send nothing on your network, so editors can use them. The rest are for Home Assistant admins.
- **Run from:** Rollcall itself, or a device whose agent service is connected, for a network Home Assistant can't reach. An admin allows it once per device (**Allow Tools from …**); the device then answers Rollcall's tool requests over the connection its agent service already has, as a relay does, with SNMP's port and HTTPS's (443) open to it. A device that's already a relay for another device works too. **Stop Tools from …** takes it back.
- **Wake-on-LAN:** a magic packet doesn't cross routers. Choose a device and Rollcall sends it the right way by itself: from Rollcall when Home Assistant is on that network, otherwise from a device on it whose agent service runs Tools. It uses the MAC addresses of the device's agent's wired network adapters (Wi-Fi and virtual ones don't wake), or one you set by hand (**Set one by hand**). The device wakes only if its network card and BIOS/UEFI have Wake-on-LAN turned on.
- **Wake** also appears on a device's own page (editors and admins) while it's down, unknown, paused or outside its schedule, if Rollcall knows its MAC address.
- **How much Rollcall writes** to its log (the `log_level` option) is set under the log; it used to be in Settings.

### Rollcall's own log

The **Log** tab shows the add-on's log, the same one as Home Assistant's **Settings → Apps → Rollcall → Log**, including lines from before the last restart. Choose **Warnings and errors** or **Errors only** (an error's traceback stays with it), search, and **Download** what's loaded as a text file. **Follow** reloads it every 5 seconds while it's open.

Anything that looks like a password, token, key or SNMP community is masked before it leaves the add-on. If Home Assistant's copy can't be read, it shows the lines logged since Rollcall last started, and says so.

## Troubleshooting

**A device shows down but it's on.**
Checks come from the Home Assistant machine, so remote sites must be routable from it, and firewalls must allow ICMP echo and the ports you check. For a device that can't be pinged, use an agent with **Tell it's up by: Automatic** or **Agent only**.

**A hostname doesn't resolve.**
Rollcall looks names up in its own container, through Home Assistant's DNS, which can differ from what a terminal on Home Assistant shows. **Manage → Log and tools → DNS** shows what Rollcall makes of a name, the DNS settings it uses and how long the lookup took. Common causes:
- Home Assistant's DNS treats `.local` as mDNS, so Active Directory names like `server.example.local` may not resolve from the add-on.
- Home Assistant's DNS falls back to Cloudflare if your own DNS servers don't answer quickly (at start-up, say), and Cloudflare says internal names don't exist. Turn that off with `ha dns options --fallback=false`, then `ha dns restart`.

If it still doesn't resolve, use the IP address instead.

**"No SNMP reply".**
Check that SNMP is on, the community (or v3 user) is right, and the device allows Home Assistant's address. Older kit may only speak v1: if `snmpwalk -v1` answers but `-v2c` doesn't, choose v1. The SNMP tab shows how long each part of the last poll took and how many requests it needed. A slow or overloaded switch adapts by asking for fewer rows at a time.

**A server's agent doesn't appear under Waiting for approval.**
Check the server can reach Home Assistant on port 8100 at the address in **Agents** (`Test-NetConnection <address> -Port 8100`), and look at `C:\ProgramData\Rollcall\agent.log` (Windows) or `/var/lib/rollcall/agent.log` (Linux); agents not yet moved to the new name log to `C:\ProgramData\PingMonitor\agent.log` or `/var/lib/pingmonitor/agent.log`. `-ShowReport` / `--report` shows what it would send.

**An agent run is slow.**
**Agent run** in Details breaks a run down by step. The Agent check turns amber above `agent_slow_seconds`.

**Syslog messages don't show up.**
Make sure **Syslog** is ticked on the device in Rollcall and it's sending to Home Assistant's IP on the syslog port. Messages are matched by the address they come from: if it sends from a different address, they'll appear under **Syslog from unknown devices** on the Overview, with a button to add it.

**SIP: "refused" or "no SIP reply".**
See [VoIP](#voip-phones-atas-and-pbxs-sip).

**Windows blocks the .msi.**
See [Windows installer](#windows-installer-msi). Choose **More info → Run anyway**, sign it yourself, or share it with a link instead of an email attachment.

**The add-on can't ping at all.**
If unprivileged ping isn't allowed on your system, the log and dashboard say so, and Rollcall checks over TCP instead (see [Add-on security](#add-on-security)).
