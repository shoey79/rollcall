# Working on Rollcall

This repository is public. Never publish details of a real network in code, comments,
docs, changelogs, commit messages or test data:

- No real domain names, computer names, account names, IP addresses, phone or SIP providers,
  ports or serial numbers taken from a user's environment, logs or screenshots.
- Use generic stand-ins instead: domain `CONTOSO` / `contoso.local` / `example.local`,
  computers `PC01`, `SRV01`, `DC01`, accounts `svc_backup`, `admin`, addresses `192.168.1.x`
  or `10.0.1.x`, hosts `server.example.local`, providers `sip.provider.example`.
- When a fix comes from a user's real log line, rewrite the example before it goes in
  the changelog or docs.

## Changelog entries for GitHub issues

- When a change comes from a GitHub issue or request, link the issue in its changelog entry and thank
  the person who raised it, e.g. `([#4](https://github.com/shoey79/rollcall/issues/4), thanks to
  [name](https://github.com/name) for the request)`. Their GitHub username is public, so it's fine to use.
- Don't write a bare `@name` in commit messages (it notifies them); link the profile in the changelog instead.

## Changelog formatting

- Leave a blank line between changelog entries (each top-level `- ` bullet), so changes don't run together.
  Sub-bullets under one entry stay together.

## Queued changes

Small changes the owner has asked for, to include with the next bigger release (not on their own).
Remove each line once it's released.

## Requested features (not started)

- WordPress in Docker containers on Linux (later step of WordPress on Linux, 27 Nov): files are in the containers'
  volumes. Leave on the list until asked.
- Update sources: MECM and Action1 (owner asked 30 Nov; owner runs MECM, the person who suggested it runs Action1).
  Where monitoring meets patching, not a copy of their consoles: (1) maintenance windows / scheduled restarts, so a
  device that drops off inside one shows "restarting for updates" and doesn't alert unless it's not back when the window
  ends; (2) missing updates with deadlines and failed installs (error code, with the hints), instead of only "no update
  for N days"; (3) coverage gaps: monitored devices the tool doesn't know, or whose client hasn't checked in for weeks;
  (4) the device timeline shows what was installed before a restart. MECM first: the Windows agent reads the local
  client over WMI (root\ccm\ClientSDK CCM_SoftwareUpdate, CCM_ServiceWindow), no server connection or credentials.
  Action1 after: its cloud API with an API key stored in the add-on (needs HA internet access). Leave on the list
  until asked.
- Extra services to watch: pick from a list (owner asked 2 Dec). Settings' `agent_watch_services` gets a searchable list
  of the services the agents have seen (name, display name, Windows/Linux, how many devices have it), ticked to add,
  plus the manual box as now. Agents would send their full service list (Windows from the Win32_Service list each run
  already reads; Linux from systemctl list-unit-files), only when it changes, like installed apps. Per server too
  (owner wants it): a device's own service list lets you watch a service on just that device. Leave on the list
  until asked.
- Ignores and exceptions report (owner asked 2 Dec): one page (printable, CSV) listing everything switched off or
  ignored, per device and add-on wide, so nothing stays ignored by accident: acknowledged alerts, ignored checks
  (agent_ignore and per device), devices with notifications off or in maintenance, checks turned off in a device's
  details, password scan ignored folders/findings, System files that don't count, hidden log rules, with who and when
  where Rollcall knows it, and how long each has been in place. Leave on the list until asked.
- Make and model shown in Details (owner noticed 2 Dec): agents already send hw_vendor/hw_model, but it only shows if
  the device's "Line under the name" is set to Make and model. Show it in the device's details whatever that setting
  is. Leave on the list until asked.
- Hardware specs from the agents (owner asked 2 Dec): CPU model, cores/threads, memory modules (size, type such as
  DDR4, speed, slots used of total), disks (model, size, SSD or HDD), BIOS/firmware version and date, serial number.
  Windows from Win32_Processor/Win32_PhysicalMemory/MSFT_PhysicalDisk/Win32_BIOS; Linux from /proc/cpuinfo, dmidecode
  (when present) and lsblk. Daily and only when it changes, like apps; shown in a Hardware section of the details.
  Leave on the list until asked.
- iDRAC 7+ sensors over SNMP (owner asked 2 Dec; most of his are iDRAC 7 or later, so no IPMI for iDRAC 6): today
  snmp.py only reads globalSystemStatus/storage/power state. Read IDRAC-MIB-SMIv2 (1.3.6.1.4.1.674.10892.5) tables:
  temperature probes (inlet/exhaust/CPU, tenths of a degree, with thresholds), power consumption (amperage probe table,
  System Board Pwr Consumption in watts), PSUs (status, rated watts, input volts), fans (RPM, status), voltages,
  physical/virtual disks and controller, memory, batteries. History charts, and alerts when a reading passes its own
  threshold. No new credentials: the SNMP already set up. Leave on the list until asked.
- Pair an iDRAC with its server (owner asked 2 Dec; goes with the iDRAC sensors item). Matched automatically by
  service tag: the iDRAC's systemServiceTag over SNMP (1.3.6.1.4.1.674.10892.5.1.3.2.0) against the BIOS serial the
  agent sends (part of the hardware specs item), with a manual "Management controller" choice in the server's settings
  as a fallback. Not the same as "Upstream device" (network path). The pair shows as one: the iDRAC under the server
  on the Overview, its health, temperatures, power and fans in the server's details (Hardware), and its web page
  linked. Server not answering but its iDRAC says powered off: say "Powered off (iDRAC)" instead of Not responding;
  powered on but not answering: say so (hung or network). The iDRAC's own alerts group under the server. Leave on
  the list until asked.
## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

- WordPress acknowledgement lapses on a new update or closed plugin (owner reported 2 Dec).
