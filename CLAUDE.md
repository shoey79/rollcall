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

- Edit columns (owner, 13 Dec): "Use these columns" defaults to "Only in <this tab>", listed first; "In every tab"
  becomes the last option. (Today the default is every tab, unless the tab already has its own.)

## Requested features (not started)

- **ON HOLD: don't start unless the owner explicitly asks for self-service by name.** "Do everything on the list"
  doesn't include it (owner, 11 Dec).
  Self-service on Windows workstations (owner, 11 Dec; design only so far, mock-ups sent): a Rollcall icon by the clock
  (green/amber/red) opening a list of this computer's user-fixable issues, in plain words, with Resolve buttons; things
  only IT can fix say "IT has been told"; nothing sensitive ever shown (security, passwords found, domain, vulnerability
  detail). A small per-user tray program; actions done by the existing agent service (SYSTEM), which accepts only
  "action X for issue Y" from a fixed list in the agent, checked against a signed per-device list from Rollcall. Off by
  default; on per tab/device with chosen actions; workstations only (never RDS/shared servers); every press reported and
  listed on the device ("jsmith started Windows updates"); rate-limited. Stages:
  1. Status only: icon and list, no buttons.
  2. Safe actions: updates via MECM client cycles (Windows Update where no MECM), restart when one is waiting,
     Chrome/Edge updaters (then close and reopen), Defender definitions / quick scan.
  3. Software: open Software Center at the app, winget for known apps, admin-approved download links only.
  (Optional later: Rollcall messages shown in the icon's window.)
  How each app is updated (owner, 11 Dec): the agent reads the app's own update policy (e.g. Google Update turned off by
  GPO/Intune) and asks the ConfigMgr client (root\ccm\ClientSDK: CCM_SoftwareUpdate for third-party catalogue updates,
  CCM_Application for app deployments) what's available. Self-updater off and published in Software Center: "Install
  from Software Center" (that deployment, maintenance windows respected) or open Software Center at it; not published:
  "an update is on its way from IT", no button; neither: "IT has been told". IT sees the gap: "Chrome 158.x fixes 6
  CVEs; below it 24 devices; available in Software Center 0 (not published yet)", then devices still to install. Per-app
  override on the Self-service tab: detect / updates itself / Software Center only / never by users.
  Actions from Rollcall: one device at a time released in 1.130.0; many devices at once built in 1.131.0-test.5.

- Wording (owner, 13 Dec): he finds a lot of the dashboard's descriptions and hints read as "AI English", not how
  they should be read, and will go over much of the text himself. So: never undo or reword text he has changed
  (check `git log -p` for his commits before touching a string); write new text short and plain, the way he writes
  (see his own commits); keep strings easy to find (no wording built from fragments).

- Patch follow-up steps (owner, 14 Dec): some Windows fixes do nothing until a registry value or other step is done
  after the KB is installed. Flag "KB installed, fix not turned on" on the device, and count those devices as still
  exposed in the vulnerability view. Microsoft publishes no machine-readable list, so keep a short hand-maintained
  list shipped and signed like the vulnerability lists. Each entry: KB/CVE; which machines (OS; roles such as DC,
  Hyper-V host, CA); what the Windows agent reads (registry value, Secure Boot/firmware state or event ID); Microsoft's
  phases (opt-in, audit, enforced by default) with dates, so Rollcall stops flagging once Windows enforces it itself.
  Start with about 10 well-known cases, e.g. EnableCertPaddingCheck (CVE-2013-3900), Spectre/Meltdown
  FeatureSettingsOverride, BlackLotus (CVE-2023-24932) and the Secure Boot 2023 certificates, Print Spooler RPC
  privacy, NTLM relay mitigations for AD CS. Show the setting and link Microsoft's article. Detect only at first;
  setting values as an agent action maybe later (not for Secure Boot, which can stop a machine booting).

- Slow loading (owner, 14 Dec; noted only, no action yet): loading Rollcall sometimes takes 10-15 seconds while the
  main disk is practically idle, so probably not disk. It's the dashboard opening in the browser (mobile and
  desktop), not the add-on starting. His Network tab (14 Dec): everything fast except /api/status, 72 kB but 14.3 s
  and 14.1 s (two at once), then 4.1 s, then ~0.3 s. Likely cause (not yet measured): the Overview's uptime line,
  uptime_all -> uptime_range for 24h/7d/30d: for every device it reads all history rows from SQLite and runs
  coverage() over all of them once per hour/day bucket (24 or 30 passes), cached only 5 min (24h) / 15 min (7d/30d)
  and with no lock, so requests at once each work it out again. Plan when asked: time it on a large history first;
  one pass over the rows per device; past days kept (they don't change), only today/this hour worked out again; one
  calculation shared by requests at once; status not waiting for it (send the last line, refresh behind).

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch;
main stays the released version.

**The owner runs `pending` himself** (since 11 Dec): his Home Assistant installs the add-on from
`https://github.com/shoey79/rollcall#pending`, so every push to pending reaches his Rollcall and, through it, his
agents (staged rollout as usual). So:
- **Never force-push or rewrite `pending`.** Home Assistant's copy of the repository may stop updating. Everything
  reaches main through pending, so main only ever fast-forwards to it: no rebase needed.
- **Only push code to pending once the full local suite and GitHub CI (`gh workflow run tests.yml --ref pending`, on
  a work branch first if needed) have passed.** Notes-only commits (CLAUDE.md) are fine any time.
- **Test builds get their own version** so Home Assistant offers them: `config.yaml` version
  `<next release>-test.N` (e.g. `1.130.0-test.1`, then `-test.2`), bumped with each push that changes the add-on or an
  agent. Home Assistant (AwesomeVersion, semver) orders 1.129.0 < 1.130.0-test.1 < -test.2 < -test.10 < 1.130.0.
  Agent versions go up as normal with each change. Tell the owner the test number when one goes out.
- **At release:** the release commit on pending renames "Unreleased" to "X.Y.0 - date", sets the version to `X.Y.0`
  and clears this list. No full suite or CI wait for it (owner, 12 Dec): the code is what was tested before each
  test build and then run by the owner from pending. Instead a quick local check: `git diff` of the release commit
  touches only config.yaml's version, CHANGELOG.md and CLAUDE.md; config.yaml parses with version `X.Y.0` (no
  `-test`); CHANGELOG.md has "## X.Y.0 - date" and no "## Unreleased". If anything else is in the commit, run the full
  suite and CI as for a test build. Then push pending and push pending:main (a fast-forward).

- Red alerts that are over count as cleared (Overview "still red"), and an acknowledged compromise check remembers
  its findings and shows them as Acknowledged (owner, 13 Dec): 1.133.0-test.1.

- 1.133.0-test.2 (owner, 13 Dec: "the router agent (3) and the others 1,2,4"): Edit columns (uiprefs columns /
  tab_columns), one Alert tick per port for agent+SNMP (port_links, MAC from SNMP), router agent 1.0.7 self-updates
  with usign (routersign.py key, /agent/router-update, signed tls-state fmt=usign, strict HTTPS), vulnerability lists
  load after start (load_vulns), and the Rollcall card's disk reads no longer name a 0 KB/s "peak" (rchar too).
- 1.133.0-test.3 (owner, 13 Dec): firewall agent 1.0.2 self-updates and stays on HTTPS, checking Rollcall's RSA key
  with openssl (RC_KEY PEM; /agent/router-update serves it too; tls-state fmt=lines); its HTTPS port regex fixed.
- 1.133.0-test.4 (owner, 13 Dec): device list with many columns scrolls in a window-sized box (sticky heading,
  Status and Name); Get more from Rollcall gains autoupdate, actions, messages and badlists.
- 1.133.0-test.5 (owner, 13 Dec): agent addresses: https:// to Rollcall's own HTTPS refused with a fix, new addresses
  tried from Rollcall first (409 + Save anyway), derived HTTPS line; download errors quote what answered.
