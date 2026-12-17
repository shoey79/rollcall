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

(none)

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

- Remote Desktop links (owner, 14 Dec): "Can systems with agents, such as Windows ones have links to launch RDP
  sessions?" A browser can't start mstsc itself, so: a "Remote Desktop" button on the device (and in its row menu)
  that downloads a small .rdp file made by Rollcall (full address = the device's name or address, optionally
  gatewayhostname for an RD Gateway set once in Settings, nothing else: no username, no password), which Windows opens
  in mstsc; on Mac/iPhone/Android also an rdp://full%20address=s:<host> link for Microsoft's Windows App. Shown only
  when the agent says Remote Desktop is on (the compromise check already reads fDenyTSConnections = 0, `rdp`), or
  port 3389 is checked and up; editors only; a per-device off switch, and a Settings option to hide it everywhere.
  Optional later: the RDP port if not 3389 (read PortNumber from RDP-Tcp).

- iDRAC temperature graphs open in the wrong place (owner, 15 Dec): Graph on a row of the Temperatures table opens the
  graph further up, in the Server (iDRAC) box at the top. Cause: the Inlet and Exhaust rows share their graph id
  ("temp:" + label) with the Inlet/Exhaust tiles, and the table leaves those two rows' panel out
  (`t !== inlet && t !== exhaust`, index.html ~6615), so it draws under the tiles. To do: open the graph under the row
  that was pressed (its own id, e.g. "tempRow:" + label, or remember which button opened it), the tile's Graph under
  the tiles; check CPU rows and iLO's own Temperatures table (~6180) the same way, and other tables with mBtn.

- Open a device's web page through an agent (owner, 15 Dec): devices he looks after on a customer's network (e.g. HP
  printers) whose web pages he can only reach by remoting into one of their computers. Wanted: Rollcall shows the
  printer's own web page, fetched by an agent service on that network. Plan: a web proxy over the agent service's
  existing connection (the relay already checks devices on its network): Rollcall serves /api/hosts/{key}/web/...,
  each request goes over the WebSocket to the relay's service, which fetches it from the device and sends it back.
  - Rewriting: links, forms, CSS url() and redirects to Rollcall's path (pages use absolute paths, and Home Assistant
    adds its own ingress prefix); a small script in the page for fetch/XHR. Opens in a new tab. Most simple device
    pages (HP EWS, switches, UPS cards) should work; complex single-page apps may not; say so plainly.
  - The device's HTTPS certificate is usually self-signed: the agent accepts it but remembers it, and warns if it
    changes. Cookies kept per person per device in Rollcall, never passed to anything else.
  - Safety (it lets a browser reach inside a customer's network): admins only; off by default, on per device; the
    agent only fetches that device's own address and the ports allowed for it, from a list signed by Rollcall (like
    relay_sig), never anywhere else; size and time limits per request; every page opened logged ("admin opened
    PRN01's web page through PC07"); sessions end after e.g. 30 minutes idle. No passwords stored by Rollcall.
  - Windows service first (C#, HttpWebRequest), then the Linux agent's Live service.

- Agent warning on a computer that's off as expected (owner, 15 Dec; seen several times): a device "Off, as expected ·
  checked whenever it's on" (expect_off, now off_schedule) still shows an amber Agent badge, "Agent: No report for
  24m". Likely: check_stale_agents (main.py ~8589) skips devices that are paused or off_schedule, but only skips; a
  chip already turned red ("No report for ...") before Rollcall saw the device go off stays red, and the badge counts
  it. To do: when a device is off as expected (or off schedule, or paused), set its agent chip to a quiet grey state
  ("Not expected while it's off") and leave it out of the badge's colour and of alerts; the stale clock starts again
  when it comes back on (sched_started / startup_grace, as now). Check the same for the Windows/Linux service chip
  and the agent's own checks. Also make sure a device going off doesn't race: if ping says down and it's expect_off,
  the agent going quiet at the same time isn't a warning.

- Subtle shading to tell sections apart (owner, 15 Dec): in Settings (and the other Manage pages/menus), each section
  is a box, but they all look the same, so it isn't easy on the eye. Give sections a slight difference in background
  so each one stands out at a glance: e.g. alternate two close shades, or a light tint per group (Checks, Alerts,
  Agents, Access...) with a matching left edge. Both looks (new and classic), light and dark mode; keep contrast
  for text; subtle, not colourful. Show the owner a picture before building.

- Short-lived "Reboot pending" for Microsoft Edge (owner, 15 Dec; seen several times): "Reboot pending: Yes. Asked
  for by: Windows component servicing; Files waiting to be replaced in *1\??\C:\Program Files (x86)\Microsoft\
  EdgeUpdate (1). Nothing installed since the last restart was found in Windows Update history or the Setup log."
  Left alone it clears by itself shortly after. Get-SystemInfo (RollcallAgent.ps1 ~646): the CBS RebootPending key
  appears for a while during servicing (here around Edge's own update) and goes again; EdgeUpdate queues deleting its
  own leftover file at restart, which isn't a reason to restart. To do: (1) a restart asked for only by component
  servicing, with nothing installed found, counts only once it has stayed for e.g. an hour (or two runs in a row
  with TrustedInstaller idle); until then quiet, "Windows is finishing an update". (2) Files under EdgeUpdate /
  GoogleUpdate (updater leftovers to delete) don't count as files waiting to be replaced. (3) Display bug: strip the
  "*1" (and "*N") prefix as well as "!" and "\??\" from PendingFileRenameOperations paths.

- Update out-of-date apps from Rollcall (owner, 15 Dec): e.g. VLC found out of date on a computer: be able to ask
  for it to be updated, or update it silently to the latest version. Builds on what's there: the software list
  already matches apps against the winget catalogue (WINGET_PATH, browserver/winget), and signed actions
  (actions.py ACTIONS, modes later/idle/warn/now, one device or many) already run on Windows agents.
  - New action "app_update" with the app: Rollcall looks up the winget manifest for the latest version and sends the
    agent the installer URL, its SHA-256, installer type and silent switches from the manifest, all inside the
    signed text (so the agent runs only exactly that file). The agent downloads it, checks the hash (and the
    publisher's signature where the manifest names one), runs it silently, then reports the new version.
  - Not winget.exe itself: it isn't on Server 2019 and is awkward as SYSTEM; the manifest route works everywhere.
  - Modes: "idle" (wait until the app isn't open), "warn" (tell whoever's signed in, then close it), "now". Results in
    the actions list like the others; many devices at once ("update VLC on all 12 out-of-date computers").
  - Apps installed per user (in the user's profile) can't be updated as SYSTEM: say so instead of offering it.
  - Managed by MECM/Intune (or its own updater turned on): say "IT deploys this" and prefer that, as in the
    self-service notes; an admin can still choose to update it.
  - "Ask the user to update": a Rollcall message to whoever's signed in (messages already exist), for apps that
    can't be updated silently.
  - Off by default; admins only; an allow-list of apps that may be updated this way (start with common ones: VLC,
    7-Zip, Notepad++, Firefox, Zoom, Adobe Reader, Java).

- WireGuard for agents on computers you don't control ([#24](https://github.com/shoey79/rollcall/issues/24), Tom /
  tomvining, 16 Dec; replied 17 Dec with the owner's approval): friends' and family's PCs without opening the agent
  port. Owner (17 Dec): no WireGuard driver in the agent (signing, antivirus); go straight to Rollcall making it easy:
  for each new PC, Rollcall makes a WireGuard key pair (and preshared key) and config, and builds an installer that
  installs the official WireGuard for Windows app with that tunnel plus the agent pointed at Rollcall's tunnel
  address. Server: Home Assistant's WireGuard add-on; Rollcall adds each peer to it through the Supervisor API if
  allowed (check hassio_role needed to change another add-on's options), else shows the peer lines to paste. Each
  PC's key removable from Rollcall (removes the peer). Private keys never kept after the installer is built (or
  kept sealed like other secrets). Changelog: link #24 and thank Tom.

- Read-only API with Swagger ([#25](https://github.com/shoey79/rollcall/issues/25), Tom / tomvining, 16 Dec; replied
  17 Dec): /api/v1, GET only: devices and status, checks, agents, software, vulnerabilities, alerts, history. API keys
  made in Settings (read-only, revocable, last used shown, stored hashed); served on the agent port (HTTPS), not
  through Home Assistant's ingress; OpenAPI description and a Swagger page bundled in Rollcall (nothing from a CDN).
  Never passwords, tokens or keys; rate-limited. Changelog: link #25 and thank Tom.

- Exchange and cluster on the preferred side (owner, 17 Dec): check that Exchange's active database copies are on
  their preferred server (ActivationPreference 1), and that the Windows failover cluster (WSFC) that the DAG runs on
  has its core cluster group on the same node as the active databases ("paired with the active DB"). The agent
  already reads Get-MailboxDatabaseCopyStatus every 15 min (Get-ExDatabaseCopies, RollcallAgent.ps1 ~2452: name,
  status, active); add ActivationPreference (Get-MailboxDatabase -Status / DatabaseCopies) and, where the
  FailoverClusters module is there, Get-ClusterGroup "Cluster Group" owner node. Rollcall puts the servers'
  reports together: amber "DB01 is active on EX02, its preferred server is EX01" and "cluster core group on EX01,
  databases active on EX02". Detect only; maybe later a signed action to move them back (Move-ActiveMailboxDatabase,
  Move-ClusterGroup), admins only.

- Compromise check noise from signed updaters (owner, 17 Dec): e.g. a new RunOnce
  "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\msedge_cleanup_{GUID}" = "C:\Program Files (x86)\
  Microsoft\EdgeWebView\Application\<version>\Installer\setup.exe --delete-old-versions ..." shows as found every
  time Edge/WebView updates. Run keys are listed by the compromise check (RollcallAgent.ps1 ~1848) and compared with
  the baseline. To do: (1) the agent notes the signer of the program a Run/RunOnce/startup entry starts
  (Test-SignedBy / Authenticode) and whether it's under Program Files; Rollcall treats "in Program Files and signed
  by Microsoft (or another publisher on a known-good list: Google, Mozilla, Adobe...)" as known good, listed quietly,
  not a finding. (2) Version numbers and GUIDs in names/paths compared loosely, so an update to the same thing isn't
  new. (3) "Always trust this" on a finding: a rule by key and program path pattern (e.g. msedge_cleanup_* starting
  Microsoft-signed EdgeWebView setup.exe), for every device, listed in Settings to remove. Never trust unsigned, or
  anything outside Program Files/Windows, automatically.

- Release quarantined spam on Sophos Firewall (XG) from Rollcall (owner, 17 Dec): asked whether, with SNMP v3 and its
  credentials, Rollcall could release held emails. Not with SNMP: it's read-only and the XG's MIB has nothing on the
  mail quarantine. Possible route: the XG's own XML API (https://<xg>:4444/webconsole/APIController, an API admin
  account and allowed source IP) - first check whether it can list and release quarantined mail at all (otherwise
  only the user portal does). If it can: a Quarantine list on the XG's page (from, to, subject, reason, time) with
  Release / Delete, admins only, every release logged; the API password kept sealed like other passwords.
  Investigate before promising anything.

- Filter devices by OS version, not just Windows/Linux (owner, 17 Dec, screenshot of a tab's "Operating system is
  Windows (agent)" condition): add conditions like "OS version" is / is not / contains / older than, with values from
  what agents report (e.g. Windows Server 2019, Windows Server 2022, Windows 11 24H2, Ubuntu 22.04, Debian 12), and
  "Windows build" older than. TAB_FIELDS os (index.html ~2539) and the rule matcher (~2685); a list of the versions
  actually seen to pick from. Also sortable as a column (Edit columns already offers OS).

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

(none)
