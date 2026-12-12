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

- Compact reports the wrong "after" size (owner, 11 Dec: "1.6 GB → 1.6 GB" though the database went to under 800 MB).
  Likely cause: in WAL mode VACUUM's result sits in the -wal file until a checkpoint, and dbhealth.vacuum() measures
  (db + wal) straight after. Fix: PRAGMA wal_checkpoint(TRUNCATE) after VACUUM, then measure; test with a WAL database.
- Overview "Red alerts, last 24 hours" chart (owner, 11 Dec): clean 30-minute bars on the clock (ending :00/:30, so 48
  bars; hover "95 red alerts, 07:30-08:00"), not hours ending at whatever minute it is now (bins in index.html ~9097).
- Phone: device page footer buttons odd and uneven (owner, 11 Dec; Refresh/Close stretched tall beside the wrapped
  Check now/Pause/Edit/Actions). Fix tried and looked right: in the phone @media block, #detDlg .dlg-foot as a grid of
  3 equal columns, its inner divs and #detActions display:contents, buttons width:100%.
- Overview "Uptime, last 24 hours" (owner, 12 Dec): "Lowest: 08:00, 95.23%" at 07:08 meant yesterday's 08:00. Say
  "yesterday 08:00" (or the day) when it isn't today (when() in index.html ~9125). The lowest was also the very first
  point, the oldest hour, which may be only partly inside the 24 h: check it isn't counted short.
- Compromise check: well-known apps updating themselves keep alarming (owner, 12 Dec: Edge, Copilot, OneDrive). Their
  tasks/services/Run keys change name or path with each version (MicrosoftEdgeUpdateTaskMachineUA{GUID}, OneDrive
  Standalone Update Task-S-1-5-21-..., ...\OneDrive\25.1.0.1\...). Plan: compare keys with version numbers, GUIDs and
  SIDs taken out (so a new version of the same thing is the same item), but only when the program is signed by the same
  publisher as before; plus a short built-in list of well-known updaters (Edge/Google/OneDrive/Teams/Copilot/Office
  ClickToRun/Adobe/Mozilla) shown on the Settings page. Unsigned or a different publisher still counts.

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
  Actions from Rollcall: one device at a time released in 1.130.0. Still to do: many devices at once (e.g. "Update
  Chrome on these 12", from a vulnerability, tab or search) and a progress page per action, sent signed as now; owner/
  admin only, confirm first, same history (owner, 11 Dec; mock-ups sent).

- Compromise check: stages 1-4 released in 1.130.0 (compromise.py, badlist.py; Windows agent 1.0.89-1.0.92; rules
  sent signed from the add-on, NEVER named in the agent). Still to do (owner, 11 Dec): "Seen together" on the Overview
  (same address / times across devices); requests to a flagged web page from IIS/Exchange logs; hashes of autostart
  programs against known-bad file lists; offline import of the known-bad lists (Manage -> Offline data).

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
  and clears this list; push pending, wait for CI, then push pending:main (a fast-forward).

(none)
