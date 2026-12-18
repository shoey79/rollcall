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

- Wake on LAN note (owner, 18 Dec): the "Wake sent at <time> by <name>" line on a device (index.html wakenote,
  from details' last_wake) should go once it's 24 hours old.
- Compromise check findings laid out on separate lines (owner, 18 Dec), e.g. a new service: 1st line the service name,
  2nd its path, 3rd its details (start type, account: "Manual as LocalSystem"), 4th why it's alerting ("Stands out:
  its program isn't signed"), and last when it was found ("Found 18 Dec, 15:53"). Same idea for the other finding
  kinds (tasks, Run keys, files etc.).
- Compromise check: trust programs under C:\Program Files\WindowsApps when their Store package is signed by
  Microsoft (owner, 18 Dec; WsaService.exe flagged as "its program isn't signed": the file isn't signed on its own,
  the package is).
- Fix row stuck on "Turned on" (owner, 18 Dec): a fix turned on, then an in-place upgrade (Windows 10 to 11) reset it
  ("not set" again) and an Undo ran, but the row still showed "Turned on 17 Dec. It leaves this list at the next report"
  with no Turn on button. main.fix_sent only looks at the latest fix_on. Should: let a later done fix_undo clear it, and
  when a done fix_on is older than the device's latest report that still shows the fix off, say it's off again (e.g.
  after an upgrade) and show Turn on. Also the done detail lists "EnableCertPaddingCheck = 1" twice (two paths):
  name the Wow6432Node one.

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

- Release quarantined spam on Sophos Firewall (XG) from Rollcall (owner, 17 Dec): asked whether, with SNMP v3 and its
  credentials, Rollcall could release held emails. Not with SNMP: it's read-only and the XG's MIB has nothing on the
  mail quarantine. Possible route: the XG's own XML API (https://<xg>:4444/webconsole/APIController, an API admin
  account and allowed source IP) - first check whether it can list and release quarantined mail at all (otherwise
  only the user portal does). If it can: a Quarantine list on the XG's page (from, to, subject, reason, time) with
  Release / Delete, admins only, every release logged; the API password kept sealed like other passwords.
  Investigated 17 Dec: the documented XML API only has the quarantine digest settings (SpamDigestSettings), nothing
  to list or release mail. Sophos Central (Fusion) does release through some internal API (known issue NC-182056),
  not public. Only unsupported route: the admin console's own internal requests (break with each SFOS version).
  Told the owner; waiting on his decision (maybe open the XG's web admin through the web page proxy instead).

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
