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

- Phone: the hover text (#rtip, 1.126) shows "Menu" over the side menu when Rollcall opens and stays there: a tap
  counts as a hover. Don't show Rollcall's own hover text on touch screens (`(hover: none)`), and hide it on any tap,
  scroll or menu opening. (Owner, 10 Dec, screenshot from a phone.)

## Requested features (not started)

- Browser updaters (owner, 11 Dec; mock-ups sent): a Windows agent check that Chrome's and Edge's own updates can run.
  Reads the update policy (HKLM\SOFTWARE\Policies\Google\Update and \Microsoft\EdgeUpdate: UpdateDefault and the
  per-app Update{GUID}: 0 off, 2 manual only, 3 automatic silent only) and the updater's scheduled tasks
  (GoogleUpdaterTaskSystem*, or GoogleUpdateTaskMachineUA/Core on older installs; MicrosoftEdgeUpdateTaskMachine*):
  present, enabled, last run and result. Also notes an update downloaded but waiting for the browser to restart. Amber
  with a plain reason ("Chrome only updates when someone opens About (policy: manual updates)", "Chrome's update task
  hasn't run since 3 Nov", "Chrome's update task is disabled"); updates off by policy with MECM handling them is fine,
  and says so. Shown with the version on the Programs tab; explains long-standing Chrome vulnerability alerts. Motivation:
  a customer PC that only updated Chrome when About was opened. Stands alone (doesn't wait for self-service).
- Self-service on Windows workstations (owner, 11 Dec; design only so far, mock-ups sent): a Rollcall icon by the clock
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
  Actions from Rollcall too (owner, 11 Dec; mock-ups sent: an Actions menu on the device plus a button by each fixable
  issue; choices "finish next time it's closed" / "close and reopen, warning the user N minutes first" / "only when
  nobody's using it"; many devices at once from a vulnerability, tab or search; a progress page per action): the same fixed actions started by IT from the device page, or for many
  devices at once (e.g. "Update Chrome on these 12"), sent signed to the agent service, which checks it against the
  action list as for a user's press. Owner/admin role only; confirm first; listed in the same history with who did it.
  Anything that closes a user's work (closing Chrome, restarting) offers "next time it's closed" or "now, with a
  message to the user first". Motivation: customer PCs where Chrome sits with an update waiting because Chrome is
  never closed (the new version is staged and only applies at its next start) or the machine is rarely used.
- Messages delivered straight away: on Send, ask each target device's agent service to run now (the existing "run"
  request, as Check now does), so the message shows and "shown in N sessions" comes back in about a minute instead of
  up to 10. The service still accepts nothing else; devices without it carry on at their next report. (Owner, 10 Dec:
  no read receipts via the service.)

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

- Import limit follows free disk space (was a fixed 1 GB unpacked; the owner's export wouldn't import when moving to
  pending). Test: tests/test_review_fixes.py::test_import_room_follows_the_disk_not_a_fixed_gigabyte. 1.130.0-test.1.
