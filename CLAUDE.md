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

- Agent service stuck stopping (owner, 14 Dec): on one computer the RollcallAgent service sat in "Stop Pending"; the
  agent's run then failed ("Service 'Rollcall Agent service (RollcallAgent)' cannot be stopped ... Cannot stop
  RollcallAgent service on computer '.'"), shown as Last run in orange, while Connection said "Not connected yet ...
  installs it at its next report" (wrong: it's installed but hung). Version 1.7.0. Sync-AgentService (rebuild on a new
  service version) and Remove-AgentService use Stop-Service -Force and Wait-ServiceStatus 20 s, nothing after.
  To do: (1) agent: if the service is still StopPending/not Stopped after the wait, end its process (Win32_Service
  ProcessId, Stop-Process -Force), wait, carry on, and log it; also start it again when found StopPending/Stopped with
  no rebuild due. (2) Find why OnStop hangs: Goodbye (Send/Close have 5 s/2 s timeouts, under byeLock/sendLock) then
  StopWatchers (EventLogWatcher.Enabled=false/Dispose can wait for an OnEvent callback in progress, which may be
  waiting on runLock) - ask the owner for the service log from that computer (DataPath service log) first. Maybe
  stop watchers on a worker thread with a time limit and RequestAdditionalTime. (3) Rollcall: show "stuck stopping"
  (state from the agent's report) instead of "Not connected yet", with what the agent did about it.

- Known-bad addresses in firewall logs flood Rollcall's own log (owner, 14 Dec): a WARNING for every firewall syslog
  line naming a known-bad address with no inside device, e.g. "UTM01's log names 192.0.2.125, a known-bad address, for
  a device Rollcall doesn't know: ... packetfilter name="Packet dropped" action="drop" initf="ppp0" srcip=192.0.2.125
  dstip=<public address>". That's internet noise already blocked at the WAN. _bad_in_syslog warns whenever
  badlib.inside() finds no known device, whatever the verdict. Owner asked whether it belongs in Rollcall's own log at all; suggested not
  (that's for Rollcall itself). To do: out of the add-on log (DEBUG at most); on the firewall's page instead: blocked
  ones counted ("Known-bad addresses blocked coming in, last 24 h: 37 lines from 12 addresses; none reached a
  device"); allowed/seen with no known device shown there as a finding (amber), naming the inside address.
  Owner approved the mock-up (14 Dec): a "Known-bad addresses" box on the firewall's page, last 24 h / 7 days; amber
  finding at the top for allowed ones (Add <address> as a device, Show the log lines, Acknowledge); three counts
  (blocked coming in, from N addresses, reached a device: None); table Address / Listed as / Lines / Last seen /
  Result, top few then "and N more"; a line saying these are counted, not alerted on. Every firewall that sends
  syslog to Rollcall, not just the UTM: Sophos XG/Firewall (log_subtype Denied/Allowed), UTM (action drop/accept),
  pfSense/OPNsense filterlog (block/pass) - _bad_in_syslog already sees all of them; check each one's verdict words.

- Agents page too wordy (owner, 14 Dec, Manage > Agents): "the wording is too much again, probably needs adding to an
  'I' button too". Long hints there (renderAgents, index.html ~7389-7500): internal networks (~250 chars), auto-update
  (~250), plain-HTTP warning, per-kind install text (Windows .msi ~500, Group Policy ~340, MECM, Immich options,
  OpenWrt requirements/update/trouble ~250-330, pfSense/OPNsense ~240-420), legacy/drift/out-of-date warnings (~200-360).
  To do: one short line each, the rest moved unchanged into the existing `.tip` i-button (button.tip > span.tiptext);
  warnings keep a short visible line. Don't reword (his wording sheet covers these strings); move only.

- Wake button in a device's details doesn't say what sent it (owner, 14 Dec): after pressing it the button just reads
  "Sent"; where it went (since 1.134 "Sent through Rollcall and PC02", any that couldn't) is only in the button's
  title, so a hover on a PC and nothing on a phone. Otherwise only Rollcall's own log, and exc_note("wake|key") keeps
  who and when, nothing else. To do: a visible line beside/under the button after it's pressed ("Sent through
  Rollcall and PC02 at 17:13. Couldn't send it from SRV01."), errors shown there too instead of alert(); and the
  last wake kept on the device (who, when, sent from) and shown in its details, e.g. "Last woken 17:13 by Lee,
  through Rollcall and PC02", so it's still there after a reload. Same wording as the Tools page result.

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

- 1.134.0-test.1 (owner, 14 Dec): the dashboard opens quickly (/api/status took 10-15 s on the Overview's uptime
  line: bucket_coverage one pass, finished hours/days kept per device until History is cleared (Store.cleared), a
  lock so dashboards share one calculation, uptime_loop keeps it ready); Wake-on-LAN sent from Rollcall and up to two
  computers on the same network running Tools (wake_routes, never the target; reply says which sent/failed); Edit
  columns defaults to "Only in <tab>" (listed first), "In every tab" last.
