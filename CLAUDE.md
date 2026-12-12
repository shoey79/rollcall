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

- "i" buttons everywhere there's a lot of text (owner, 12 Dec): as done in a device's Add/Edit (`button.tip` with
  `span.tiptext`, aria-label "More about this"), do the same in Settings and anywhere else with long explanations
  under fields or sections; keep a short line visible where it's needed to make sense, move the rest into the "i".
- Ignores and exceptions (Manage menu, exBtn; code near "---- Ignores and exceptions") (owner, 12 Dec): every column
  heading sorts (click again to reverse; default stays longest-standing first); plus a device picker to show only
  chosen devices (tick a few, or a tab) without typing a search; and a Remove button on each row to un-ignore it or
  delete the exception (edit rights only, confirm first, recorded with who and when; ticking several to remove at once).
- Find software (Manage menu, swBtn; main.py software_search, /api/software) (owner, 12 Dec): before anything's typed,
  show the top 10 programs (on the most devices) as clickable chips/list; clicking one searches for it.
- Weak TLS section (owner, 12 Dec): the Weak TLS chip (JUMP tls: ["security"]) opens the Security tab, which has no TLS
  section (detail only in the check's line). Add "Old TLS and weak ciphers" to the Security tab and point JUMP at it:
  fine -> one line (TLS 1.0/1.1/SSL off, no weak suites, last checked); amber -> a row per protocol/suite/SSH algorithm
  (from checks.tls: protocols, suites, ssh.weak, openssl_min; how set: default/registry) with what to turn off, Ignore
  per row as elsewhere, Acknowledge covers all; weak_tls_ok or mode "show" -> still listed, noting it doesn't alert.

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

- Tools tab (owner, 12 Dec): move Settings' "Rollcall's own log and troubleshooting" group (group "logging"; the
  Look up a name / api/lookup tool) and Manage > Log (logBtn) into a tab of its own, with IT tools: ping, traceroute,
  DNS lookup (existing), plus other useful ones, e.g. port check (TCP connect / is it listening), HTTP(S) and TLS
  certificate check, SNMP get/walk test, Wake-on-LAN, subnet calculator, whois/reverse DNS, MAC vendor lookup.
  Run from Rollcall, or from a chosen agent/relay ("Checked from") for networks HA can't reach. Owner/admin only
  for anything that sends traffic; rate-limited; results not stored beyond the page.
  Wake-on-LAN (owner liked it, 12 Dec): magic packets don't cross routers, so for another site the agent there sends
  it (same relay route as "Checked from"). Plus a **Wake** button on a device's own page while it's off or paused,
  using the MAC Rollcall already knows (agent/SNMP/ARP), sent from Rollcall or that subnet's agent; edit rights,
  recorded with who and when.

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
  and clears this list. No full suite or CI wait for it (owner, 12 Dec): the code is what was tested before each
  test build and then run by the owner from pending. Instead a quick local check: `git diff` of the release commit
  touches only config.yaml's version, CHANGELOG.md and CLAUDE.md; config.yaml parses with version `X.Y.0` (no
  `-test`); CHANGELOG.md has "## X.Y.0 - date" and no "## Unreleased". If anything else is in the commit, run the full
  suite and CI as for a test build. Then push pending and push pending:main (a fast-forward).

- 1.131.0-test.1 (owner's queue, 12 Dec): compromise keys without versions/GUIDs/SIDs/long hex (compromise.nkey, KEYV 2,
  old normals re-keyed on load), signer change flagged ("resigned"); compact checkpoints the WAL before measuring;
  red alerts in 48 half-hour bars on the clock; uptime "Lowest" says "yesterday"; phone footer buttons in a 3-column
  grid; q:compromise tile sev "bad". Tests: test_compromise.py (updating apps, rekey), test_database.py (WAL).
- 1.131.0-test.2 (owner, 12 Dec): agent service posting (no WebSocket) kept acc/recent/run_at between posts (Live graph
  had one point, tiles "no history yet"); Live caption says "every minute" for posting. Test: test_agent_service.py.
