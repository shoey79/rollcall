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

- 1.135.0-test.1 (owner, 17 Dec: "work on 1 to 13", first 8): agent chip grey while off as expected
  (check_stale_agents); CBS-only reboot pending waits an hour (reboot_since, "Windows is finishing an update"),
  EdgeUpdate/GoogleUpdate PFRO skipped, *N prefix stripped; compromise.signed_known_good (Program Files/Windows +
  TRUSTED_SIGNERS) and loose_pattern for Expected everywhere; table graphs "tempRow:" ids; Remote Desktop button
  (rdp_target, /api/hosts/{key}/rdp, rdp_links/rdp_gateway settings, no_rdp per device, agent rdp_on from the
  compromise check); OS version / OS build tab conditions and OS build column; Settings sections with shaded heading
  bars (owner chose B); Exchange preferred server and cluster core group (pref, active_on, cluster_owner). Windows
  agent 1.0.97. Also: test_backup_windows time pinned (failed between 00:00 and ~06:00).
- 1.135.0-test.2 (owner, 17 Dec, items 9, 10, 13): app updates (appupdate.py: winget-pkgs manifest from GitHub raw,
  choose installer, action app_update signed with app/version/url/sha256/itype/args/proc, agent Invoke-ActAppUpdate
  checks SHA-256; settings app_updates + app_update_allow, Update button on the Software tab; py3-yaml in the image);
  patch follow-ups (patchfix.py, agent Get-FixSettings read-only list, Fix settings check, "Installed but not turned
  on" on the Vulnerabilities tab, ignore fix:<key>; not yet counted in the vulnerability view's device totals);
  read-only API #25 (apiv1.py on the agent port, api_enabled, keys in Settings > Dashboard and access > Read-only
  API, Swagger UI 5.36.0 bundled in web/swagger). Windows agent 1.0.98.
- 1.135.0-test.3 (owner, 17 Dec, items 11, 12): WireGuard PCs #24 (wgremote.py, admin /api/wg, Settings > Agents >
  WireGuard, Manage > Agents "Remote PCs over WireGuard"; private key and psk only in the zip and peer lines); device
  web page through its relay (webproxy.py, admin /api/hosts/{key}/web/{s443|p80}/..., per-device web_ports, signed
  "web" probe, agent service 1.8.0 ProbeWeb; Linux agent not yet). Windows agent 1.0.99.
- 1.135.0-test.4 (owner 17 Dec, couldn't find the WireGuard boxes): Manage > Agents'
  WireGuard note has a button opening Settings at wg_endpoint (the boxes are in the Settings dialog's Agents tab).
  Device web pages (owner: Xerox login "session expired"): device cookies now kept in the browser as rcw.<name> under
  the device's path (shim's document.cookie shows only those), page headers passed on (webproxy.to_device; never
  HA/Rollcall ones), PUT/PATCH/DELETE too. Agent service 1.8.1, Windows agent 1.0.100.
- 1.135.0-test.5 (owner 17 Dec): Turn on / Undo for fixes installed but not turned on (actions fix_on / fix_undo,
  signed fix=<key>, agent $FixTable and fix-undo.json, patchfix.FIX_ON for the confirmation, tested tick checked
  server-side, one device at a time; secure_boot no undo); fixes counted in the Vulnerabilities check detail
  (fixes_off, _with_fixes; still alerted by Fix settings only); device web pages through Linux agents (1.0.36
  probe_web); agent logs (probe kind "logs", allowed without relay; /api/hosts/{key}/agent-logs admin; Agent tab
  "Show the agent's logs"). WireGuard away from Home Assistant (owner 17 Dec): wg_rollcall_addr may be outside the
  tunnel (added /32 to the PC's AllowedIPs, wgremote.client_allowed), peer also as a standard [Peer] (peer_conf).
  Windows agent 1.0.102, service 1.8.2, Linux agent 1.0.37.
- 1.135.0-test.6 (owner 17 Dec: "3 in the last day" amber after agent updates): Get-ServiceRestarts skips the agent's
  own stops to update the service (svc_own, 7031/7034 within -1..+3 min), no svc_starts entry after a rebuild, and
  counts afresh from each new agent version (svc_starts_ver, svc_count_from). Windows agent 1.0.103.
  Also (owner 17 Dec): the tested tick is asked once per fix, then remembered (agent_settings fixes_tested {by, at}).

