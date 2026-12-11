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
  Actions from Rollcall too (one device at a time BUILT in 1.130.0-test.5; still to do: many devices at once from a
  vulnerability, tab or search, and a progress page per action) (owner, 11 Dec; mock-ups sent: an Actions menu on the device plus a button by each fixable
  issue; choices "finish next time it's closed" / "close and reopen, warning the user N minutes first" / "only when
  nobody's using it"; many devices at once from a vulnerability, tab or search; a progress page per action): the same fixed actions started by IT from the device page, or for many
  devices at once (e.g. "Update Chrome on these 12"), sent signed to the agent service, which checks it against the
  action list as for a user's press. Owner/admin role only; confirm first; listed in the same history with who did it.
  Anything that closes a user's work (closing Chrome, restarting) offers "next time it's closed" or "now, with a
  message to the user first". Motivation: customer PCs where Chrome sits with an update waiting because Chrome is
  never closed (the new version is staged and only applies at its next start) or the machine is rarely used.

- Compromise check ("indicators of compromise"; owner, 11 Dec; design only, mock-ups sent): tripwires compared with
  each device's own normal (first run is the baseline; anything new amber until marked Expected, per device or
  "expected everywhere"; several changes on one device within an hour go red together). Off/on per part. Stages:
  1. BUILT (1.130.0-test.10). Persistence and security switched off: new services (7045), scheduled tasks (4698; hidden window / encoded
     command / Temp or ProgramData paths stand out), Run keys, startup folders, WMI event subscriptions, IFEO debugger
     entries, accessibility tools replaced (sethc/utilman), Defender exclusions (local vs GPO) and real-time/tamper
     protection off, firewall off, RDP newly on, WDigest UseLogonCredential=1 (red at once), new local admins,
     hidden/$-named accounts, dormant accounts signing in. Unsigned programs noted.
  2. BUILT (1.130.0-test.12, Windows agent 1.0.90: Get-WebFilesReport, own index web-index.json, rules on server,
     >20 changes in a root = "bulk" update note, unsent events kept in web-pending.json; Store.web). NOT YET: requests
     to a flagged page from IIS/Exchange logs. Web shells: new/changed .aspx/.ashx/.asmx/.php/.jsp under IIS sites, Exchange OWA/ECP, WordPress uploads;
     Exchange CUs and WordPress/plugin updates become the new normal; a few content rules (e.g. Request -> eval,
     base64_decode + assert) matched on the server; only name/size/time/rule sent, never contents. Requests to a
     flagged page from IIS/Exchange logs.
  3. BUILT (1.130.0-test.13, Windows agent 1.0.91: Get-PsRuleHits, $PsRules, ps_at/ps_next; Store.powershell).
     PowerShell script-block log (4104) matched on the device against a short rule list (encoded commands,
     download-and-run, credential dumping); only rule + time sent (4104 is never forwarded: $ElogNever).
  4. BUILT (1.130.0-test.13: badlist.py, badlist_loop, conns from agent 1.0.91, _bad_in_syslog in _file_syslog,
     Store.badip red; threatfox_api_key option). NOT YET: hashes of autostart programs; offline import of the lists;
     "Seen together" on the Overview; requests to flagged web pages from IIS logs.
     Known-bad lists (abuse.ch, free key): addresses matched with Sophos firewall syslog, devices' open connections;
     hashes with autostart programs. Daily download or offline import (Manage -> Offline data).
  Overview: "Possible compromise" box and tiles, plus "Seen together" (same address / times across devices).
  Honest limits in the docs: tripwires and a second opinion, not an EDR; SYSTEM-level attacker can tamper with the agent.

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
- Phone: no hover text on touch screens; any tap hides it (was queued). Test: test_new_look_fixes.py browser test.
- Messages straight away: on Send, forced run via the agent service; a follow-up run ~1 min after a reply carries a
  message (once per 10 min per agent) so "shown" comes back. Test: test_agent_service.py::test_a_message_goes_out_straight_away.
  1.130.0-test.2.
- Browser updates check (Windows agent 1.0.86): policy, tasks, services, staged update; Software tab box, Overview tile,
  Vulnerabilities says why. Test: tests/test_browser_updates.py. 1.130.0-test.3.
- Export/import fixes from the owner's move: HTTPS settings re-read after an import (plain HTTP came back on); passwords
  and keys optionally sealed with a passphrase (scrypt + Fernet); software/, secrets/, messages, Fire TV key, backup
  windows, discovery in the export; "may still need plain HTTP" skips devices already on HTTPS. Tests:
  tests/test_export_more.py, tests/test_tls_readiness.py. 1.130.0-test.4.
- Actions from Rollcall, one device (Windows agent 1.0.87): actions.py; option agent_actions (off, admins only);
  signed per device (sha256(token)[:16]) with expiry; agent's own fixed list, run by task "Rollcall Agent (actions)";
  Actions button + Update…/Restart…/Install waiting updates… buttons; history with Withdraw. Test: tests/test_actions.py.
  1.130.0-test.5.
- Browser updates box: Latest column (browserver.py): Google's version history / Microsoft's edgeupdates feeds every 6 h
  (browser_feed_loop, browser_versions.json), winget offline, raised to the newest on any device. Test:
  test_browser_updates.py::test_the_latest_version_comes_from_the_release_feeds. 1.130.0-test.6, feeds 1.130.0-test.8.
  Chrome = newest served release with fraction >= 0.2 (releases?filter=endtime=none), newer = "rolling"; devices only
  raise it without a feed. 1.130.0-test.11.
- Browser update action asks the updater via COM (Update3WebMachine: check, install), as About does; falls back to
  waking the updater (Windows agent 1.0.88). Test: test_actions.py::test_the_browser_updater_answers_when_asked_directly
  (Windows CI). 1.130.0-test.8.
- Exchange updates: vulns.py indexes MSRC Exchange fixes under "exchange/15.x.y" (MSRC_FORMAT 3; format 2 still
  loads); exchange_build from installed programs (file_ver of ExSetup), exchange_findings in extra_findings,
  exchange_update_check (amber: behind SU / newer CU / 2016-2019 ended; Ignore exchange:updates). Test:
  tests/test_exchange_updates.py. 1.130.0-test.9.
- Compromise check stage 1 (Windows agent 1.0.89, Get-IocReport every 15 min, sent on change by hash; compromise.py
  Store per agent in /data/compromise: baseline, new, states; Expected here / everywhere (agent_settings ioc_everywhere);
  wdigest/access red always; burst of 3 in an hour red; option compromise_check on). Security tab section, q:compromise
  tile. Tests: tests/test_compromise.py (agent part on Windows CI). 1.130.0-test.10.
- Passwords left in files: ignored findings (one by one or Ignore all) folded under "Show the N ignored". 1.130.0-test.13.
- Compromise check stages 2-4: web shells (agent 1.0.90), suspicious PowerShell 4104 rules and public connections
  (agent 1.0.91), known-bad addresses (abuse.ch) vs connections and firewall syslog. Tests: tests/test_compromise.py.
  1.130.0-test.12 (web), 1.130.0-test.13 (the rest). Rollcall's own tasks/service (cmd in ProgramData\Rollcall, or
  "Rollcall user step" running taskkill/browser) skipped and cleared: compromise.own(). 1.130.0-test.14.
- Compromise check: per-user services (Name_hex with a template Name in the list) skipped and cleared
  (per_user_base). 1.130.0-test.15. Also filtered in findings() (a quiet device sends no new list, so update()'s
  clean-up never ran). Test: test_old_per_user_entries_go_without_a_new_list. 1.130.0-test.18. Win32_Service doesn't
  list the templates, so WINDOWS_PER_USER names Windows' own (with a System32 program). 1.130.0-test.20.
- AMSI blocked agent 1.0.91 (rule regexes named attack tools): rules moved to compromise.WEB_RULES/PS_RULES, sent as
  resp["ioc_rules"] {v, blob(Base64 JSON), sig} when the agent's ioc_rules_v differs (Windows agent 1.0.92); agent keeps
  the blob, decodes in memory (Get-IocRules); web index re-reads on new rules. NEVER write attack-tool names in the
  agent: tests/test_compromise.py::test_the_agent_names_no_attack_tools. 1.130.0-test.16.
- Tabs: devices left out by hand (view "exclude": host keys, up to 500; tabMatch checks it first; × in the tab
  editor's preview). Test: test_new_look.py::test_a_tab_can_leave_devices_out_by_hand. 1.130.0-test.17.
- Agent check chips on device rows open Details at that check (data-jump -> JUMP). 1.130.0-test.15. JUMP had no mecm
  or tls: added; test_every_agent_check_has_somewhere_to_go guards it. 1.130.0-test.19.
- Events/Security Acknowledge on the device page: settings.unacked counted by the server (_recent), not from the 100
  newest history entries. Test: test_ip_change_and_acks.py::test_events_can_be_acknowledged_however_busy_the_log. 1.130.0-test.7.
