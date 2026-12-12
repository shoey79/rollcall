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

- Choose the device list's columns (owner, 12 Dec): an "Edit columns" control on the list (the table with Status, Name,
  IP address, Uptime (24h), Latency, Last check, Since): add, remove and reorder columns, kept per person (UI_PREFS, like
  the new/classic look) and optionally per tab. New columns to offer, e.g. agent version (his example: without going into
  Agents), agent service version, OS, last agent report, group, make/model, signed-in user, CPU/memory now, disk free,
  pending updates/restart, compromise check, uptime since boot. Sortable like the rest; hidden on phones as now.

- Load the vulnerability lists lazily at start (owner, 12 Dec): not done yet, on purpose. 1.131.0-test.8 measures it
  (start-up logs seconds and MB read; rcio on the Rollcall card). Only if that shows it's heavy.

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
- 1.131.0-test.3 (owner's queue, 12 Dec): Ignores and exceptions: each row has "undo" (exceptions_report add(undo=)),
  Monitor.undo_exception + POST /api/exceptions/remove (opt lists via live.save, log rules admin for drop), sortable
  headings, device picker (tabs that narrow, "every device" toggle), tick + Remove ticked; Find software top 10
  (software_top, /api/software/top, versions/parentheses stripped); Security tab "Old TLS and weak ciphers" (JUMP tls),
  per-item ignore tls:proto|/suite|/ssh|/openssl| (IGNORE_KINDS, tls_check ign); JUMP vulns -> ["vulns"]; "i" tips:
  tipText/tipify/firstSentence for Settings help and intros, dialog subtitles and plain long hints; tips show on
  keyboard focus only. Tests: test_exceptions_report.py, test_tlsscan.py, test_new_look.py (jump sections).
- 1.131.0-test.4 (owner's list, 12 Dec): Manage -> "Log and tools" (alDlg, logBtn kept): tabs Log (+ log_level select,
  Settings "logging" section hidden), Ping, Traceroute, Port, Web page, DNS (+rdns), Whois (RDAP via rdap.org), SNMP,
  Wake-on-LAN, Subnet, MAC maker (IEEE oui.csv, /data/oui.csv.gz, 30 days). tools.py; POST /api/tools/run (admin, but
  subnet/mac for editors; 30/min each), GET /api/tools, POST /api/tools/allow (admin: agent_settings hosts[k].tools ->
  relay on with udp 161 + tcp 443), /api/hosts/{key}/wake and /wake-mac (wol_mac by hand); Monitor.probe_via,
  live_ws_for, answers_probes, wake_macs (wired NICs), wake_route (HA's networks, else a live probe-answering agent on it);
  host "wakeable" -> Wake button on the device page. Agent service 1.6.0 / Windows agent 1.0.93 / Linux 1.0.33: probe
  kinds "trace" (hops) and "wol"; clean_probe passes hops. Tests: test_tools.py (incl. the real C# service), test_roles.
- 1.131.0-test.5 (owner's list, 12 Dec): Actions on many devices (Manage -> manyBtn, manyDlg): actions.py batches
  (add_many, batch_items/counts, cancel_batch; KEEP 3000; BATCH_MAX 500), GET /api/actions/devices, POST /api/actions/many,
  GET /api/actions/batches[/{id}], POST .../cancel (admin); picker: Suggested (MANY_SUGGEST from checks), All that can,
  search, tabs, ticks; progress page every 10 s; Earlier requests. Tests: test_actions_many.py, test_roles.
- 1.131.0-test.6 (owner's list, 12 Dec): compromise remainder. Windows agent 1.0.94: items carry h (SHA-256) and p
  (Resolve-IocFile, Get-IocHash, ioc-hashes.json cache, 400 new/run, 64 MB max); Get-WebHits (flagged pages from
  web-index.json -> URL via appcmd vdirs, site log dir via appcmd site /config, last 7 days, 45 s) -> report "webhits"
  hourly (state webhits_at). Add-on: badlist hashes (ThreatFox sha256_hash, MalwareBazaar recent.csv via the same key,
  kept 30 days; known_bad.json "hashes"); Store.badfile / web_hits / d["hashes"]; Monitor.bad_files, recheck_bad_files,
  load_badlist; seen_together (same together_key on 2+ devices within 24 h) -> snap["together"] (editors) -> Overview
  panel; offline bundle carries known-bad.json (clean_badlist). Tests: test_compromise_more.py (Windows: IIS log test in CI).
- 1.131.0-test.7 (#23, tomvining, 12 Dec; reply posted on the issue, update it when the build is out): Host.any_addr
  ("Up if any address answers", fAnyAddr under Other addresses) and via_addr: main ping fails -> ping each ping:target
  in turn; first answer = up, latency from it; check_services: target addresses not answering -> MAINT "info" (greyed,
  no alert), main-address tcp/http go to the answering IP; via shown in subLine. Direct checks only (not agent/relay).
  Test: test_any_address.py. Owner prefers fewer test builds (12 Dec: Home Assistant rebuilds on each push).
  Also in test.7: whois via IANA bootstrap (tools.rdap_base, data.iana.org/rdap/*.json, a day) straight to the registry,
  UA header, rdap.org fallback (rdap.org gave 403); wake_macs/agent_networks read checks.nics["adapters"] (Monitor.nic_list);
  MAC maker: OUI_UA header, Wireshark manuf fallback (manuf_to_csv) after the IEEE's 418.
- 1.131.0-test.8 (owner, 12 Dec): .tiptext display:none!important (Settings bool rows showed it); Wake leaves out VMs
  (Monitor.is_vm: report "virtual"); Linux actions: Linux agent 1.0.34 (LINUX_ACTIONS updates_scan/install/security,
  restart idle|warn; action_bad/action_text, receive_actions, actions.json, --run-actions runner with flock, apt/dnf/yum/
  zypper, actions_done in report); add-on actions.OS_ACTIONS, MIN_LINUX, agent_os, why_not per action, updates_security;
  rcio.DiskIO (/proc/self/io per minute, a day, doing() labels on vuln load/quick_check/compact/export/offline; warn
  >50 MB/s) -> db_health.io -> Rollcall card + Database "Rollcall's own disk reads". Tests: test_linux_actions.py,
  test_rcio.py, test_tools.py (VMs), test_actions*.py updated.
