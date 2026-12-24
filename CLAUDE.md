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

## Commits

- Commit as `shoey79 <55582766+shoey79@users.noreply.github.com>`, signed with the owner's Rollcall GPG key
  (now 45990661D0DBBB8A9EF54516602390EE2F292CA1, made 20 Dec; the key before it was lost when a workspace was rebuilt
  on 18 Dec, so 33 commits from 18-20 Dec went out as "Claude", signed with the workspace's own key).
- The key lives only in the workspace. Before the first commit of a session, check `git config user.name`
  and that the key is there. If it isn't, ask the owner before committing: he can attach his copy, or a new key is made
  and he adds it to GitHub. Never fall back to the workspace's default identity without telling him.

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

(none)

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

- Self Service (owner, 22-23 Dec: "build it", all stages at once), 1.141.0-test.1, Windows agent 2.1.0, tray 1.0.0:
  selfservice.py (rules, issues in plain words, software how, offers, policy_text, Store of cfg + presses in
  selfservice.json); Monitor.self_service_for in the reply (on: signed policy + issues/tools/software + one signed
  single-use offer per allowed kind, ordinary actions; off: {"on": false}), self_service_in (presses), self_service_page,
  self_service_view; /api/selfservice GET/POST admin only; Manage → Self Service window, device section. Targets:
  groups (server-side, new members automatic) + single hosts + "every workstation on a tab" (page adds keys). New
  actions gp_refresh, net_fix, sfc_scan, sc_install (SELF_ONLY; signed sc=<update name>), ACTION_MIN 2.1.0. Agent:
  Receive-SelfService (Test-SsPolicy), Install/Remove-SelfService (tray built by CSharpCodeProvider from Get-TraySource
  into Program Files\Rollcall, HKLM Run, event source "Rollcall Self Service", event-triggered task "(self-service)"
  running -Action SelfService), Write-SelfServiceStatus (ProgramData\Rollcall\SelfService\<SID>\status.json, only that
  SID + SYSTEM/Admins; passwords only for the matching profile), Invoke-SelfServiceRequests (requests\ only the SID can
  write; offer known, unused, signed, hourly limit, then queued in actions.json with source=self), presses in the
  report (self_service), actions_done skips source=self. Mock-ups: "Rollcall Self Service mock-ups" design.
  test.2 (owner, 23 Dec): selection easier to manage (Add tab / Remove tab, Clear all, Undo changes, search, chosen
  only; unsaved ticks kept through re-draws, ssDraft).
- Fix: hourly log clean-up in batches (owner's Rollcall stuck for minutes after a start, 23 Dec), 1.141.0-test.3:
  dbprune.py (committed batches of 5000 by rowid), prune_steps on the four log stores, _tick awaits between batches.
  tests/test_dbprune.py.
- Start-up order (owner, 23 Dec: "not starting checks until fully started, no clear-down until happy"), 1.141.0-test.4:
  background loops created after the listeners, then monitor.mark_up(watchdog) and run(); spread_first_checks (<=60 s);
  settled() = up SETTLE_SECONDS 120 + watchdog.calm_for() >= 60; hourly clean-up (start_cleanup, background task) and
  db_health_tick only when settled; history_days cut cleans up in the background; _agent_versions cached by mtime.
  tests/test_startup_order.py.
- Self Service icon straight away (owner, 23 Dec: "On (tray program 1.0.0)" but no icon), 1.141.0-test.5, agent 2.1.1,
  tray 1.0.1: Register-TrayTask (task "(self-service icon)", principal GroupId S-1-5-32-545, runs the tray in each signed-in
  session) + Start-TrayForSignedIn when turned on or the tray is rebuilt (old tray stopped first); removed with the rest.
- Compromise check leaves out the Self Service icon (owner, 23 Dec), 1.141.0-test.6: compromise._OWN_TRAY (exactly
  <drive>:\Program Files\Rollcall\RollcallTray.exe, task or run); own items of kind run cleared too.
- CyberPanel (GitHub #28, tomvining; owner approved 23 Dec), 1.141.0-test.7, Linux agent 2.0.1: agent cyberpanel()/cp_version
  (/usr/local/CyberCP/version.txt, /usr/local/lsws/VERSION), role "CyberPanel", ols_sites/ols_roots (httpd_config.conf
  virtualhost vhRoot + vhost.conf docRoot) in wordpress_sites; server cyberpanel.py, CP_FEED_PATH, _read_cp_latest
  (cyberpanel.net/version.txt, with the RD web catalogue), cp_latest, check "cyberpanel" (Ignore update:CyberPanel),
  Software tab section. Replied on #28 (owner approved). tests/test_cyberpanel.py.
- Immich API key on the dashboard (owner, 23 Dec: "Sure"), 1.141.0-test.8, Linux agent 2.0.2: Host im_key/im_key_managed
  (hosts.json immich_key in HOST_SECRETS, immich_key_managed); POST /api/hosts/{key}/immich_key admin only; immich_key_reply
  (only managed, Linux >= 2.0.2, fingerprint differs, via https/own_cert, signed immich_key_text + serial); agent reports
  immich_key_id, take_immich_key (signed with serial, CONFIG_PATH 0600). Device Immich section: API key row + imKeyDlg.
  tests/test_immich_key.py.
- SNMP memory/CPU limits + steadier acks (owner, 23 Dec: SPA alerts at each restart, "one value for both"), 1.141.0-test.9:
  UPS_LIMIT_KEYS mem_warn/cpu_warn (one decimal, 0 off), netvendor.evaluate(limits), nvLimitsHtml on the SNMP page; the
  ups-limits API merges (each form sends its keys); mem_link/mem_link_from_pct: one memory limit with the logs' "memfree"
  reading (MB free <-> % used via syslogreadings.mem_total_mb, cached 1 h); snmp_acks forgotten after ACK_GONE (3) readings.
- Fix (owner, 23 Dec: "needs Linux agent 2.0.2" on 2.0.2), 1.141.0-test.10: immich_key_view also takes the agent record's
  version and OS (the last report can be from just before the agent updated itself).
- Fix (owner, 23 Dec: still no Set button), 1.141.0-test.11: immich_key_view was in snapshot(), not details(); moved.
- 1.141 review fixes (owner, 23 Dec: "fix all 7"; review doc "Rollcall 1.141 security and performance review"),
  1.141.0-test.12, Windows agent 2.1.2 + tray 1.0.2, Linux 2.0.3, OpenWrt 2.0.2: S1/S3 Self Service root moved to
  ProgramData\Rollcall Self Service (Initialize-SsRoot: made with protected ACL, owner checked, old root removed),
  Initialize-SsUser (requests: WD + (OI)(IO)M only; link removed), Get-SsRequestFiles (no links), requests only read
  (Use-SsHandled; status.json "handled"; tray Requests.Tidy deletes), Remove-TreeSafe everywhere; S2/S5 New-AgentTempDir
  (DataPath\tmp\<guid>) for app_update, diskpart, omreport, tray build TempFiles; P1 gzip in no_store middleware
  (COMPRESS_MIN 2048; ingress strips Accept-Encoding and compresses itself); S4 read_head O_NONBLOCK + S_ISREG,
  follow=False for website files; S6 OpenWrt put() via $TMPD + mv, stale lock re-made. Tests: test_selfservice
  (links on Linux + Windows CI), test_app_update, test_compression, test_cyberpanel, test_openwrt_agent.
- Replication card side by side + timings (owner, 24 Dec), 1.141.0-test.13: more_cards replication kind "groups"
  (groups: name/check/total/bad/tone/tag/servers), ovGeneric renders .ov-groups; Agent run line drops unreported CPU/memory.
- Stranded router/firewall agents (owner, 24 Dec: pfSense 2.0.0 after Move now, firewall updates off; fetch failed via the
  outside address; rollcall.XXXXXX left in /tmp), 1.141.0-test.14, firewall agent 2.0.2, router 2.0.3: ca_waiting
  can_update = can check AND updates on (or update_now), updates_off flag; agent_version_check amber when phase new and
  ca_stale; router_update refused() logs why (hourly per agent); agents why() + "(HTTP code: reason)" on fetch failure,
  trap 'exit 1' INT TERM HUP, find tidy of own rollcall.?????? over 60 min. tests/test_agent_stranded.py.
- Defender card as a ring (owner, 24 Dec: "prettier"), 1.141.0-test.15: more_cards defender = ovlib.ring(crit/warn/ok)
  + fact rows (definitions today, 1-7 days, quick scan 7 days, real-time on).
- pfSense update check wordings (owner, 24 Dec: 2.9.0 showed no update; pfSense said 2.9.2 available), 1.141.0-test.15,
  firewall agent 2.0.3: updates() reads "X version of pfSense is available" and "Version X is available", "latest version";
  unknown rechecked hourly and logged. tests/test_freebsd_agent.py wordings.
- Firewall update amber (owner, 24 Dec), 1.141.0-test.16: agents.firewall_update_check (key "updates", WARN; Ignore
  update:<product>), ignBtn in the firewall section. tests/test_freebsd_agent.py.
- One disk forecast (owner, 24 Dec: card 12 days vs graph 155; "go ahead"), 1.141.0-test.17: overview._rate (weighted
  Theil-Sen, DISK_HALF_LIFE 10 days) in ovlib.disk_forecast (+since/cleanup/based_on_days); host_metrics uses it (90 days,
  any range); page says "Since the clean-up on …". tests/test_overview_cards.py.
- LAPS rotate now, pfSense stale update, Alerts higher (owner, 24 Dec), 1.141.0-test.18, Windows agent 2.1.3, firewall
  agent 2.0.4: action laps_rotate (Reset-LapsPassword; LAPS_ONLY/has_windows_laps: product "Windows LAPS", backup not none;
  in the device list, one device and many), LAPS section Rotate now; FreeBSD updates() rechecks when product_version
  changes (2nd UPDCHECK line "installed X"); clean_firewall drops "available" <= installed (_fw_ver); ovNewHtml(alertsPanel)
  puts Alerts above Keep an eye on. tests/test_laps_rotate.py, test_freebsd_agent.py.
- Failed-logon filter by process (owner, 23 Dec), 1.141.0-test.2: agents.LOGON_FILTER_FIELDS + "process",
  logon_process() from the end of "via" (no agent change); form prefills it; "covers anyone" warning only when account
  and process are both empty. tests/test_logon_filter.py.
  Design notes kept from the request (owner, 11 and 22 Dec; actions are run by the actions task, not the service):
    Self-service on Windows workstations (owner, 11 Dec; design only so far, mock-ups sent): a Rollcall icon by the clock
    (green/amber/red) opening a list of this computer's user-fixable issues, in plain words, with Resolve buttons; things
    only IT can fix say "IT has been told"; nothing sensitive ever shown (security, domain, vulnerability detail), except
    password files below. A small per-user tray program; actions done by the existing agent service (SYSTEM), which accepts only
    "action X for issue Y" from a fixed list in the agent, checked against a signed per-device list from Rollcall. Off by
    default; on per tab/device with chosen actions; workstations only (never RDS/shared servers); every press reported and
    listed on the device ("jsmith started Windows updates"); rate-limited. Stages:
    1. Status only: icon and list, no buttons.
    2. Safe actions: updates via MECM client cycles (Windows Update where no MECM), restart when one is waiting,
       Chrome/Edge updaters (then close and reopen), Defender definitions / quick scan.
    3. Software: open Software Center at the app, winget for known apps, admin-approved download links only.
    (Optional later: Rollcall messages shown in the icon's window.)
    Added (owner, 22 Dec; mock-ups updated in the "Rollcall Self Service mock-ups" design):
    - Targeted rollout: admins choose which computers get the tray program (whole tabs, groups or single computers);
      the agent installs it on those and removes it from any taken off; one pilot computer tries each new version first,
      as agent updates do; optional "add new computers on these tabs automatically". RD/shared servers never offered.
    - Passwords in files: the user is told, as admins are, which of their files hold passwords: where they are, never
      what's in them (no contents, no redacted values), with "Show files" (opens the folder). ONLY files in the signed-in
      user's own profile; anything elsewhere (shared folders, other profiles, system locations) is for admins only.
    - Tools tab: Windows' own tools in one place, each one button run by the agent service, only those IT turns on, each
      press limited and listed: quick virus scan, update virus protection, check for updates (Windows and Software
      Center), get the latest settings from IT (policy refresh), fix the network connection (renew address, clear DNS
      cache), check system files (SFC scan only; repairs left to IT), restart.
    How each app is updated (owner, 11 Dec): the agent reads the app's own update policy (e.g. Google Update turned off by
    GPO/Intune) and asks the ConfigMgr client (root\ccm\ClientSDK: CCM_SoftwareUpdate for third-party catalogue updates,
    CCM_Application for app deployments) what's available. Self-updater off and published in Software Center: "Install
    from Software Center" (that deployment, maintenance windows respected) or open Software Center at it; not published:
    "an update is on its way from IT", no button; neither: "IT has been told". IT sees the gap: "Chrome 158.x fixes 6
    CVEs; below it 24 devices; available in Software Center 0 (not published yet)", then devices still to install. Per-app
    override on the Self-service tab: detect / updates itself / Software Center only / never by users.
    Actions from Rollcall: one device at a time released in 1.130.0; many devices at once built in 1.131.0-test.5.
