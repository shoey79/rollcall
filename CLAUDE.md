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

- One PC, several OSes, stage 1 (GitHub #29, tomvining; owner said go 24 Dec), 1.143.0-test.1: multiboot.py (Store in
  multiboot.json {"links": {other: main}}, combine/separate/forget, MAX_MEMBERS 4; running(): agent connected or most
  recent report within AGENT_FRESH, else first answering ping); Monitor.boot, boot_running (in check(): running -> on;
  others -> off, never alert; none -> main by its schedule, others quiet), boot_view (snapshot "boot"); delete_host
  forgets; POST /api/hosts/{key}/multiboot (editors). Page: bootOther/listedHosts (tabMatch, counts, overview, tabs),
  bootRunner (row status from the running OS), bootLine, bootBox on the device Overview. tests/test_multiboot.py.
- macOS agent 1.0.0 (owner, 24 Dec: "start on the Mac agent too"; he has a 2015 iMac), 1.143.0-test.1:
  agent/rollcall-agent-macos.sh (FreeBSD agent's talking-to-Rollcall code; agent_kind sh, os_family "linux" (Rollcall
  treats anything else as Windows), platform "macos"; sw_vers, sysctl, vm_stat, top, df -kPl (Data volume + /Volumes),
  netstat/ifconfig/networksetup, softwareupdate -l daily (count, Recommended = security), InstallHistory.plist
  last_patch, macsec (fdesetup, socketfilterfw, spctl, csrutil), launchd plist com.rollcall.agent in
  /Library/LaunchDaemons, /usr/local/rollcall). Server: MAC_AGENT_SCRIPT, SH_SCRIPTS, OPENSSL_SH, agent_os_key "macos"
  (os starts "macOS"), downloads/updates/auto_update/latest_mac_version; agents.py MACSEC check "Mac security",
  updates check for platform macos. Page: macOS tab and card. CI job "macOS agent (real Mac)". tests/test_macos_agent.py.
- Download and request apps (owner, 25 Dec: "SABnzbd, Sonarr, Radarr etc." + "Ombi"), 1.143.0-test.2: mediaapps.py (APPS:
  sonarr/radarr v3, lidarr/readarr/prowlarr v1, bazarr, sabnzbd (key in query; errors in the answer), ombi (Request/count
  needs the key; Settings/about optional), overseerr (Jellyseerr too); poll/parse/evaluate: amber for health
  warnings/errors, queue errors, folder < 5% and < 10 GB, SAB paused/failed in 24 h/warnings, Overseerr restart; red when
  unreachable). Service kind "media" (spec media:<app>, desc "media <app>"), presets <app>-api; Host ma_url/ma_key/ma_data
  saved flat as <app>_url/<app>_key (in HOST_SECRETS); key cleared on a move to another machine, check_media_keys asks
  again; snapshot "media" {app: url, key_set, data}. Page: MEDIA_APPS, mediaBox edit fields per ticked app, Apps tab
  (openMedia). tests/test_media_apps.py. Ombi's about page and Bazarr's health endpoint not checked against real apps.
- gpupdate in Actions (owner, 25 Dec), 1.143.0-test.3, Windows agent 2.1.8: ACT_GROUPS "Group Policy" [gp_refresh] (label
  "Group Policy update (gpupdate /force)"); Invoke-ActGpRefresh: computer as before, then signed-in users (explorer.exe
  owners) via a one-off task "Rollcall Agent (gpupdate users)" (GroupId S-1-5-32-545, /target:user /force /wait:120),
  run, 90 s, deleted. tests/test_gpupdate_action.py.
- Apps via the agent on localhost (owner, 25 Dec: SABnzbd on localhost only; Windows now, Linux "too"), 1.143.0-test.4,
  Windows agent 2.1.9, Linux agent 2.0.5: mediaapps REQUESTS/requests()/parse_answers (one reader for Rollcall's own
  polls and the agents' answers), local_target (localhost only, port + URL base, no dot-led segments), jobs_text
  ("rollcall-media/1" + app=;port=;base=;key= lines, sorted) + serial, clean_agent_reading. Host ma_via (<app>_via
  "agent"), ma_agent; Monitor.media_reply (HTTPS only, MEDIA_AGENT_MIN, why per app in _ma_why), media_in (report
  "media"; "update" asked hourly, last kept), media_agent_state (stale after MEDIA_STALE 20 min). Agents: fixed
  MediaApps/MediaRequests tables, read 127.0.0.1 then ::1, no redirects/proxy, right after the reply; answers in
  DataPath media-answers.json (no key) sent with the next report then removed. Page: fMaVia_<app> tick box, "Read by".
  tests/test_media_via_agent.py (incl. the Windows functions in pwsh).
- Tick box layout (owner, 25 Dec: "doesn't sit nicely"), 1.143.0-test.5: .snmpbox label.boxopt (the box beside its text;
  .snmpbox input made every input 100% wide).
- Fixes (owner, 25 Dec: apps via agent "dead"; an agent stopped after "Agent update: Cannot create a file when that file
  already exists"), 1.143.0-test.6, Windows agent 2.1.10: Get-MediaAnswers assigns ConvertFrom-Json first (5.1 gives a
  JSON array as one object), return ,$out; Invoke-AgentUpdate swaps with [IO.File]::Replace (retries 5 x 2 s, restores
  from .new/.old if the script went), skips while Get-AgentProcess finds another run, and runs before Start-ActionTask.
  tests/test_media_agent_windows.py (in the Windows CI job, Windows PowerShell 5.1).
- Localhost redirects (owner, 25 Dec: "redirected (HTTP 302)" with and without the URL base), 1.143.0-test.7, Windows agent
  2.1.11, Linux agent 2.0.6: Get-LocalAnswer / local_answer follow up to 3 redirects on 127.0.0.1/localhost/::1 (http or
  https, certificate not checked: the computer's own app), else return {"code", "body": "", "location"} (no query);
  mediaapps.redirect_why (login page -> "didn't take the API key"), a web page -> "check the URL base"; _fetch records
  Location too. Tests in test_media_via_agent.py and test_media_agent_windows.py.
- "Not needed here" for Same PC (owner, 25 Dec), 1.143.0-test.8: multiboot Store.hidden (in multiboot.json), hide/show_all;
  setting multiboot_offer (display; config.yaml, en.yaml, settingslib); boot_view {"offer": false} when hidden or off;
  POST multiboot {"hide"} / {"hide_all"} (saves the setting off); settings_post with multiboot_offer true -> show_all.
  Page: bootBox links "Not needed here" / "Hide on every device". test_multiboot.py.
- Icon list on phones (owner, 25 Dec video: Icon did nothing on his phone), 1.143.0-test.9: fIconBtn moves #iconGrid after
  the Icon field when narrow (max-width 760px: .iconrow stacks), after .iconrow otherwise, then scrollIntoView.
  tests/test_icon_picker_phone.py.
- Compromise check on Linux/macOS + Mac agent service + macOS tab (owner, 25 Dec), 1.143.0-test.10, Linux agent 2.0.7, macOS
  agent 1.1.0: compromise.py kinds launch/login/sshkey/sudo/profile (items), preload/root_users (red always),
  hidden_admins, unix states fw/selinux/apparmor/sip/gatekeeper/ssh/screenshare (STATES flag True = on is unsafe), unix
  ODD rules; main IOC_AGENT_MIN, resp compromise/send_ioc for linux+macos, compromise_view learning {os, need, old}
  (None for router/firewall agents). Linux ioc_report() (systemd wants, user units, cron, profile.d/rc.local, sudoers,
  authorized_keys fingerprints, ld.so.preload, uid 0, ufw/firewalld, selinux/apparmor); macOS ioc_report/ioc_part/
  ioc_reply (PlistBuddy RC_PB, ssh-keygen -lf, at/tabs, loginwindow hooks, profiles, dscl). Mac service: --live loop
  posting /agent/live every 30 s (Bearer token), run on {"run": true} (60 s gap), bye shutdown/stopped (live_stopping),
  exits when agent.sh changes; com.rollcall.agent.live plist via service_reply; service_config {"on"} for macos, never a
  relay. Page: osOf macos, BUILTIN macos tab, serviceSection mac. tests/test_unix_compromise.py; Mac CI steps.
- Mac installed applications (owner, 25 Dec), 1.143.0-test.11, macOS agent 1.2.0: APPS_JS (rcApps, run with osascript -l
  JavaScript; tested under node) from system_profiler SPApplicationsDataType -json (daily, /Applications mtime, or
  until sent) + brew info --json=v2 --installed as brew's owner (available when outdated); apps_part/apps_reply (hash32,
  send_apps). Owner's Mac is 10.15.8 (Catalina), not Monterey. IPv6 (addrs(): not fe80/::1/temporary). Mac logs: page
  polls GET agent-logs (202 pending); Monitor.logs_asked/agent_logs, mac_logs_wanted (MAC_LOG_WAIT 600 s); reply
  send_logs / live post "logs" -> $DIR/send_logs -> report "agent_logs" (newest 200 KB, js_in); live_run(force).
- #29 stages 2 and 3 (owner, 25 Dec: "Do 2 and 3 now before release"; tomvining: names/addresses may differ or match,
  Windows+Ubuntu+macOS each with an agent), 1.143.0-test.12: multiboot serial_of (placeholders out), macs_of (physical,
  not locally administered/multicast/zero), suggestions (same serial / shared MAC; not both reporting within AGENT_FRESH;
  not_same pairs in multiboot.json; PC size limit); Monitor.same_pc (30 s cache, off with multiboot_offer, hidden keys
  out), same_pc_view (snapshot "same_pc", editors), boot_view "suggest" / "pc" (every page of a PC); POST multiboot
  {"not_same"}. Page: #detOs osBar/osShort (tab per OS, keepDetTab), samePcHtml on the Overview, bootBox suggestions,
  bootPair. tests in test_multiboot.py.
- Rollout fix (owner, 25 Dec: the iMac took 45 min to update), 1.143.0-test.12: _rollout_allows waits 30 min for a server
  only if _rollout_has_servers(os). VMs never suggested as one PC (multiboot.is_vm, VM_OUIS).
- Uninstall a program (owner, 25 Dec: "UNINSTALL apps... VLC 32 and 64 bit"), 1.143.0-test.13, Windows agent 2.1.12:
  actions app_uninstall (idle/warn/now; UNINSTALL_FIELDS app/version/code/arch signed; ONE_AT_A_TIME, SOFTWARE_ONLY,
  ACTION_MIN 2.1.12), uninstall_entry (from the device's own software list; not per-user, not Rollcall); agent
  Get-UninstallKeyPath (HKLM 64/WOW6432Node by arch), Get-UninstallCommand (MSI /x /qn, QuietUninstallString, Inno
  unins###.exe /VERYSILENT, NSIS "Nullsoft" /S, else refuse), Invoke-ActAppUninstall (name+version must match, closes
  DisplayIcon's process, done when the key is gone). Page: Uninstall button in the Software list (data-appuninst).
  tests/test_app_uninstall.py (pwsh; also in the Windows CI job).
- Install an app (owner, 25 Dec: "safe applications... browsers, players, compression, password management"), 1.143.0-test.13,
  Windows agent 2.1.12: appupdate.CATALOG (id, name, group, installed-name prefix; checked against real winget manifests
  25 Dec: machine-wide silent installers only; Brave/Rufus no silent, Spotify/Teams per-user left out), catalog_entry,
  installed_as, resolve_install (x64 then x86); action app_install (now; APP_FIELDS signed; agent runs Invoke-ActAppUpdate);
  GET /api/hosts/{key}/app-catalog (admins). Page: "Install an app..." dialog (openAppInstall). tests/test_app_install.py.
- Email threats subject (owner, 25 Dec), 1.143.0-test.13: sophoslog.last_day mail top "subjects" (newest first); Overview
  email row small line adds the newest subject and "and N more". test in test_overview_more.py.
- Not yet tested or pushed (owner, 25 Dec: "DONT run tests just yet"), for test.14: Install an app headings (.instgrp) and
  Update/Reinstall labels; uninstall/install asked in Rollcall's own dialog (appAsk/appAskDlg; warn 5-60 min); details
  "app_actions" (Monitor.app_actions_view: SOFTWARE_ONLY actions on their way or finished in the last day) shown with
  appActState chips in the Software list and the install list. Latency section at the top of the Network tab (latencySect). Failed sign-in sources' reverse DNS (Monitor.ptr_names: cache 6 h, 2 s cap, 40 at once; host_details adds top[].source_name; page "= name").
