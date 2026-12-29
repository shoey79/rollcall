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

## Building and testing (owner, 28 Dec)

- Issues found and requests made are built and committed straight away, but not tested (no full suite, no CI) and not
  pushed to pending until the owner says so ("test and push"). Then test everything waiting together, as one test build.

## Changelog entries for GitHub issues

- When a change comes from a GitHub issue or request, link the issue in its changelog entry and thank
  the person who raised it, e.g. `([#4](https://github.com/shoey79/rollcall/issues/4), thanks to
  [name](https://github.com/name) for the request)`. Their GitHub username is public, so it's fine to use.
- Don't write a bare `@name` in commit messages (it notifies them); link the profile in the changelog instead.

## Changelog formatting

- Don't note who asked or when, e.g. "(owner, 25 Dec)" (owner, 27 Dec). Only an outside requester is named and thanked,
  as above.
- Leave a blank line between changelog entries (each top-level `- ` bullet), so changes don't run together.
  Sub-bullets under one entry stay together.

## Queued changes

Small changes the owner has asked for, to include with the next bigger release (not on their own).
Remove each line once it's released.

(none)

## Requested features (not started)

Owner, 26 Dec ("I quite like them all"), from Claude's list (1-3 and 6 built, see below). Owner, 28 Dec: "1&2, bin off 3
and 4 for now" (scheduled actions and the monthly report next; webhooks and the status page dropped for now).
(both built, see below)
Dropped for now: 7. outbound webhooks; 8. read-only status page for staff.

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch;
main stays the released version.

**The owner runs `pending` himself** (since 11 Dec): his Home Assistant installs the add-on from
`https://github.com/shoey79/rollcall#pending`, so every push to pending reaches his Rollcall and, through it, his
agents (staged rollout as usual). So:
- **CI's real-Mac job** (owner, 26 Dec: slow) runs only when the Mac agent or its tests changed since pending (or a push
  touches them), and for pull requests and the weekly run. `gh workflow run tests.yml --ref <branch> -f mac=yes` forces it.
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

- GP audit policy bursts as one line (owner, 28 Dec), 1.147.0-test.1, Windows agent 2.1.20 (suite + CI passed 28 Dec): Get-SecurityReport folds 4719 by SYSTEM / the computer account into one item a minute (gp, count, subcats from
  the message's Subcategory line); agentlib.gp_audit_burst keeps them from alerting. tests/test_gp_audit_burst.py.
- Shell agents lost every "r" on macOS/FreeBSD (owner's Mac log, 28 Dec), same test build: js_in/js used sed 's/\r//g',
  which BSD sed reads as the letter r; CR now removed by tr. Mac 1.2.2, FreeBSD 2.0.6, OpenWrt 2.0.5.
  tests/test_sh_js_portable.py (no \r or \t in sed patterns).
- Schedule and alerts tab tidied (owner, 28 Dec), 1.147.0-test.2 (suite + CI passed 28 Dec):
  each option's explanation moved into an "i" tip; the Port/web hint is the tip on "Tell it's up by".
- Email for new pending agents (owner, 28 Dec), same test build: agent_pending_notice calls
  email.alert(level info, cat agents) for each new request. tests/test_pending_agent_email.py.
- Turn off old TLS (owner, 28 Dec: "used IISCrypto ... best practice options"), same test build, Windows agent 2.1.21: tls_harden / tls_undo actions; agent's Get-TlsHardenSet (IIS Crypto Best Practices, suite order left
  alone), written with .NET (key names have "/"), old values in tls-undo.json; Undo restores only those exact values.
  Get-TlsReport reads ciphers with .NET too, and reports hardened / restart_pending. tests/test_tls_harden.py.
- App update fallback (owner, 28 Dec: PowerShell 7.7 is MSIX only), same test build:
  appupdate.resolve_usable falls back to the newest same-major version with a runnable installer (versions from the
  GitHub API, only then, kept 6h); have = installed version (page, deployments, Self Service). tests/test_app_update_fallback.py.
- Feature updates (owner, 28 Dec: Pro 24H2 PC got nothing; "an action to start the feature update"), 1.147.0-test.3,
  Windows agent 2.1.22 (suite + CI passed 28 Dec): agent Get-FeatureUpdateReport (PCs: edition, version,
  appraiser TargetVersionUpgradeExperienceIndicators, update policies, free space, TPM, Secure Boot); agentlib
  feature_update_check (oslife end dates) and feature_update_blockers; fu_install action: blockers first, then WUA
  Upgrades category, else (not WSUS/MECM) the Windows 11 Installation Assistant from Microsoft's fwlink, run only when
  Authenticode-valid and signed by Microsoft Corporation. Vulnerabilities check notes an ended release. Untested on a real
  PC: the Installation Assistant's switches and the WUA Upgrades search. tests/test_feature_update.py.
- Feature update on unsupported hardware (owner, 28 Dec: E5-2690 v2, CpuFms; asked for the MoSetup key, which only
  helps media setup), 1.147.0-test.4, Windows agent 2.1.23 (suite + CI passed 28 Dec): $FuEkb / agentlib.FU_EKB {24H2: KB5054156
  -> 25H2}; Install-FuEnablement finds it in the Update Catalog (Search.aspx, DownloadDialog.aspx), Microsoft host and
  Authenticode checked, wusa /quiet /norestart. Hardware verdicts don't block when an eKB applies; own-version target
  (GE24H2 on 24H2) skipped. Also the dialog's "idle" wording for fu_install. Catalog parsing untested (blocked here).
- Feature update tied to end of life (owner, 28 Dec: Windows 10 kept on purpose still alerted), same test build (tested): main sets featureupd OK with "Not alerted: <why>" when vuln_skipped(h); reasons grouped by verdict; own-version
  skip only on Windows 11 (build 22000+); "Windows 10/11 <edition> <version>" in the detail.
- 26H2 enablement package (owner, 28 Dec: "confirm the required information and build it"), same test build, Windows
  agent 2.1.24 (suite + CI passed 28 Dec): KB5121794 (support.microsoft.com/help/5121794) applies to 24H2 and 25H2, needs
  KB5124010 (Sept 22, 2026, .9546) or later; agent reports ubr; $FuEkb / FU_EKB lists per version, first that fits
  (24H2: KB5121794 -> 26H2 at .9546+, else KB5054156 -> 25H2; 25H2: KB5121794).
- Enablement packages from fixed CDN addresses (owner, 28 Dec: "KB5121794 (x64) wasn't found in the Microsoft Update
  Catalog": Microsoft doesn't list eKBs there), 1.147.0-test.5, Windows agent 2.1.25 (suite + CI passed 28 Dec): $FuEkbFiles has
  each KB/arch's catalog.sf.dl.delivery.mp.microsoft.com address; SHA-1 from the file name checked, then Authenticode.
  KB5054156 now needs .5074 (its prerequisite).
  Agent's Get-FuBlockers groups versions by reason (the 21H2 result was cut off).
- Upgrade from your ISO (owner, 28 Dec: 21H2 VM on the unsupported CPU; "Opt 1 is good", MoSetup key reliable for him),
  same test build, Windows agent 2.1.25 (tested): fu_iso action (ONE_AT_A_TIME; signed sha256 + size, agent's
  Get-ActionText matches byte for byte); ISO uploaded in 1 MB pieces (deploy_upload kind=iso, ISO 9660/UDF magic at
  0x8001, ISO_MAX 12 GB), kept as packages/windows-iso/windows.iso, meta in agent_settings["fu_iso"]; /agent/fu-iso
  serves it (approved, HTTPS, fu_iso on its way, Range); agent Save-PinnedFile streams with resume, SHA-256 checked,
  MoSetup key set, Mount-DiskImage, setup.exe Microsoft-signed, /auto upgrade /quiet; ISO removed after 3 days.
- ISO must keep apps and files (owner, 28 Dec: "if the wrong language ISO is uploaded..."), same build line, 1.147.0-test.6
  (suite + CI passed 28 Dec): Test-FuIsoFits (lang.ini [Available UI Languages] vs Nls\Language InstallLanguage; install.wim/esd
  images by architecture and EditionId, skipped if unreadable), then setup /compat scanonly waited for (C1900210 to go
  on; C1900204 etc. said in words), dismounted on any stop. /auto upgrade only, never dataonly/clean.
- Short-lived reboot pending with Edge's update (owner, 28 Dec: "I thought this was resolved"), 1.147.0-test.7 (suite + CI
  passed 28 Dec): the 15 Dec hour's grace was skipped because reboot_packages held Edge's Windows Update item; agentlib
  NO_RESTART_UPDATES (Edge, WebView2, Defender definitions, MSRT) don't count; evaluate returns reboot_finishing, set on
  the kept report for the page ("Not yet: Windows is finishing an update"). tests/test_reboot_no_restart_updates.py.
- Media library (owner, 28 Dec: "a sort of DML ... central location ... used by the agents"; "navigating away stopped the
  upload"; "a cancel button too"), same test build (suite + CI passed 28 Dec): agent_settings["media"]
  items {id, name, size, sha256, by, at} at packages/media/<id>.iso (20 max, ISO_MAX each); media_uploads {token: name,
  size, by, at} for unfinished uploads (kept 7 days; deploy_upload's 6-hour clean-up skips them; iso pieces only for a
  registered upload, never past its size); /api/media (list, finish), /api/media/{id} DELETE, /api/media/uploads POST and
  /{token} DELETE (Cancel/Discard). test.5/.6's single ISO moves in on first use. fu_iso takes body.media (or the only
  ISO); /agent/fu-iso serves the item whose sha256 its live fu_iso names (Monitor.media_lookup). Page: Manage → Media
  library, a bar at the bottom with Cancel that survives views, beforeunload warning, Carry on (same name + size).
  tests/test_media_library.py.
- Media library: long ISO names (owner, 28 Dec: a 9 GB Windows 11 ISO refused as "Choose an .iso file"), 1.147.0-test.8
  (tested with test.9): the name was cut to 80 characters before the ".iso" check; now checked first and shortened keeping
  ".iso" (76 + 4), the page's Carry on compares the same way; the size error says the size.
- Media library uploads in parallel (owner, 28 Dec: "only getting 50mbps on a 10gbps link"; then "Failed to fetch" at 2.7
  of 8.8 GB and Carry on didn't move), 1.147.0-test.9 (suite + CI passed 28 Dec): POST
  /api/media/uploads/{token}/piece?n= writes each 1 MB piece at its place (pwrite), incoming/<token>.got one byte a piece
  (made at start, or from an in-order test.7/.8 upload's size on first GET /api/media/uploads/{token}; never while pieces
  arrive); finish needs every piece. Page: 6 at once, each retried 5 times with a pause, 2-minute timeout, speed shown.
  deploy_upload back to installers/transforms only.
  Cancel (owner: "doesn't work": it waited for a hung piece) aborts the pieces in flight (ML.up.acs) and hides the bar at
  once; checked in Node with a fake server: normal, a flaky piece retried, Cancel during a hung piece.
- Media library: 12 pieces at once, speed now and on average, retries counted (owner, 28 Dec: 6 gave ~300 Mbit/s, then
  an average of 100), 1.147.0-test.10 (suite + CI passed 28 Dec).
- Scheduled actions (owner, 28 Dec: "1&2" of the list), same test build (tested): schedules.py
  (clean, next_run in HA's TZ, describe, record); agent_settings["schedules"] (50 max); Monitor.schedule_tick in the
  minute block (due -> schedule_run -> add_many source "Scheduled: <name>"; over LATE=1h late -> "Missed"), action_why_not
  moved onto Monitor (one rule for by hand, many and scheduled); /api/schedules GET/POST, /{id} DELETE, /{id}/run (admin).
  Targets: group (h.group, at run time) or device keys. Actions: schedlib.ACTIONS (no app/WordPress updates yet).
  Page: Manage -> Scheduled actions (schDlg). tests/test_schedules.py.
- Monthly report (owner, 28 Dec: "1&2"), same test build (tested): report.py (Store at
  report.json: months {days, hosts {up, down, outages, longest, checks {updates/featureupd/backups: [ok, bad]}}, actions,
  admins}, 13 kept; build(); a small PDF writer, Helvetica WinAnsi, tables carry over pages; email_html). Monitor
  report_day / report_roll (after 00:05 HA time, first time back min(31, history_days)) / report_now (checks not green,
  cert services due in 60 days, _slow_cards vulns) / report_make / report_send / report_tick (on the 1st at settings.time,
  once: data["sent"]; turning on sets sent to last month). emailer.send(attach=[(name, bytes, type)]) for SMTP and Graph.
  /api/report, /pdf?month=, /email?month=, /settings (admin). Page: Manage -> Monthly report (repDlg).
  tests/test_monthly_report.py. Sample PDF looked at (2 pages, made-up data).
- Uploads wait out outages (owner, 28 Dec: "failed again at 7.4GB but it has resumed"), same test build (tested;
  Node simulation: ok, flaky, outage of 7 failures, refused piece, cancel): a piece is retried until it goes (pause 2 s
  growing to 60 s, the bar says when), stopping only for 400/401/403/404/413/507 or Cancel. A piece that can't be saved
  (owner: stopped at 7.9 GB) is logged; a full disk answers 507 "Home Assistant's disk is full".
  Pieces saved one at a time on Monitor-free media_writer (1-thread executor), not to_thread (owner: HA VM on an HDD froze,
  disk at 100%, ~10 MB/s): kept the shared pool free for the database and pages.
- Actions with nothing to do greyed out (owner, 28 Dec: "when an action has been performed and worked, the button should
  not be clickable... or for WoL if it's a virtual"), 1.147.0-test.11 (suite + CI passed 28 Dec): build_app _action_done
  (wol_on from nics wol/wake_armed, bl_backup from bitlocker_key_check OK, tls_harden/tls_undo from checks.tls.hardened);
  actions_list "done" per action and PHYSICAL_ONLY hidden on VMs; page disables with the reason. tests/test_action_nothing_to_do.py.
- Shut down (owner, 28 Dec: "require a code generated in the same way as a stats reset"), 1.147.0-test.11 (suite + CI passed 28 Dec;
  own tests pass), Windows agent 2.1.28, Linux 2.0.8: actlib "shutdown" (idle, warn), CODE_ACTIONS, Confirm (6 digits,
  per admin id + action + sorted keys, once, CONFIRM_SECS 180); POST /api/actions/confirm (admin); actions_send and
  actions_many need ticket + code; ACTION_MIN_LINUX (why_not no longer applies Windows minimums to Linux); done ->
  start_maintenance(30 days, until back, "Shut down from Rollcall"). Agents: Invoke-ActRestart -Shutdown (/s),
  act_restart(off=True) (-h). Page: actCode() prompt. Not in schedules. tests/test_shutdown.py.
- Remote control (owner, 28 Dec: "remote control the device ... notifying any active users"; "Built into the agent";
  "Notify, and show while on"; "an option that needs to be turned on in the settings"), 1.147.0-test.11 (suite + CI passed 28 Dec; own
  tests pass): remote.py (sessions, open_message signed "rollcall-remote/1\n"+p {sid, kind, by, device, expires},
  clean_in / clean_out); opts remote_control (off); Monitor remote_why / remote_start / remote_to_agent /
  remote_from_agent / remote_end / remote_tick; live_post reply "remote" for a Mac; /api/remote POST + GET,
  /api/remote/{sid}/ws (opener's uid only), /agent/remote (Mac poll). Page: Remote button, rcDlg. Agents: Linux 2.0.8
  RemoteSession (pty bash; X11 import/ffmpeg + xdotool); Windows 2.1.28 service 1.9.0 (PowerShell -Command -; screen
  helper = the service exe --screen <pipe> started as SYSTEM in the console session via CreateProcessAsUser, pipe ACL
  SYSTEM only, CopyFromScreen + SendInput on the input desktop, red banner form); Mac 1.2.3 (remote_spawn checks the
  signature, device tag, expiry; --remote polls /agent/remote; zsh via fifo; screencapture + sips; JXA CGEvent).
  Untested on real machines. tests/test_remote_control.py (mono compiles the service source).
- ISO upgrade signature failure (owner, 28 Dec: "Not run: it didn't have a good signature for this device"), for
  1.147.0-test.11 (suite + CI passed), Windows agent 2.1.28: Receive-RollcallActions kept only listed fields; fu_iso's sha256/size (and sc_install's
  sc) were dropped, so the actions task's second Test-ActionGood failed. Now every scalar field is kept.
  tests/test_actions.py::test_every_signed_field_is_kept_for_the_actions_task (PowerShell).
- Upgrade from its DVD drive (owner, 28 Dec: "mount the ISO via the Virtual Optical drive and then have Rollcall look
  for that mounted ISO"), 1.147.0-test.11 (suite + CI passed 28 Dec), Windows agent 2.1.28: fu_disc action (idle, now;
  ONE_AT_A_TIME); agent Find-FuDisc (Win32_LogicalDisk DriveType=5 with setup.exe and sources\install.wim/esd),
  Invoke-ActFeatureDisc; Invoke-FuSetup shared with fu_iso (signature, Test-FuIsoFits, /compat scanonly, upgrade; $Release
  dismounts the ISO). Report's disc {drive, version}; page shows it in Feature update. Manage menu two columns, same build.
- Multi-boot row (GitHub #31, tomvining: "showing as Up ... but Paused or off"; macOS running, main entry Ubuntu), for
  1.147.0-test.11 (suite + CI passed 28 Dec): rowHtml takes uptime, history, svcChips, latency, last check, since and the
  name/Details links from bootRunner(h) (the running OS); status already did. tests/test_multiboot.py.
- Defender quarantined agent 2.1.28 (owner, 29 Dec: HackTool:PowerShell/PoshKeylogger.A on RollcallAgent.ps1.new), for
  1.147.0-test.12 (owner, 29 Dec: "target specific tests to get this out as quick as possible": 143 targeted tests passed; no full suite, no CI; owner scanned 2.1.29 with Defender: no threats): MapVirtualKey removed (wScan unneeded); Windows agent 2.1.29, service 1.9.1.
  tests/test_remote_control.py::test_keyboard_calls_keylogger_signatures_look_for. Defender on GitHub's runners is off
  (Provider load failure), so it can't be checked in CI; ask the owner to scan a candidate with MpCmdRun.
- Update didn't install alerts (owner, 29 Dec: "an alert also needs to be triggered"), same build: rollout_sent records
  agent_settings["update_fetched"][agent id] for every agent; update_watch (from the report handler) alerts once per
  version 90 s on if still older (agent's update_error reason, Windows 2.1.29 update-error.json), _rollout_failed(why)
  for the pilot; "agentupd" amber check while alerted. Defender detections dealt with: defender check amber for 24 h
  (ids for acks); Rollcall's own files red notification. tests/test_update_watch.py.
- Defender "dealt with" acknowledgeable (owner, 29 Dec: "I see no option to acknowledge the Defender alerts"), for test.13
  (NOT YET TESTED; own tests pass): acknowledge_check allows defender while AMBER (ids = defender_dealt_ids), red still
  refused; page noAck(x) on the device page, summary and Overview list. tests/test_update_watch.py.
- Remote screen black (owner, 29 Dec: "a little...blank"; "Disconnect button feels like a placebo"), for test.13 (NOT YET
  TESTED; own tests pass), Windows agent 2.1.30, service 1.9.2: RcNative.ActiveSession (WTSEnumerateSessions: console if
  WTSActive, else first active RDP session); helper "N" notes (blank picture from sampled pixels, capture errors) ->
  remote_note -> page rcNote; rcEnd() shows "Disconnected" + Connect again. tests/test_remote_control.py (frame + note
  through Rollcall). TLS harden greyed out when tls_check is OK (owner: set by GPO). tests/test_action_nothing_to_do.py.
  Ctrl+Alt+Del (owner: "impossible to do anything" at sign-in), service 1.9.3: page "cad" -> service
  RcNative.SendCtrlAltDel (SoftwareSASGeneration set to 1 only around SendSAS(false), old value put back or removed);
  helper SetThreadExecutionState(ES_CONTINUOUS|ES_DISPLAY_REQUIRED) + a zero mouse move to wake the display.
  Command line not announced (owner, 29 Dec: "if connecting via Powershell etc, don't notify users, only if their visible
  session is seen"): Windows service 1.9.4 (TellUsers only for desktop), Linux RemoteSession (tell_users only desktop),
  Mac 1.2.4 (rc_tell only desktop). Still logged. Owner scanned 2.1.30 (service 1.9.3) with Defender: no threats.
- Paused while a feature update runs (owner, 29 Dec: "going up and down like a yo-yo"), for test.13 (NOT YET TESTED; own
  tests pass): main.fu_setup_started (fu_iso, fu_disc, fu_install's Installation Assistant) -> start_maintenance 240 min,
  held, reason FU_PAUSE_REASON; agent_settings["fu_pause"][key] = starting os_build; a report with another build resumes
  it ("Rollcall"). tests/test_feature_update_pause.py.
- Start a VM through its host (owner, 29 Dec: "since VMs don't have WoL, can I power them on via RC if the Hyper-V host
  is running the agent?"), for test.13 (own tests pass), Windows agent 2.1.31: actlib vm_start (now; VM_ACTIONS, VM_STATES,
  clean_vm, signed "vm=", add(vm=), add_many(route={vm key: (host key, name)})); Monitor vm_index / vm_place / vm_start_why /
  _vm_power (snapshot "vm_power"); actions_send checks the name is in the host's hyperv list and off/saved/paused; not in
  the Actions menu or on many devices; schedules route each VM to its host (actions/devices "vms"). Agent Invoke-ActVmStart
  (Get-VM -ceq name, exactly one, Start-VM / Resume-VM, waits 60 s for Running). Page: vmStartBtn, host's list vmRowBtn.
  tests/test_vm_start.py. Untested on a real Hyper-V host.
- Remote screen on a phone (owner, 29 Dec: "on a smart phone...needs some improvement"), for test.13 (page only; jsdom
  simulation of tap, hold, drag, two-finger scroll, zoomed pan, typing): pointer events (mouse as before; touch RCT),
  rcKbd hidden input (beforeinput text / Enter / Backspace, compositionend for predictive words, a space kept in it for
  Android's Backspace), RC_KEYS strip, Zoom (.rcscreen.zoom), @media (max-width:700px) full-screen dialog.
- Service-behind false warning (owner, 29 Dec: "appearing right after the agent is updated ... Every device"; "goes to
  agent run rather than agent service"), 1.147.0-test.14 (suite + CI passed 29 Dec): agent_version_check svc_behind_since, SVC_REBUILD_GRACE 30 min
  (PM_SVC_REBUILD_GRACE for tests) -> "Updating: ... rebuilds it after its report"; page jumpKey(version -> agentsvc).
  tests/test_agent_version_check.py.
- Defender detections beside Microsoft Defender (owner, 29 Dec: "apart from each other"), 1.147.0-test.14 (suite + CI passed 29 Dec): renderDetails
  detsHtml() called inside the Defender block (or at the old place if there's no Defender section).
  tests/test_defender_sections_together.py.
- Remote screen "The handle is invalid" (owner, 29 Dec: "Some load fine, some don't"), 1.147.0-test.14 (suite + CI passed 29 Dec), Windows agent
  2.1.32, service 1.9.5: ScreenHelper.Run watches InputDesktopName() (GetUserObjectInformation UOI_NAME) and starts a new
  Worker thread (SetThreadDesktop once, DoInputs + Grab) when it changes; Send() locks the pipe and sends a note once;
  "N Couldn't open the screen's desktop (<name>, Windows error n)". Untested on a real locked PC.
- OS release names (owner, 29 Dec: "can they also have their other one such as 26H2"), 1.147.0-test.14 (suite + CI passed 29 Dec;
  uiprefs COLUMN_KEYS has os_release): oslife.release
  (featureupd.version, else WIN11_BUILDS / WIN10_BUILDS / SERVER_BUILDS); _agent_summary "os_release"; page OS build cell,
  "OS release" column, details "OS build" line. tests/test_os_release.py.
- VM Start feedback (owner, 29 Dec: "nothing says it was performed...and I then click it again"), 1.147.0-test.15 (suite + CI passed 29 Dec; jsdom:
  send, refresh, answer): page VMS {hostKey|vm: id, state, detail}, vmBtnHtml / vmBtnState / vmPaint, vmWatch polls
  /api/actions?key=host for the item (2-3 s, ~4 min), alert on failure; entry dropped 5 min after the answer.
- Feature update after the eKB (owner, 28 Dec: on 26H2, Start said "GE24H2, GE25H2: ... (CpuFms)"), same test build,
  Windows agent 2.1.27 (tested): verdicts for the running version or older are skipped (agentlib fu_newer,
  agent Test-FuNewer, by (year, half)); nothing newer known and no package: "Nothing to do: ... the newest version".
