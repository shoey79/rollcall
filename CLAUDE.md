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

- Don't note who asked or when, e.g. "(owner, 25 Dec)" (owner, 27 Dec). Only an outside requester is named and thanked,
  as above.
- Leave a blank line between changelog entries (each top-level `- ` bullet), so changes don't run together.
  Sub-bullets under one entry stay together.

## Queued changes

Small changes the owner has asked for, to include with the next bigger release (not on their own).
Remove each line once it's released.

(none)

## Requested features (not started)

Owner, 26 Dec ("I quite like them all"), from Claude's list (1-3 and 6 built, see below). Still to do:
4. Scheduled actions: recurring actions on a tab/group at a time (browsers, WordPress, winget apps, restart in window).
5. Monthly report: uptime, patching, backups, certificates, vulnerabilities, changes; emailed PDF on the 1st.
7. Outbound webhooks (Teams, ntfy, Slack, generic) as another alert channel, for when Home Assistant itself is down.
8. Read-only status page for staff (Email, RD servers, site links), with Self Service's access model.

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

- Privileged additions alert once (owner, 27 Dec), 1.146.0-test.1: agentlib.priv_covered / apply_sec_filters(priv_level)
  leaves 4728/4732/4756 to privileged groups (not by SYSTEM) to Privileged access, marked "covered"; Monitor.
  _domain_changes_covered marks Domain security additions any host's priv_events already have (priv_key). Off: as
  before. tests/test_privileged.py::test_alerts_once_not_on_security_too, test_domain_changes_marked_from_any_dc.
  Also: acknowledging on the dashboard (acknowledge / acknowledge_check) calls _ack_phone -> ack_alerts for that check's
  tag; on_agent_check_change sends no recovery for a TIME_ACK kind acknowledged in the last 5 min; privileged_state's
  green says "N addition(s) ..., acknowledged". test_privileged.py::test_acknowledged_is_not_a_recovery.
- Known vulnerabilities card lines clickable (owner, 27 Dec): _slow_cards keeps "per" device detail; rows carry "prog";
  Monitor.vuln_program_devices, /api/overview/list?card=vulns&prog=; ovGenRow data-ovprog -> ovOpen(card, state, prog).
  Shot vulns-program. tests/test_overview_more.py::test_a_programs_line_opens_its_devices.
- Deployment groups (owner, 27 Dec: "admins create their own groups and select the software and pcs"; **nothing hard
  coded: no built-in groups, suggested apps, rules or defaults**): deploy.py (Groups, clean_group, copies, need, status,
  pilot_ok), DEPLOY_PATH deploy.json (exported). Monitor.deploy_grid / deploy_tick (deploy_loop every 120 s, one step per
  device at a time, as app_install / app_update / app_uninstall actions tagged deploy/pkg/op/version), deploy_note
  (can't send: a failed step), _deploy_alerts. API /api/deploy (admins). Page: dpDlg, Manage → Deployment groups.
  Demo: new_in_1146 (PC01, LAPTOP01, two groups), shots deploy-groups/-group/-edit. tests/test_deploy.py.
  test.4 (owner, 27 Dec, Duo): want "update" (never installs); install options = props (deploylib.clean_props, PROP regex,
  no TRANSFORMS/PATCH) kept in deploy_secrets.json (Secrets, not exported), referenced by props_ref on the action and
  added only in actions_for(agent, via) over https/own_cert, signed as "props=" (agent 2.1.15, PROPS_MIN); your installers
  = deploy.packages (clean_package) + PACKAGES_DIR files (not exported), uploaded in 1 MB chunks (/api/deploy/upload),
  action pkg_install (GROUP_ONLY) with url rollcall:<pid> and mst=<sha>, served by /agent/package/{pid}/{part} (token,
  HTTPS, live step only). Agent: Get-RollcallPackage, TRANSFORMS, props checked again, cleared when done.
- Wake-on-LAN (owner, 27 Dec), 1.146.0-test.5, Windows agent 2.1.16: action wol_on
  (Invoke-ActWolOn: wired physical cards' *WakeOnMagicPacket / S5WakeOnLan / EnablePME with -NoRestart,
  Set-NetAdapterPowerManagement, powercfg /deviceenablewake, HiberbootEnabled 0); Get-NetworkReport adds wol, wake_armed per
  physical card and fast_startup (normalize_report keeps them). Network tab line + button; ACT_GROUPS "Power".
  tests/test_wol_on.py. test.6, Windows agent 2.1.17: not on virtual machines (agent skips wol when Get-VirtualKind,
  action refuses; PHYSICAL_ONLY in _action_why_not / actions_send; page hides when r.virtual). test.8: the button only while a card is off or Fast Startup on, else "✓ Wake-on-LAN is on".
- BitLocker key in AD (owner, 27 Dec), 1.146.0-test.7, Windows agent 2.1.18: bitlocker volumes carry rp_ids (recovery
  password protector IDs); PDC's Get-DomainSecurity adds bitlocker_keys [{c, id, at}] from msFVE-RecoveryInformation cn
  and DN only; agentlib.bitlocker_key_state, Monitor.bitlocker_keys_in_ad / bitlocker_key_check (check "blkey", amber).
  Action bl_backup (Invoke-ActBitLockerBackup: WMI BackupRecoveryInformationToActiveDirectory / ...ToCloudDomain, adds a
  recovery password if none). tests/test_bitlocker_ad.py.
  test.10, Windows agent 2.1.19: return 1 (S_FALSE, Group Policy refuses) names the OS or fixed drive recovery policy;
  agentlib.bitlocker_skip checks VMs that use BitLocker (only VMs without it are skipped).
- Shell agents' HTTPS port built in (issue 30), 1.146.0-test.9: build_agent_script(..., https_port) fills TLS_PORT in
  the Mac (1.2.1), FreeBSD (2.0.5) and OpenWrt (2.0.4) agents; tls_builtin seeds $TLSPORT once per install (tls_seeded).
  Mac --install waits for launchd's RunAtLoad run and shows its log lines. tests/test_sh_https_port.py.
