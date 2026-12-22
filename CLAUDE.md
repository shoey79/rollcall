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

- RD web client update buttons (owner, 21 Dec), 1.140.0-test.1, agent 1.0.110: actions rdweb_test (Install-RDWebClientPackage;
  Publish -Type Test -Latest) and rdweb_publish (Publish -Type Production -Version <the Test one, from the agent's own
  files>), RDWEB_ONLY (actlib.has_rdweb), one at a time; Invoke-ActRdWeb runs them with -EncodedCommand in a separate
  powershell.exe (Tls12, 15 min); buttons via actBtn in the RD web client section. tests/test_rdweb_client.py.
- Agent 2.0 (owner, 21 Dec: approved as broken down), 1.140.0-test.2: all four agents 2.0.0 (agent service stays 1.8.x);
  token-HMAC update reply and legacy_until / api/agents/legacy-updates gone; actlib.UPDATE_FLOOR / too_old_to_update
  (Windows < 1.0.53, Linux < 1.0.21: never offered, /agent/update without sig=rsa -> 410, Agents "too_old" ->
  reinstall, may need approving again); actlib.MIN_AGENT = MIN_LINUX = 2.0.0, ACTION_MIN empty (for actions added
  after 2.0), actlib.needs() wording; SFC schedule/repair and the logs viewer use agent_can. Report-format tolerance kept.
  test_update_signing_e2e step 1 rewritten (old agent refused, reinstalled fresh, approved again).
- Security review of 1.140 fixes (owner, 22 Dec: "all to be done and tested", R5 editors and above, R6 too),
  1.140.0-test.3, router/firewall agents 2.0.1: R1 enrol_key only in sealed.json (open_blob "enrol_key"; restore
  without it keeps the install's own); R2 shell agents never plain HTTP once tls_used (set whether or not usign/openssl);
  R3 TLS_STATE_PER_MIN 240, TLS_STATE_ADDRESSES 4096 (LRU); R4 MANIFEST_MAX / JSON_ENTRY_MAX via _zip_json_bytes;
  R5 /api/hosts/{key}/syslog and /ha editor_only, page hides Logs/HA tabs for viewers; R6 agenttls ca_key.pem + ca2.pem,
  state "ca" both/new (new installs start "new"), bundle in TLS_CA with TLS_CA_ID reported as tls_ca_id, same-version
  offer when ca_stale, Monitor.ca_waiting/ca_check (auto switch when none waiting, "Move now…" ca_switch), ca key in
  KEY_FILES; R7 rollout_sent only after a signed update (and on the router sig part). tests/test_review_140.py.
- Whole-export encryption (owner, 22 Dec: "proceed with whole export encryption, just don't build any additional tools";
  security review 1.140 "backup as a whole is not encrypted"), 1.140.0-test.4: exportcrypt.py (MAGIC, scrypt n=2**15,
  AES-256-GCM 1 MB pieces, nonce prefix|counter|last, header as AAD); export with a passphrase -> .rcx locked whole
  (sealed.json still inside); import_data unlocks to <upload>-open.zip a piece at a time before stage_restore.
  tests/test_export_lock.py. No outside unlock tool, by design.
