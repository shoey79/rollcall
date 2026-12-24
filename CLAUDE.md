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

- Self Service "files holding passwords" window (FilesWindow, tray 1.0.3): widen it where the screen allows so each
  file's location stays on one line (owner, 24 Dec: "just add to list for now").
- Self Service Software tab: VLC 3.0.23 -> 3.0.24 stuck on "Getting the update ready" after VLC had updated (owner, 24 Dec).
  "Getting ready" = how "soon": software_newer still says the app is behind, and ss_apps has no installer details
  (appupdate.resolve, kept in memory only, retried at each reply). To do: find why Rollcall's software list still has
  the old version; after a failed resolve, say so rather than "getting ready" for ever; a press done before 1.142 has
  no done_at.
  Found (owner, 24 Dec): the update installed 64-bit VLC 3.0.24 beside the 32-bit 3.0.23, so both are listed and the
  32-bit one is still behind. To do: app updates pick the installer of the installed copy's architecture (32-bit for a
  32-bit install, from the winget manifest's per-architecture installers); and where an app is installed twice (32-bit
  and 64-bit) with only one behind, say so plainly ("an older 32-bit copy is also installed") rather than offering an
  update that adds a third.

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

- Self Service tidy-up (owner, 24 Dec), 1.142.0-test.1, Windows agent 2.1.4, tray 1.0.3, Linux agent 2.0.4: FilesWindow
  (all files, Show each, inside the profile only) + Ignore (local kind keep_files, what = the SID's own profile from the
  agent; server stores files_key, issues(kept=) says IT told; new file asks again); restart retired (RETIRED, dropped
  from KINDS/TOOLS/ALLOW, old settings load); no button for Software Center apps (software how "sc" no offer;
  sc_browsers = browsers with policy 0); waiting_check: no button while busy or until apps_checked > done_at
  (Store.record stamps done_at; agent["apps_checked"] per report with apps_hash); status.json limit/used/free_at,
  presses offer/what; tray LimitUntil banner + note, "Not done:" for refusals, Busy per kind|what, no button again
  after done except tools; Check again button + Look.Logo at the top. Linux agent: --immich-api-key removed (dashboard
  only). tests: test_selfservice (new tests), test_laps_rotate.
- Agents page (owner, 24 Dec: "should the warning be here?"), 1.142.0-test.2: the "Agents report over plain HTTP" note above the
  download tabs removed (updWarn looked only at a.ssl, so it showed with Rollcall's own HTTPS on).
