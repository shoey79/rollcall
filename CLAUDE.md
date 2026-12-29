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

- Nothing to upgrade to (owner, 29 Dec: a 26H2 PC still offered the feature update), not yet tested: agentlib
  fu_up_to_date (Win11, assessed, no strictly newer verdict, no eKB) and fu_disc_newer (disc build); Monitor.action_why_not
  refuses fu_install / fu_iso / fu_disc (disc allowed when newer), also in actions_send; _agent_summary "fu_latest"; page
  hides the buttons, lists only newer versions. tests/test_fu_up_to_date.py.
- Known-bad address lookups (owner, 29 Dec: "lookups on the IP to give more of an idea of what it's connecting to"), not
  yet tested: ipinfo.py (PTR via gethostbyaddr, RDAP via rdap.org -> net, range, country, org, abuse; words, ref_link,
  KEEP 7 days); badlist.from_threatfox keeps "ref" (ioc id); compromise.badip stores ref, findings carry ipinfo/ref;
  Monitor.ipinfo_soon (not offline, per-IP cache + busy set, into the finding, publish); compromise_view ip_lines /
  ip_state; page cpIp (lines, list page, AbuseIPDB / VirusTotal / Shodan links). tests/test_ipinfo.py.
- Faster remote screens (owner, 29 Dec: "can it go higher than 1fps?"), not yet tested, Windows agent 2.1.33,
  service 1.9.6: helper Worker grabs every 66 ms (Grab -> reused 32bpp cap, a copy at most 1600 wide), Pixels (LockBits),
  Changes (64-px tiles vs the last sent pixels, runs per tile row; "" none, null over half) -> "U sw sh pw ph (x y w h
  jpeg)..." or "F" (first, page's "full", size change, every 30 s); service -> remote_patch {w,h,pw,ph,p}; remote.py
  clean_out "patch" (bounds, FRAME_MAX total, <= 1000 parts); page canvas rcImg, rcDraw (in order, createImageBitmap),
  rcRate. Linux and Mac unchanged (whole pictures). tests/test_remote_fps.py (mono runs Changes on real bitmaps).
