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

- Overview's "Uptime, last 7 days" tile: buttons in the box for 24h (hourly points), 7d and 30d (daily), the line and
  "Lowest" following; a range offered only if History (`history_days`) keeps that much. Remember the choice per person
  (ui prefs). (Owner, 10 Dec.)
- Messages delivered straight away: on Send, ask each target device's agent service to run now (the existing "run"
  request, as Check now does), so the message shows and "shown in N sessions" comes back in about a minute instead of
  up to 10. The service still accepts nothing else; devices without it carry on at their next report. (Owner, 10 Dec:
  no read receipts via the service.)

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

- History database and threads: worker threads read through their own connections (Store.conn), all writes on the
  monitoring loop's, a failed save keeps its results ("Couldn't save 22 check results: bad parameter or other API
  misuse"). Test: tests/test_db_threads.py.
- Machine keys: unreadable folders on another server (UNC) counted, not listed (was queued). Windows agent 1.0.85.
  Test: tests/test_key_rotation.py::test_a_folder_on_another_server_is_counted_not_listed.
