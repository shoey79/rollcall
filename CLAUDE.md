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

## Requested features (not started)

- WordPress on Linux (owner asked 27 Nov): the Linux agent finds WordPress installs (Apache/nginx site configs, /var/www,
  up to two folders down) and sends the same shape as the Windows agent (wordpress.py, WordPress tab and Wordfence already
  OS-agnostic). Files only: version.php and plugin/theme headers, never wp-config.php or the database. Docker-hosted
  WordPress (files in container volumes) as a later step. Leave on the list until asked.
- System files: files to ignore (owner asked 30 Nov). Some files always come back as violations sfc can't repair, so
  the amber alert returns every week. A list of file names that don't count, both system wide and per device (owner wants both), shown as
  "ignored" in the System files section rather than hidden, and Repair not offered for them alone. Likely defaults:
  `LServer_PKConfig.xml` and `tls_branding_config.xml` (well-known sfc false positives on Windows Server). Leave on the
  list until asked.
- Update sources: MECM and Action1 (owner asked 30 Nov; owner runs MECM, the person who suggested it runs Action1).
  Where monitoring meets patching, not a copy of their consoles: (1) maintenance windows / scheduled restarts, so a
  device that drops off inside one shows "restarting for updates" and doesn't alert unless it's not back when the window
  ends; (2) missing updates with deadlines and failed installs (error code, with the hints), instead of only "no update
  for N days"; (3) coverage gaps: monitored devices the tool doesn't know, or whose client hasn't checked in for weeks;
  (4) the device timeline shows what was installed before a restart. MECM first: the Windows agent reads the local
  client over WMI (root\ccm\ClientSDK CCM_SoftwareUpdate, CCM_ServiceWindow), no server connection or credentials.
  Action1 after: its cloud API with an API key stored in the add-on (needs HA internet access). Leave on the list
  until asked.
## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

(none)
