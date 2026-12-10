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

- Small CPU and memory graphs on the device page for devices checked over SNMP (no agent), like the agent tiles.
- Key rotation ([#22](https://github.com/shoey79/rollcall/issues/22), from tomvining):
  - ASP.NET machine keys on IIS servers: the agent looks for fixed `<machineKey>` keys in machine.config and each site's
    web.config. Amber for a fixed key (site and file named), and amber once that file is over 180 days old (age taken
    from the file's last change). Red when the key matches Microsoft's published hashes of disclosed keys, compared on
    the server. The key itself never leaves the server.
  - Entra Seamless SSO: the PDC emulator reads AZUREADSSOACC's last password change; amber after 30 days (Microsoft's
    advice). Nothing shown when the account doesn't exist.
  - Make the KRBTGT age (180 days now, fixed) a setting.

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

(none)
