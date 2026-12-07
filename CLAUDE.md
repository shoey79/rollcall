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

- Action1: maintenance windows / scheduled restarts and update history. Asked for 7 Dec; blocked on the JSON shape:
  scheduled automations are GET /policies/schedules/{org} (actions, scope, schedule), runs are
  GET /automations/instances/{org}; the spec page needs JavaScript. Needs redacted sample output from a real setup
  (e.g. PSAction1's Get-Action1 Automations, and one automation instance) before building.
- Relay, later steps (7 Dec): other agents reporting through it. Ping, TCP, web, syslog and SNMP are built. Leave
  on the list until asked.

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

- SNMP through relays (built 7 Dec, service 1.4.0, agent 1.0.76): snmp.Session(relay=) sends each packet as a "udp"
  probe; the relay only sends UDP to udp_ports (the SNMP port, when a relayed device has an SNMP check).
- Relay syslog diagnostics (built 7 Dec): service logs each new sender, status syslog.in/listening; Rollcall counts
  passed on / filed / unmatched per relay (relay_syslog_stats) and logs unmatched hourly per address.
