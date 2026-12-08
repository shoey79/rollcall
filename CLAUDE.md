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

- Weak ciphers and old TLS (8 Dec): nothing checks this yet (certcheck.py only reads certificates, and connects with
  any cipher). Two parts: (1) from Rollcall, for each HTTPS/TLS port it already checks, which protocol versions
  (SSL 3, TLS 1.0/1.1) and weak cipher suites (RC4, 3DES, NULL, EXPORT, anonymous, CBC-only with SHA1) the server
  accepts; (2) from the agents, what's enabled: Windows (Get-TlsCipherSuite, SCHANNEL protocol keys in the registry),
  Linux (sshd ciphers/MACs/KEX from `sshd -T`, OpenSSL's minimum protocol). Amber for weak, with what to turn off.
- Action1: maintenance windows / scheduled restarts and update history. Asked for 7 Dec; blocked on the JSON shape:
  scheduled automations are GET /policies/schedules/{org} (actions, scope, schedule), runs are
  GET /automations/instances/{org}; the spec page needs JavaScript. Needs redacted sample output from a real setup
  (e.g. PSAction1's Get-Action1 Automations, and one automation instance) before building.
- Relay gaps (8 Dec, not asked for yet): the relay is for devices WITHOUT an agent (owner confirmed 8 Dec; agents
  reporting through a relay is NOT wanted). Relayed today: ping, TCP, web status, SNMP, syslog. Still run from Home
  Assistant even on a relayed device: certificate expiry, SIP, iDRAC/iLO (Redfish), VMware, OPNsense, Plex/Jellyfin,
  Fire TV, Starlink. Offered: certificates and iDRAC/iLO through the relay (one HTTPS-fetch probe would cover both).

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

- 1.120 (asked for 8 Dec): Get more from Rollcall checklist; emails redone with every red of the last 24 h in the
  daily summary; Live graph view; Check now feedback; Agents window Refresh; hardware re-read after restart or memory
  change (Windows agent 1.0.79, Linux agent 1.0.30). Built on `pending`; waiting for the owner's go-ahead.
