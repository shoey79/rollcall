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
- Relay, later steps (7 Dec): SNMP through the relay, and other agents reporting through it. The first version
  (ping, TCP, web, syslog) is built. Leave on the list until asked.

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

- System file checks take turns (Windows agent 1.0.74, built 7 Dec): one at a time per Hyper-V host, others spread
  (agent_sfc_spread); Rollcall's go (sfcqueue.py); SFC starts straight after the reply that asks.
- Backup jobs (built 7 Dec): overdue gets its own Acknowledge; Runs by hand per job; unscheduled Veeam agent policies
  (agent 1.0.74 reads ScheduleEnabled or similar; property name still to confirm with the owner's output) count as run
  by hand, also for each computer's own Veeam Agent job.
- Live figures (built 7 Dec): Overview CPU/memory from the agent service while connected; graph points are the
  average (lowest, highest) of its readings since the last report.
- Watched services live (built 7 Dec, service 1.2.0): 7036 for watched services (by display name), 7031/7034 for any.
- Relay (built 7 Dec, service 1.3.0): device setting relay (Checked from); Rollcall sends probe requests (ping, tcp,
  http) over the service's WebSocket and uses the answers; relay passes on syslog (UDP 514, firewall rule by the agent);
  relay not connected: the device is unknown, no alert.
- WordPress in Docker/Podman (built 7 Dec, Linux agent 1.0.28): docker_roots() from inspect's mounts to /var/www/html;
  fallback to Docker's volumes folder.
- Veeam log reset (built 7 Dec, agent 1.0.74): Reset-LogCursor before reading Veeam Agent / Veeam Backup logs.
