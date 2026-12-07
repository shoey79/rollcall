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

- WordPress in Docker containers on Linux (later step of WordPress on Linux, 27 Nov): files are in the containers'
  volumes. Leave on the list until asked.
- Action1: maintenance windows / scheduled restarts and update history (not in the first version; the API's schedule
  format needs a real Action1 setup to build against). Leave on the list until asked.
- Relay for remote networks (6 Dec): a nominated machine at a remote site, most likely Windows, running as a service.
  It connects outbound to Rollcall, does ping, port and web checks, SNMP and syslog locally, and can pass agent
  reports on. Needs relay-offline handling (one alert, its devices unknown) and a token for each relay. Turned on
  from Rollcall: the PowerShell agent then fetches, checks, installs and updates the service itself. Design
  only; leave on the list until asked.
- Live figures (6 Dec, not urgent): where the agent service is connected, the Overview's CPU, memory and uptime use its
  30-second figures (marked live, falling back to the report's), and those figures feed the graphs, still at 5-minute
  points. Drop the Agent service section's "Right now" row then. Leave on the list until asked.
- Agent service, later steps (6 Dec): watching Windows services through it, and the relay above built on it. Leave
  on the list until asked.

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
