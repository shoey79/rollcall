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

- Agents window (Manage → Agents): a Refresh button, so agents' versions and state can be seen changing (e.g. while
  they update themselves) without closing and reopening the window. Asked for 8 Dec.
- Check now button: after a press it flips straight back to "Check now", then a few seconds later shows "Checking",
  and sometimes seems to do nothing, so it's unclear whether the press worked. Keep it showing "Checking" from the
  press until the result is in (or say if it failed). Asked for 8 Dec.
- Hardware specs (Windows agent Get-HardwareSpecs, cached for 24 h in hw_cache/hw_at): re-read straight away after a
  restart (boot newer than hw_at), and whenever the OS's total memory no longer matches the modules' total, so a
  VM given more memory shows it at once, not up to a day later. Check the Linux agent does the same. Asked for 8 Dec.

## Requested features (not started)

- "Get more from Rollcall" checklist (8 Dec): features left off because nobody read the docs or changelog. A
  pop-up list (after an update, and from a header chip "N more to try") of what isn't in use yet, e.g. agent
  service, relays, email/phone/voice alerts, passwords-in-files scan, agent HTTPS, Action1, WordPress key, AI hints.
  Rollcall ticks a row itself when the feature is in use; the person can mark one "Not needed" to hide it; "Set up"
  opens the exact setting; a row shows only where it'd help (Relays only if devices are unreachable, WordPress only
  if sites were found). Plus a one-off "New since you last looked" card after an update, showing only what affects
  them. Mock-ups on the owner's Design canvas "Rollcall – Get more from Rollcall (feature checklist)".
- Emails: a better layout for alert emails (today a bare table: time, device: check, one line of text; see the
  8 Dec screenshot) and the daily summary. The daily summary should also list every red issue from the last 24 h,
  including ones that have since cleared (today it lists only what's amber or red at send time, plus warnings and
  events not already emailed). Asked for 8 Dec.
- Graphs: a "Live" view for devices whose agent service sends live CPU and memory (every 30 s), beside the usual
  ranges, updating as figures arrive. Asked for 8 Dec.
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

(none)
