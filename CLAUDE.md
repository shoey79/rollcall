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

- Backups (owner's report, 9 Dec): a Veeam job failed, retried 3 times, and the last retry was stopped because the
  backup server shuts down at 05:45 to save power (it's on 23:30-05:45 only). Backups stayed amber: "failed, will be
  retried" and "stopped" are both amber (agents.backup_job_state), and with the server off nothing re-judges it.
  Proposed: (1) a job that failed and whose later retries failed or were stopped, with no success since, is red
  ("failed 4 times; the last try was stopped when the server shut down"); (2) "will be retried" amber lasts at most
  3 h after the failure, then red, and Rollcall re-judges that on its own clock even while the server is off.
  Question for the owner: alert at once when it's settled (server off, phone at ~09:00) or hold it for the morning
  email. Build after the new-look review.

- New look, Overview "Your tabs" bars (owner's report, 9 Dec): "1 of 4 up" when all 4 are up and 3 only need a
  restart reads as 3 down. Count every device that answers as up ("4 of 4 up") and say what the amber is instead
  ("3 need a restart", or "3 need attention" when the reasons differ); tooltip lists the devices and reasons. Same
  wording fix on the "Devices now" ring: "Up" there means up with nothing to do, so call it "Up, all clear" and
  "Up, needs attention". A pending restart stays amber (owner, 9 Dec). Wait: the owner is reviewing the
  rest of the new look first and may add to this.
  More from the owner's review (9 Dec):
  - Device page: keep Rollcall's side menu on the left; the device page fills the rest of the screen, with the
    device's own tabs inside that space (not a full-screen page over everything).
    Desktop only: on a phone the device page stays full screen with the menu hidden, as now.
  - Manage: not listed out in the side menu all the time. One Manage button (as in classic) that opens the list
    when clicked.
  - "Your tabs" in the side menu only: can be folded and unfolded to save scrolling, remembered per person.
    (The Overview's "Your tabs" section stays as it is.)
  - Overview, Needs attention: only tiles with something in them; hide the zeros (say "Nothing needs attention"
    when all are clear).
  - Needs attention tiles: drop the "of 51 with an agent" line; just the number of issues.

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

(none)
