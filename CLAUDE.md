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

- New look, scroll bars (owner, 9 Dec): the side menu shows Windows' plain white scroll bar against the dark menu.
  Thin, dark scroll bar in the side menu that only shows while the pointer is over it (`scrollbar-width: thin`,
  `scrollbar-color`, and `::-webkit-scrollbar` for older Chrome/Edge); the page, device page and dialogs use thin
  scroll bars in the theme's colours, light and dark.
- New look, device page (owner, 9 Dec): a Close button at the top right, after Refresh, as well as Back (top
  left). Both go back to the list. Today the classic Close is hidden in the new look.
- Bug (owner, 9 Dec): a Veeam job marked "Runs by hand" (an agent policy computer, "reported by PC01's own
  agent") is green in the Backups table but the Backups check is amber "no successful run for 42 h". Cause:
  agents.evaluate() calls backup_jobs_view() without the host's backup_manual or the unscheduled policies, so the
  check still treats the job as scheduled; the table (main.py) passes both. Fix: main puts them in settings before
  evaluate, evaluate passes them on; a test that the check and the table agree.
- Services check wording (owner, 9 Dec): the amber for automatic services that are stopped reads "All 19 watched
  services running. Other automatic services stopped: X, Y". Lead with the problem only: "Set to start
  automatically but stopped: X, Y" (Linux: "Failed systemd units: ..."), leaving out what's running. Same for the
  "still starting after a restart" part: only when it's the point. agents.py, the services check (~line 2398).
- Vulnerabilities tab, end-of-life OS (owner, 9 Dec): when the OS's vulnerabilities aren't alerted (end of life,
  e.g. Windows 10, or the device marked end of life), fold the Operating system list away under its banner: a one-line
  summary ("96 vulnerabilities, 23 known exploited, highest 9.8; not alerted") with Show list / Hide. Remembered per
  person (uiprefs), both styles. Alerted lists stay open as now.
- Bug (owner, 9 Dec): new look, a device's Needs attention, "Open <tab>" does nothing. It's a <button data-jump>,
  and the click handler skips clicks on buttons inside a [data-jump] item (inItemControl, index.html) - including
  the item itself. Fix: inItemControl ignores the [data-jump] element itself (c !== j). Browser test: each
  "Open ..." switches tab.
- Bug (owner, 9 Dec): new look, a device without an agent opens full screen over the side menu; with an agent it
  opens beside it. Only openDetails() (agents) uses devBeside(); the other openers still call detDlg.showModal():
  openOverview (plain devices), openOpnsense, openVmware, openJellyfin, openPlex, openFireTV, openStarlink, openIlo,
  openHa (index.html ~5218-5790). Fix: one helper, openDetDlg(), used by all ten. Browser test: an agentless device
  opens beside the menu, not modal.
- Agent service blocked by Defender ASR (owner, 9 Dec): "Block executable files from running unless they meet a
  prevalence, age, or trusted list criteria" (01443614-cd74-433a-b99e-2ecdc07bfc25) blocks RollcallService.exe,
  because the agent compiles it on each computer (new, unsigned, seen nowhere else; every update is a new file).
  Proposed: the agent notices (Defender Operational event 1121 naming its exe, or the service failing to start) and
  the Agent service shows amber "Blocked by Defender ASR (rule name); add an ASR exclusion for
  C:\ProgramData\Rollcall\RollcallService.exe" with the GPO/Intune/PowerShell ways; DOCS section on it. The folder
  is SYSTEM and Administrators only, so excluding that one file is safe. Rollcall never changes Defender itself.
- New look, device page tiles (owner, 9 Dec): a small graph of recent use behind the CPU and Memory figures, in the
  style of Home Assistant's sensor card (a filled line along the bottom of the tile). Last 24 hours from the
  device's metrics; the last 2 hours at 30 s steps when the agent service is connected (agentlive). Colour follows
  the meter (green / amber / red); hover shows the time and value. Agentless devices with SNMP CPU/memory too.
  Clicking a tile's graph opens the full CPU and memory graph, so in the new look the System section's CPU and
  Memory lines drop their Graph button (classic keeps it: it has no tiles).
- New look, device page (owner, 9 Dec): the "Resources check: memory amber at 90%, red at 95%; CPU ..." line and its
  Change button float on their own between the System and Hardware boxes. Move them to where they apply: under the
  CPU and Memory tiles, as "Alerts at: memory 90% (red 95%) · CPU 90% for 3 reports in a row · Change", also marked
  on each tile's graph as a faint line at the amber level. Classic stays as it is.
- Bug (owner, 10 Dec): new look, a device page's Vulnerabilities tab (badge 1, check amber for a program) folded
  "Programs (1)" as "All good". foldSections() guesses from the box's markup (.hl, .failtxt, .old, ...), and the
  vulnerable-program row matches none of them. Fix: judge by the checks, not the markup: never fold a box on a tab
  that has an amber or red check (JUMP / the tab's badge), and fold only on tabs whose checks are all OK; keep the
  markup guess as a second safety. Browser test: a device with an amber Vulnerabilities check shows Programs open.
- New look, side menu (owner, 10 Dec): the Rollcall logo and Overview stay fixed at the top on desktop while the
  tabs below them scroll (sticky header in #side).
- Agent service keeps itself running (owner, 10 Dec). Already: Windows recovery (restart after 1, 1, 5 min) set when
  the service is first installed, the 5-minute agent starts it if it's stopped, Linux unit Restart=always. Harden:
  the agent checks the recovery settings every run and puts them back if missing (older installs, or someone
  changed them), adds "restart on stops with errors" (sc failureflag 1), and the Agent tab shows how often it was
  restarted in the last day. Not for other services: Rollcall never starts or stops anything else.
- Hover text (owner, 10 Dec): the browser's own tooltips run lines together (Overview tiles, tab bars, everywhere).
  A Rollcall tooltip instead: padding, one item per line, a little space between lines, wrapped at a sensible width,
  theme colours; shown on hover and keyboard focus, both styles. Done by taking over `title` text at hover, so
  every existing tooltip benefits without rewriting each one.

## Requested features (not started)

(none)

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch
(force-pushed as it changes; main stays the released version). At release, rebase it onto main, put the CHANGELOG
rename and version bump in the release commit, push the code, wait for CI, then the bump.

(none)
