# Changelog

## Unreleased

- **A restart from Rollcall doesn't alert.** When Rollcall restarts a device through its agent, the device is paused
  ("Restarted from Rollcall") until it's gone down and come back, as a shutdown from Rollcall already was. Then its
  services and agent checks have 10 minutes to start (or the device's own start-up allowance, if longer) before they
  alert, so containers and web services still starting don't show as stopped or refusing connections. Amber agent
  checks now wait during a start-up allowance too, as red ones did.

- **DFS-R: a partner's backup doesn't alert.** While a server's replication partner is being backed up, the partner
  stops answering for a while, and DFS-R logs that it can't reach it (events 5002, 5008, 5014) or failed to talk to
  it (5012). Those are now left out of the DFS Replication and SYSVOL checks when they happened in the partner's
  backup window (or the server's own), from the Veeam server's job times, as Rollcall already did for the server's own
  events. Outside a backup window they alert as before.

- **Printer supplies acknowledged while low alert again when they run out.** Acknowledging "2% left" now covers it
  only until it's empty (or a waste box until it's full), instead of for as long as it stays amber.

- **Agent version alerts explain themselves.** Opening one now lands on an Agent version section on the device's Agent
  tab, saying what's wrong and which version it's running, with Open Agents to see or send its update. And a device that
  hasn't reported since Rollcall got the newer agent (because it's been off) is shown as updating, as it gets the new
  agent at its next report, instead of "it hasn't updated itself".

- **Software: an older patch beside a newer one.** When a newer patch of the same program is installed beside an older
  one (such as .NET Runtime 8.0.21 and 8.0.34), the older copy's entry says the newer one is also installed and this
  one can be removed, instead of offering to update it. Programs use the newest patch, so the old one is only a
  leftover, usually still carrying vulnerabilities. Self Service says the same. Different major or minor versions
  (.NET 6 and 8) are still treated as programs of their own.

- **Starlink: Snow Melt and the sleep schedule.** The Dish card shows the dish's Snow Melt setting (Automatic,
  Pre-heat or Off) and its sleep schedule, read from the dish with its status (or through the account). Snow Melt set
  to Off between November and March is amber, with where to change it in the Starlink app. Still read only: the dish
  doesn't take settings changes from the local network, and Rollcall never asks it to.

- **Device charts say what the shaded bands are.** They're backups: the legend now has a "Backing up" key, and
  hovering over one names the backup job and when it ran.

- **App updates: a 64-bit-labelled MSI that installs into Program Files (x86)** now updates a 32-bit copy, instead of
  being refused as "It has no 32-bit installer" (as with the Epic Games Launcher). An MSI upgrades its own product in
  place, and that's where the 32-bit copy is. A lone 64-bit installer of any other kind is still refused for a 32-bit
  copy, as it would add a second one.

- **Actions on many devices: the button is at the bottom**, beside Close, with how many are chosen, as on one device's
  Actions.

- **The security score's change says what it is.** Under the Overview's score, "Down 1 since last month" now reads
  "Down 1 percentage point from last month's 100%".

- **Defender's definitions are measured from now.** A PC that had been off for 9 days was listed on the Overview as
  "Protected, definitions updated today", because that's what they were when it last reported, while its own page said
  9 days old. The Defender card's rows and counts now go by when the definitions were updated, so that PC shows amber
  with their date, and the Defender check says the date ("definitions updated 22 Dec") rather than "today", which went
  stale while the PC was off.

## 1.150.0 - 2026-12-31

- **Security review follow-ups.**
  - **Remote control only over HTTPS.** Rollcall and the agents (Windows service 1.9.13, Linux agent 2.0.10, macOS
    agent 1.3.1) open a remote session only when the agent service is connected over Rollcall's HTTPS, and a session
    ends if it reconnects over plain HTTP: on plain HTTP, what's typed and shown could be read, or a session taken over.
  - **Remote sessions on record.** Opening a command line or screen session alerts everyone who gets alerts. Each
    command typed on a command line is kept with the session and in Rollcall's log, without passwords: nothing typed at
    a password prompt is kept, and passwords, keys and tokens in a command are replaced with ***. A screen session's keys
    are never recorded.
  - **The API only over HTTPS**, and a pause with no time limit, of a group or all, or of 5 devices or more, alerts.
  - **New agents scanned first can be held.** A setting holds a new agent when neither scanning device can scan it:
    nobody gets it, admins are told, and Agents offers Scan again or Send it anyway (the default still sends it, saying
    it wasn't scanned).
  - **Bad logins.** An address with an approved agent behind it is no longer exempt from being refused after repeated
    bad logins (its approved agents still get in with their own tokens); tracking is bounded at 5,000 addresses, never
    dropping one it's refusing; and wrong logins spread over many addresses alert as one.
  - **Device web pages**: no eval, and a warning before a device's own page is first opened, as it runs at Home
    Assistant's address.
  - **Offline data bundles** list every file's SHA-256, checked on import, with a code shown on both Rollcalls to
    compare.
  - The WireGuard kit downloads WireGuard's installer into a folder only administrators can change, and checks and runs
    it from there. A device's SNMP v3 passwords, like its community and iLO password, aren't kept for a new address.
  - Documentation: what to allow in antivirus and endpoint security for the Windows agent.

- **"Configuring updates" doesn't alert.** While Windows installs updates after a restart, before anyone can sign in,
  the agent's runs don't happen, so it alerted that the agent had stopped reporting. The agent service (Windows agent
  2.1.44, service 1.9.14) now tells Rollcall when Windows is installing updates, and the report check stays amber
  saying so, for up to 2 hours.

- **Rollcall's own questions and messages.** Every confirmation, message and question (turn off old TLS, delete a
  device, type the code to confirm, and the rest) is now a Rollcall window, styled like the others, instead of the
  browser's own box. Its button says what it does (Turn off, Delete), in red for those you can't easily undo; Enter is
  OK and Esc cancels.

- **Grey checks aren't "needing attention".** A check that's greyed (one Rollcall can't read, such as Home Assistant's
  Add-on protection when Supervisor won't say) is no longer listed under Needs attention, and Home Assistant's own
  checks have an Acknowledge button in Checks, for one you've checked yourself.

- **Browser updates say how old they are.** For a device that hasn't reported for over a day, Browser updates says
  that what's installed is as of its last report (when, and how long ago), while Latest is today's.

## 1.149.0 - 2026-12-30

- **Restart and shut down a Mac from Rollcall** (macOS agent 1.3.0). A Mac's Actions now offer Restart and Shut down,
  as for Windows and Linux: when nobody is signed in, or after a warning of 5 to 60 minutes shown as a notification on
  the Mac. Shutting down asks for the same confirmation code. The agent takes only actions Rollcall signed for that Mac,
  never the same one twice, and with the agent service on it happens within seconds of being due.

- **Remote control: sound, minimise and rejoin.**
  - **Sound** (Windows agent 2.1.42 with service 1.9.12, Linux agent 2.0.9 with `parec`): a Sound button plays what's
    on the computer's speakers in your browser, never its microphone, off until you press it. Whoever is signed in is
    told, and the session's entry says it was used. Not on a Mac.
  - **Minimise**: the window goes, the session stays, and a bar at the bottom right brings it back or ends it, so you
    can look at alerts or other devices in between. If the page goes away (another part of Home Assistant, a reload),
    a minimised session waits 5 minutes and the device's Remote window offers to rejoin it; only whoever opened a
    session can.
  - **Windows**: no message box when IT connects or disconnects (the red bar at the top still shows who's connected),
    and the screen is captured whole on displays scaled to 125% or 150%, as many laptops are.

- **Security additions.**
  - **Home Assistant itself as a device**, added once by itself, with checks read from Home Assistant and Supervisor
    (never changing anything there): updates waiting, Supervisor healthy and supported, backups (recent, automatic,
    encrypted, kept off this machine) and add-ons with Protection mode off.
  - **Repeated bad logins**: 10 or more wrong agent tokens, enrolment keys or API keys from one address in 10 minutes
    alert, and the address is refused for a while (off, 15 minutes, 1 hour or 24 hours), the API included, with Let it
    in again. An approved agent's own address is never refused.
  - **Lockdown**: Manage, Lockdown turns off remote control, actions and the API for 1, 6 or 24 hours, then puts them
    back as they were; monitoring and alerts carry on. Starting and ending it are logged and alerted, with who did it.
  - **Acknowledge with a reason**: Doesn't apply here, Held back on purpose, or Accepted risk or fixing it later, with a
    note. It still comes back if the check gets worse, clears and comes back, or finds something new; for
    Vulnerabilities, also once a program has been updated and still has one.
  - **API keys nobody uses**: unused for 90 days, they're tagged with one button to remove them, and alert.
  - **Security score**: on the Overview, overall and by area (updates, antivirus, disk encryption, accounts and
    passwords, network and TLS, backups, compromise check), with the devices with the most to fix. Only checks a
    device can do count. Also a Security column, and the score in the monthly report. Each part of the Overview now
    sits in its own box.

- **Decommissioned devices.** Pause has a new box: Decommissioned, alert me if it ever comes back online. The device is
  paused with no time limit, and if it ever answers again (back on after a power cut, say) you get a red alert, with
  when its updates were last installed.

- **Usual restarts are learnt.** A device that restarts by itself at the same time each day (a DVR at 18:00, say) or
  each week is found from its history. A miss then stays amber instead of alerting, and alerts only if it isn't back
  after its usual length. The device's page shows what was found and when it's next due, with a switch to alert on
  them anyway.

- **Account unlocks set against the lockout.** An unlock (Windows event 4767) alerts wherever lockouts do, and the
  Failed sign-ins card counts the account as unlocked, tagged with who unlocked it.

- **Smaller improvements.**
  - An installer that reports success with its own exit code (Veeam Agent's 1000) no longer shows as failed when
    Windows lists the new version (Windows agent 2.1.41).
  - "IP range is in" rules and named IP ranges find devices that aren't pinged, by the address they were added with.
  - Search finds Windows releases such as 25H2.
  - Get more from Rollcall lists the newer features (monthly report, scheduled actions, deployment groups, remote
    control, the API, the Defender scan).
  - The Actions window's button is on its bottom bar, beside Close; Settings opened at one setting show its section's
    heading; the Edit window's boxes keep to their columns.
  - A shorter add-on description, and the documentation and READMEs brought up to date.

## 1.148.0 - 2026-12-29

- **Remote control: faster, sharper and easier to use** (Windows agent 2.1.37, service 1.9.9; macOS agent 1.2.9).
  - **Faster on Windows:** the picture updates up to about 15 times a second, up from 1 to 3. Only the parts of the
    screen that changed are sent, with the whole screen again when most of it changes and every 30 seconds. The page
    shows how many updates a second are arriving and how much data that is. The picture now also updates without
    moving the mouse, and a black wallpaper no longer counts as a blank screen.
  - **Quality to suit the link,** on Windows and Mac: a **Quality** choice of Auto, Sharp (full size), High, Medium, Low
    or Fast. Auto starts high, steps down while the link can't keep up and back up when it's easy, and shows which level
    it's on, e.g. "Auto (High)". On Windows, changes wait rather than pile up on a slow link, so the picture stays
    current.
  - **Choose the screen** on a Windows computer with more than one: **Screen: All · 1 · 2** shows one at a time
    (numbered left to right) or all side by side, and the mouse follows whichever is shown. If the agent's service is
    too old for this, the remote window says so.
  - **A window that fills the space:** the remote window fills the browser and the picture fills it, keeping its shape.
    **Full screen** takes the keys and buttons with it (Ctrl+Alt+Del, Disconnect), and closing the window or the
    session ending leaves full screen too. **Keyboard** shows only on touch screens, and the how-to is in an "i" tip.
  - **Mac mouse and keyboard:** they come from a small app of Rollcall's own, **Rollcall Remote**, made by the agent with
    macOS's own osacompile, so /bin/sh never needs Accessibility. Tick **Rollcall Remote** under Accessibility in
    System Settings (Security & Privacy on Catalina) and it works straight away; until then the remote window says so.
    It starts hidden as the signed-in user only while a session is open, and only that user and root can open its
    folder. This works on macOS 10.15 too, and if the app can't be made or started the agent log says why.

- **New Windows agents are scanned with Microsoft Defender before they go out** (Windows agent 2.1.38). Under Manage >
  Agents, with automatic Windows updates on, choose a device (and a second as a backup) to check each new version first.
  It fetches the new agent, has its own Defender scan it, and deletes it again. Clean: the staged rollout starts as
  usual. Flagged: no device is sent it and you're told why. If neither device can scan it within 30 minutes, the rollout
  carries on and says it wasn't scanned. The scanning device needs agent 2.1.38.

- **No feature update offered to a PC that's already on the newest Windows.** When Windows knows of nothing newer for a
  Windows 11 PC and no enablement package applies, its Feature update section says "Nothing to upgrade to", and Rollcall
  refuses the update, ISO and DVD actions if asked anyway (a newer Windows in its DVD drive can still be used). The
  table of versions lists only ones newer than the PC's own.

- **More about a known-bad address in the compromise check.** Under "Talking to a known-bad address", Rollcall shows
  what's published about the address: its reverse DNS name, who it's registered to, the country and range, and where to
  report abuse, from the registries' own RDAP service. Rollcall looks these up itself, never the device; they're free,
  kept for a week and skipped in offline mode. There are links to the list that named it (ThreatFox or Feodo Tracker)
  and to AbuseIPDB, VirusTotal and Shodan.

- **A PC with several operating systems goes by the one running, everywhere.** It was still listed under "Paused or
  off", and counted there on the Overview, while its main entry's OS was off. The quick lists, the Show buttons, the
  Overview's counts, tab rules on status and sorting now all go by the OS that's running, as its row does
  ([#31](https://github.com/shoey79/rollcall/issues/31), thanks to [tomvining](https://github.com/tomvining) for the report).

- **Updates on a linked Home Assistant device turn its check amber**, e.g. Pi-hole's Core, FTL and web interface, shown
  together ("3 updates available: …"). Skipping a version in Home Assistant turns it off again.

- **Smaller fixes on device pages and in Settings.** The Wake note sits under the device's buttons instead of moving
  them, and goes once the device is up and has reported. In Settings, the API switch comes first, above the API keys.

## 1.147.0 - 2026-12-29

- **Windows release names beside the build**, such as 26H2, 24H2 or 1809, on a device's page and in the device list's
  OS build column. There's also an OS release column to choose. They come from Windows's own version when the agent
  reports it, otherwise from the build number (Windows 10 and 11 and Windows Server).

- **Remote screen: "Couldn't capture the screen: The handle is invalid"** (Windows agent 2.1.32, service 1.9.5). The
  screen helper moved its one thread between the user's desktop and the sign-in or lock screen's, which Windows refuses
  once a thread has used the screen, so a PC that was locked, or locked while connected, sent nothing. Now a fresh
  thread takes over on whichever desktop has the keyboard, each time it changes. If even that fails, the note under the
  picture says which desktop and the Windows error.

- **Defender's detections sit with Microsoft Defender** on a device's Security tab, rather than further down.

- **No false "service hasn't been rebuilt" warning after an agent update.** A Windows agent rebuilds its service just
  after it sends a report, so the first report from a new agent always shows the old service. Agent version now waits 30
  minutes for the service to catch up ("Updating: …") before it warns, and that warning opens the device at Agent service,
  not Agent run.

- **Remote screen on a phone or tablet.** The remote window fills a small screen and the picture is as wide as it can
  be. Tap to click, press and hold to right-click, drag with one finger, and scroll with two. **Keyboard** brings up the
  phone's own keyboard: what's typed goes to the remote computer, with Enter and Backspace as keys (with predictive text,
  a word is sent when it's finished). **Zoom** doubles the picture to move around with a finger (taps still click). A
  row of keys a phone doesn't have: Esc, Tab, Windows, the arrows, Enter, Backspace and Delete.

- **Start a virtual machine through its Hyper-V host** (Windows agent 2.1.31 on the host). A VM has no Wake-on-LAN, so
  its host's agent starts it instead: a **Start** button on the VM's page while Hyper-V says it's off or saved (**Resume**
  if it's paused), and beside each such VM in the host's Hyper-V list, for VMs Rollcall doesn't monitor. It's an action, so
  admins only, with actions turned on, and signed for that host and that VM's exact name. The agent starts only a VM
  Hyper-V lists there under exactly that name (never a wildcard), and says whether it came up within a minute. Scheduled
  actions can do it too ("Start a virtual machine", choosing the VMs), e.g. to start VMs before a backup window. A VM is
  matched to its host by name, as for "VM on SRV01"; if its Hyper-V name is different, start it from the host's list. After **Start**, the button says **Starting…** (through the page's refreshes) until the host's agent answers, then
  **Started ✓**; if it fails, you're told why and the button turns red with the reason.

- **A feature update no longer alerts as down while it runs.** Windows setup restarts a PC several times over an hour or
  two, longer than an ordinary restart is allowed. Once an upgrade from an ISO, the DVD drive or the Installation Assistant
  has started setup, the device is paused, through any restarts, for up to 4 hours, and resumed as soon as it reports the
  new version. If setup rolls back, the pause runs out by itself and the device's Feature update section says what's
  running.

- **Remote screen on a Windows PC showed only black** when the person was signed in over Remote Desktop: it captured the
  computer's own screen, which then has no display. It now shows the session someone is using (the computer's own if
  it's in use, otherwise the Remote Desktop one), and says if the picture is blank (Windows agent 2.1.30, agent service
  1.9.3). **Disconnect** now shows it's done, with **Connect again**.
  - **Ctrl+Alt+Del** button for Windows' sign-in and lock screens: sent with Windows' own SendSAS, the policy that allows
    a service to do that turned on only for that moment and put back as it was.
  - The display is woken when a screen session starts, and kept on while it's connected (it showed black until a key
    was pressed).
  - Only a screen session is shown to whoever is signed in; a command line isn't (it's still in Rollcall's log and the
    device's list). Windows agent service 1.9.4, Linux agent 2.0.8, macOS agent 1.2.4.

- **"Turn off old TLS and weak ciphers" is greyed out when nothing old or weak is turned on**, however that came about
  (Group Policy, say), not only when Rollcall did it.

- **Microsoft Defender quarantined agent 2.1.28** (as HackTool:PowerShell/PoshKeylogger.A) as it was written, so Windows
  agents stayed on 2.1.27. It matched a keyboard call the remote screen used to work out a key's scan code, which
  sending keys doesn't need; it's gone (Windows agent 2.1.29, agent service 1.9.1).

- **An agent update that doesn't install is now an alert.** When an agent fetches an update and then reports again on
  its old version, admins are told, with the agent's own reason (Windows agent 2.1.29 sends it), and the device shows an
  **Agent update** warning until it goes in. If it's the staged rollout's first device, the rollout stops straight away
  instead of after 20 minutes, saying why. A stopped rollout also shows as a bar across the top of the dashboard until
  it's dealt with.

- **Threats Defender dealt with show on the dashboard**: the Defender check is amber for a day after one, saying what it
  was and where, until it's acknowledged with its **Acknowledge** button (it was only a notification before); a threat
  found after that turns it amber again. Defender blocking Rollcall's own agent is
  a red alert.

- **A PC with several operating systems looked paused or off while it was up**: its row in the list showed the main
  entry's own checks, last report and uptime, though another of its operating systems was running. The row now shows
  the one running (its checks, uptime, latency and last check), and opening it opens that one's page
  ([#31](https://github.com/shoey79/rollcall/issues/31), thanks to [tomvining](https://github.com/tomvining) for the report).

- **Upgrade Windows from its DVD drive** (Windows agent 2.1.28): insert a Windows ISO in a virtual machine's DVD drive (or
  a disc in a PC's), and the device's **Feature update** section shows it at the next report, with a button to upgrade
  from it: no upload to the media library, and nothing copied to the PC. The same checks as an ISO from the library
  (signed by Microsoft, the PC's language and edition, setup's compatibility scan), then an upgrade that keeps apps and
  files.

- **A tidier Manage menu**: two columns, in groups (Devices, Find, Reports and data, On devices, Rollcall), so
  everything is still one click away; on a phone the columns stack. A group with nothing in it for you isn't shown.

- **Remote control** (turn on **Remote control** in Settings, Agents; admins only): a device's **Remote** button opens a
  command line (PowerShell on Windows, a shell on Linux and macOS) or its screen, with the mouse and keyboard, through the
  agent's own connection to Rollcall. Nothing is opened on the device's network. Each session is signed by Rollcall for
  that one device and belongs to the admin who opened it. Whoever is signed in is told when it starts and ends; on
  Windows a red bar shows at the top of the screen while it's on. Who connected, when and for how long is kept on the
  device's page and in the log. A session ends when the page closes, after 30 minutes with nothing done, or after 8 hours.
  - Windows agent 2.1.28 (agent service 1.9.0): PowerShell as the computer's account; the screen through a helper in
    the session at the computer's screen, which also shows the sign-in and UAC screens.
  - Linux agent 2.0.8: a shell as root; an X11 desktop with xdotool and ImageMagick or ffmpeg (not Wayland yet).
  - macOS agent 1.2.3: zsh as root; the screen and mouse need Screen Recording and Accessibility allowed for the agent.

- **"Upgrade Windows from your ISO" failed with "it didn't have a good signature for this device"** (Windows agent
  2.1.28). The agent checked the action when it arrived, then kept only some of its fields for the task that runs it,
  so the second check failed. Installing a Software Center update had the same gap. Every field Rollcall sent is now kept.

- **Shut down** (Windows agent 2.1.28, Linux agent 2.0.8), on one device or many: like **Restart**, when nobody's using
  it or after warning whoever is, but Rollcall first shows a number to type back. The number is made by Rollcall for that
  admin, that action and those devices, works once and runs out after three minutes, and Rollcall checks it before
  anything is sent. A computer shut down from Rollcall is paused until it's back, so it doesn't alert as down.

- **Actions with nothing to do are greyed out** on a device's Actions: **Turn on Wake-on-LAN** once it's on (or when the
  network card can't wake it), **Back up BitLocker key to AD** once the key is there, **Turn off old TLS** once done (saying
  if a restart is still needed) and **Undo** until there's something to undo. It's read from how the device is now, so the
  button comes back if the setting is changed again. Wake-on-LAN isn't offered on virtual machines, which their host starts.

- **Monthly report** (**Manage → Monthly report**, admins): uptime, patching, feature updates, backups, certificates due,
  vulnerabilities, actions and Administrators changes for a month, as a PDF to download, or emailed with the PDF attached
  on the 1st for the month before (to the Email settings' addresses or ones you give). Rollcall's history is kept for a
  week by default, so each finished day is now rolled up for the report as it ends; the first report covers the days
  from when you updated (and as far back as history still went).

- **Scheduled actions** (**Manage → Scheduled actions**, admins): an action on a group or on chosen devices, again and
  again at the time you set: weekly on chosen days, monthly on a day of the month, or on the nth weekday of the month with
  up to 14 days after it (for example 2 days after Patch Tuesday). Check for or install updates, restart, update the
  browsers or Defender, run a Defender scan, refresh Group Policy or change the LAPS password; each run is sent as an
  action on many devices, so each device's is signed for it alone and is in its Actions list. A group's devices are looked
  up at each run. **Run now**, **Pause**, and the last run's progress from the list.

- **Group Policy's audit policy changes are one line** (Windows agent 2.1.20). While two audit settings disagree (old-style Audit Policy and Advanced Audit Policy in the same GPO, say), Group Policy changes the audit policy at every refresh, and Windows logs an "Audit policy changed" (4719) for each subcategory: hundreds every few minutes. Those made by the computer itself now show in Security events as one line a minute, "Audit policy re-applied by Group Policy", with how many changes and which subcategories, and don't alert. An audit policy change made by an account still alerts, as before.
  - They no longer push other security events out of the list either.

- **Mac and pfSense/FreeBSD agents no longer drop every "r"** (Mac agent 1.2.2, FreeBSD agent 2.0.6, OpenWrt agent 2.0.5). Text they sent to Rollcall, such as log lines, service and software names and errors, lost every letter r ("Repot sent", "Agent sevice stated"). The step that removes carriage returns used a pattern that only Linux's sed reads as a carriage return; macOS and FreeBSD read it as the letter r. Carriage returns are now removed another way, and the router agent gets the same change.

- **Shorter Schedule and alerts tab** on a device's Edit: each option shows just its name, with the explanation behind its "i".

- **Email when a new agent is waiting for approval**, with its name, address and system, and whether it's replacing a device's existing agent. It's sent straight away, under **Email about: Agent checks and log events** in Settings. An agent asking again while it waits doesn't send another.

- **Turn off old TLS and weak ciphers from Rollcall** (Windows agent 2.1.21), from a device's **Old TLS and weak ciphers** section or **Actions** on many devices: what IIS Crypto's Best Practices template sets (SSL and TLS 1.0/1.1 off, TLS 1.2 on, the NULL, DES, 3DES, RC2, RC4 and MD5 ciphers off, .NET on Windows' TLS). It takes effect at the next restart, offered until then, and **Undo** puts the old values back.
  - The Weak TLS check now reads the cipher keys correctly. Their names have a "/" (RC4 128/128), which PowerShell's registry commands read as a path separator.

- **App updates when the newest version can't be installed silently**: PowerShell 7.7 and later only come as an MSIX package, installed per user. Rollcall now updates to the newest earlier version with an installer it can run (PowerShell 7.6, its long-term release), and says so plainly if that's already installed. Deployment groups and Self Service do the same.

- **Feature updates** (Windows agent 2.1.22), for Windows PCs: a **Feature update** check and section with the edition and version (Pro 24H2, say) and when its updates end, amber once they've ended or within 60 days. Home and Pro get a year less than Enterprise and Education, so a Pro PC on 24H2 has had no updates since October 2026 while Windows Update says nothing is available.
  - **What's holding it back**: Group Policy (kept on a version, deferred, turned off or paused), WSUS or Configuration Manager, and Windows' own verdict on each newer version (requirements it doesn't meet, Microsoft safeguard holds), plus free space, TPM and Secure Boot.
  - **Start the feature update**, now or once nobody is signed in: from Windows Update, or Microsoft's Windows 11 Installation Assistant (downloaded from Microsoft and run only if signed by Microsoft). Never past a policy or a block Windows has recorded; PCs under Configuration Manager or WSUS are left to them.
  - The Vulnerabilities check says when the version is out of support, so its Windows fixes only come with the feature update.
  - **Upgrade from an ISO** (Windows agent 2.1.26), for a PC no enablement package can take on (21H2 on an unsupported processor, say): choose a Windows 11 ISO from the media library; the agent fetches it over Rollcall's HTTPS, checks it's the file you uploaded, sets `AllowUpgradesWithUnsupportedTPMOrCPU` and runs Windows setup from it as an upgrade that keeps apps and files. Before starting, it checks the ISO is in the PC's language and has its architecture and edition, and waits for setup's compatibility scan to pass; otherwise nothing changes and the result says why.
  - A device whose operating system is excluded as end of life (**End-of-life operating systems**, or **Treat this device as end of life**) isn't alerted about its feature update either. Versions held back for the same reason are listed together.
  - **Unsupported hardware on 24H2 and 25H2** (Windows agent 2.1.25), an older processor, say: Windows Update won't offer the feature update, so the action installs Microsoft's enablement package instead, from Microsoft's own address (checked against the file Microsoft published): 26H2's (KB5121794) from 24H2 or 25H2 once the September 2026 update is in, otherwise 25H2's (KB5054156), signed by Microsoft and with no hardware check. The check says so, and no longer lists the PC's own version as something in the way.

- **No short-lived "Reboot pending" for Edge's own update**: when Windows Update installs Microsoft Edge (or Defender's definitions, WebView2 or the Malicious Software Removal Tool), which never need a restart, Windows' brief "restart pending" while it finishes no longer counts as a reboot needed. As before, it only counts if it's still there an hour later; until then the device's page says "Not yet: Windows is finishing an update".

- **Media library** (**Manage → Media library**): Windows ISOs kept on Rollcall, for agents to upgrade PCs from. Uploads send twelve pieces at once, retrying any that fail (a dropped connection or Home Assistant restarting is waited out, trying again for as long as it takes); Rollcall saves the pieces one at a time, so on a hard disk it carries on working while an ISO arrives, and a full disk is said in words, and show a bar with the speed now and on average, how many pieces were tried again, and **Cancel** while you carry on using Rollcall; if the page is closed, the upload is listed as unfinished and can be carried on, sending just the pieces still missing, or discarded.

## 1.146.0 - 2026-12-28

- **Mac, pfSense/FreeBSD and router agents join when plain HTTP is off** (Mac agent 1.2.1, FreeBSD agent 2.0.5, OpenWrt agent 2.0.4) ([#30](https://github.com/shoey79/rollcall/issues/30), thanks to [tomvining](https://github.com/tomvining) for the report). Their downloads now carry Rollcall's HTTPS port as well as its certificate, so a new install sends its first report over HTTPS, as the Windows and Linux agents already do. Before, the first report went over plain HTTP, and with plain HTTP turned off it never got through.
  - The Mac installer waits for the first report and shows how it went, instead of "Another run is still going; skipped this one".

- **BitLocker key in AD**, a new check for domain-joined devices (Windows agent 2.1.18): amber when a BitLocker-protected drive's current recovery key isn't stored in Active Directory, only an older one is, or the drive has no recovery password.
  - Each device's agent reports its recovery passwords' IDs (never the passwords), and the PDC emulator's agent lists the recovery entries in AD once an hour (their names, never the passwords). Rollcall matches them.
  - **Back up BitLocker key to AD**, an action for one device or many: backs up each protected drive's recovery key to AD, or to Entra ID on an Entra-joined device, adding a recovery password first to a drive that has none.
  - Virtual machines that use BitLocker now get the BitLocker check too. Ones that don't are still not expected to.
  - When Group Policy doesn't allow a drive's key in AD (Windows agent 2.1.19), the result names the policy to change for that kind of drive: fixed data drives have their own, separate from the operating system drive's.
  - The guide says which Group Policy setting backs keys up (the older Windows Vista one is ignored by Windows 10 and 11), and that drives encrypted before it applied need backing up once.

- **Turn on Wake-on-LAN from Rollcall** (Windows agent 2.1.16), for one device from its Network tab or many at once. On each wired card it turns on "wake on magic packet" in the driver (and its wake-from-shut-down and PME settings where it has them), lets the card wake the computer, and turns Fast Startup off, which otherwise stops most cards waking a shut-down computer. The card's settings take effect at the next restart. The BIOS has a setting of its own, which Windows can't change.
  - The Network tab says, for each wired card, whether Wake-on-LAN is on (or on in the card but not allowed to wake the computer), and whether Fast Startup is on.
  - The **Turn on Wake-on-LAN** button shows only while the agent says Wake-on-LAN is off or Fast Startup is on; otherwise the tab says it's on.
  - Physical computers only (Windows agent 2.1.17): a virtual machine's cards look like hardware from inside, but its host starts it, so it isn't shown or offered there.

- **Deployment groups.** **Manage → Deployment groups** (admins, with Actions on) keeps chosen software on chosen Windows agent devices: make a group, tick its devices, tick the winget apps they should have, and Rollcall installs what's missing and keeps it that way. Rollcall comes with no groups, apps or rules of its own.
  - Each app: install and keep up to date, install one version only (never downgraded), install once and leave updates to it, or uninstall.
  - When: straight away, or in a time window (with **Run now**). If an app to update or remove is open: wait until it's closed, or warn and close it.
  - Optional: try one device first (the rest an hour after it worked there), and an alert when a step fails.
  - One step at a time on each device, as the install, update and uninstall actions Rollcall already sends (Windows agent 2.1.12 or later): nothing new for the agents. A grid shows each device against each app: done, on its way, waiting, can't yet, or failed (tried again after 6 hours, up to 3 times, then **Retry**).
  - Admins only. An app must be in the winget catalogue; an installer that only installs per user can't be deployed. Deployment groups are included in an export.
  - **Keep up to date where installed (never installs):** updates the copies already there and leaves PCs without it alone, for an app such as Duo that needs its settings to install.
  - **Install options** (Windows agent 2.1.15): `NAME=value` pairs added after an app's silent switches (e.g. Duo's IKEY, SKEY and HOST). Kept as a secret: never shown again, not exported, sent only in a signed step over Rollcall's HTTPS, and dropped by the agent once it has run. TRANSFORMS and PATCH aren't allowed.
  - **Your installers** (Windows agent 2.1.15): upload an .msi (with a transform made in Orca, if you like) or an .exe with its silent switches, and tick it in any group. Kept on Rollcall and fetched by the agents from Rollcall's own HTTPS with their token, only while they have a step for it, each file checked by SHA-256.
  - **Windows agent 2.1.15:** runs your own installers and transforms, and takes install options.

- **Click a program on the Known vulnerabilities card** to see the devices that need it updated. Each line under the ring (Google Chrome, Windows, 7-Zip…) opens a window listing every device that has it, the known-exploited first, with the version installed, how many CVEs, the worst score and what fixes it. Click a device for its Vulnerabilities tab.
  - A device whose Vulnerabilities check is set not to alert (its operating system or programs excluded, or quietened) says so there, which explains a line on the card when the ring counts every device as fine.

- **The search in Settings' Apps that may be updated works with apps ticked.** Ticked apps always stayed in view, so with many ticked a search seemed to do nothing. It now shows only what matches, ticked or not (hidden ones stay ticked), and says when nothing on your devices matches, with where to add an app that isn't on them yet. The same for Services to watch.

- **The search box says "Search anything…"**, short enough for a phone; pointing at it lists what it searches.

- **An Overview card's window shows each line in full.** Long lines, such as why a device's vulnerabilities aren't alerted, were cut off with "…"; in the window they now wrap, and on the card itself pointing at one shows all of it.

- **Adding someone to a privileged group alerts once.** An addition to Domain Admins or another privileged group raised the new Privileged access alert, and the Security check went amber for the same event, so it needed acknowledging twice; on the PDC emulator Domain security could alert on it a third time.
  - Security now leaves these to Privileged access. The event is still listed on the Security tab, marked "Alerted under Privileged access", and additions to other groups turn Security amber as before.
  - Domain security does the same for an addition a domain controller's Privileged access check has already alerted on.
  - With **Additions to privileged groups** set to off, Security and Domain security alert on them as they used to.

- **Acknowledging isn't followed by an "OK".** Acknowledging a red alert on the dashboard (Privileged access, say) turned the check green, which sent a 🟢 "Privileged access OK: No additions to privileged groups in 24 hours", as though it had recovered and nothing had happened.
  - Now the phone's alert changes to say who acknowledged it, as the phone's own **Acknowledge** button does, and no 🟢 follows. A check that really recovers later still says so.
  - Privileged access's green after acknowledging says "1 addition to a privileged group in 24 hours, acknowledged" until the day is up.

## 1.145.0 - 2026-12-27

- **Media apps no longer go amber after Rollcall restarts or updates**. Sonarr, Radarr, Lidarr, SABnzbd, Ombi and the other apps read through a device's agent used to show amber "waiting for the agent to read it" for several minutes after every restart, until the agents reported again.
  - The agents' latest answers are now kept across a restart, so the apps carry on straight away.
  - If an app has no answer yet just after Rollcall starts, it's grey "waiting for the agent's first report", with no alert, for up to 15 minutes.
  - Only the answers are kept (the apps' own replies), never their API keys.

- **The guide is up to date with what Rollcall does today**.
  - Every screenshot taken again from the demo, and new ones of search, Missing checks together, an IR receiver's page, a UniFi controller, Group Policy changes, Privileged access and the app update tick boxes.
  - The Options table now lists every setting (39 were missing), and is made from Rollcall's own settings so it can't fall behind again: a test fails if it does.
  - New or rewritten: search, Missing checks together, the sensor Remove button, app update tick boxes and which installer is used, Software changes, Group Policy update, acknowledging from the phone, and the Actions window's Refresh. Links within the guide are checked too.

- **The phone patch check no longer waits on Samsung's and Google's sites.** It answers from what it last read and reads again in the background, so on a network without internet, the Home Assistant tab and the phone's checks don't hang while the lookups time out.

- **Search lists each program once** (with its version and publisher), and at most three matches per device.

## 1.144.0 - 2026-12-26

- **Is a phone's security patch the newest for it?** For a phone linked through the Home Assistant Companion app, Rollcall now compares its security patch level with the newest available.
  - For a Samsung, the newest comes from Samsung's release notes for that model, found from the model in Home Assistant. Updates reach each network at different times, so a **region code** box in Edit (for example BTU or EUX) picks the right notes. Left empty, the unbranded UK and European ones are tried.
  - Any other Android phone is compared with Google's monthly Android security bulletin.
  - The phone's page gets an **Update available** tile with the build, its release date and a link to the release notes. It's amber once a Samsung release is more than a week old and not installed, or once the phone is more than a month behind the bulletin.
  - Read about twice a day per model. Only the model and region are sent, in the page address. If a page can't be read, the phone's page says it couldn't check.

- **Fix: Microsoft's runtimes "can't update"**. These failed with "has no 64-bit (or 32-bit) installer, the kind installed here".
  - The VC++ 2013 x64 runtime lists itself among Windows' 32-bit programs. A package made for one kind, like `Microsoft.VCRedist.2013.x64`, is now taken as that kind.
  - VSTOR's only installer is marked 32-bit but installs the 64-bit runtime. A 64-bit copy may now be updated by the maker's only installer when that installer is 32-bit.
  - A lone 64-bit installer still never updates a 32-bit copy, since that would leave two copies (the VLC case).

- **Remove an added sensor where you added it**. In a device's Edit, a Home Assistant sensor or reading you've added now says **Added** with a **Remove** button beside it, instead of only having the ✕ further down in the list of checks.

- **Search anything**. The search box now looks through everything Rollcall knows about each device, not just names, addresses and checks.
  - That covers make, model and serial number, operating system, who's signed in, hardware (CPU, memory, disks, graphics, BIOS), network cards (maker, name, MAC address, addresses), installed programs, the device's Wi-Fi from UniFi, its checks and its notes.
  - Each word you type must be found somewhere on the device, so "dell optiplex" or "intel i219" works.
  - Each device it finds says where the match was, for example "🔎 Network card: Intel(R) Ethernet Connection I219-LM".

- **Choose app updates with tick boxes**. In Settings, **Apps that may be updated** now lists every program on your devices that the winget catalogue knows. Each shows how many devices have it and how many of those are behind, with the out-of-date ones first, and a search box. Tick one and its **Update** button appears on the devices' Software lists. IDs can still be added by hand for apps no device has yet.

- **Visual C++ runtimes**. Both the x64 and x86 runtimes are now on the standard list of apps Rollcall updates, and **Install an app** has both. Rollcall now recognises Microsoft's new "v14" names, so the dialog says **Update** rather than **Install** for a runtime that's already there.

- **Privileged access**. Someone added to Domain Admins, Enterprise Admins, Schema Admins, a computer's Administrators group (sudo or root on Linux) or another privileged group now alerts at once.
  - Seen from the security log's events (4728, 4732, 4756) as soon as the agent reports them, and also from the group's own member list.
  - Red on servers and domain controllers, amber on workstations, for 24 hours until acknowledged. **Additions to privileged groups** in Settings can make it amber everywhere, or turn it off; Domain security's additions follow the same setting.
  - Changes Windows makes itself (Restricted Groups, LAPS), filtered security events and accounts ignored as `admin:ACCOUNT` don't count.

- **UniFi Network**. Tick **UniFi (API)** on your UniFi controller and enter an API key, a local read-only account, or both.
  - The controller's check goes red when an access point, switch or gateway is offline.
  - A **UniFi** tab lists its devices, what happened in the last day (restarts, outages, channel changes) and the clients Rollcall doesn't monitor, each with **Add**.
  - Each device's page says how it's connected: which access point, network name, channel and signal, or which switch.
  - Shared blips say why when the controller knows, for example "AP01 restarted" or "all on AP01".

- **Acknowledge from your phone, and escalation**.
  - Red alerts in the Home Assistant app have an **Acknowledge** button, and so do alerts on the dashboard. Acknowledging replaces everyone's notification with who acknowledged it, and the dashboard shows the same.
  - New settings: **Escalate after** (minutes) and **Escalate to**. A red alert nobody has acknowledged in that time is sent once to the second person. An alert that clears first is never escalated.

- **Group Policy changes** on domain controllers (Windows agent 2.1.14).
  - Lists GPOs created, edited, deleted, renamed or switched on or off, and links changed on a domain, site or OU, with who made the change and when. Changes are kept for 30 days.
  - Amber for 24 hours after a change until it's acknowledged. **Alert on Group Policy changes** in Settings turns the amber off.
  - Needs **Audit Directory Service Changes** (Success) on the domain controllers; the check says when it's off.

- **Devices that miss a check together**. Several devices missing the same check, and all answering again at the retry, usually means something they share stopped answering for a moment, such as a Wi-Fi access point or router. Rollcall now learns which devices do this: three times together in a week links them.
  - When a linked device misses a check, it isn't shown amber. Rollcall re-checks it straight away.
  - If the others in its group missed at the same moment and it's answering again, that's a **shared blip**. It doesn't alert or count against uptime, and shows as a grey mark on the uptime bar.
  - If it's still not answering at the retry, it goes amber, then red, as usual. A miss on its own still counts as down.
  - A **Missing checks together** panel on the Overview lists each group and how often it happened this week, and each device's page says who it misses checks with.

- **Ignore single missed checks**, a new tick in a device's Edit. One missed check is re-checked straight away and isn't shown amber or counted against uptime. If the device is still not answering at the retry, it goes amber, then red, and the first miss counts after all.

- **The classic dashboard has been retired**. Everyone now gets the side menu, the Overview with charts and a page for each device, including people who had chosen Classic. The **New / Classic** switch, **Try the new look**, and the **Dashboard style for new users** setting (`ui_style`) are gone. Each person's other choices (light or dark, the tab Rollcall opens on, columns) are kept.

- **Per day lists show today first**, with earlier days below. This covers the firewall's Email, Attacks and Messages logs and a device's event log summary.

- **A device's Actions list updates itself**. While something is on its way (sent, waiting or running), it's read again every 10 seconds until everything has finished. If you're partway through choosing an action, only the History list changes, so nothing you've picked is lost. A **Refresh** button at the bottom reads it again straight away, and the time it was last read shows beside it.

- **Fix (test build 1): "wordpress.org sent something that isn't a zip"**. Rollcall read only the first part of the download before checking it. It now reads the whole file. Starlink's answers had the same fault and are read whole too.

- **WinRAR on the default list of apps updated from Rollcall**: its winget installer is for the whole computer and silent (`-s1`), so it's offered the **Update** button like VLC and 7-Zip, unless your own list says otherwise.

- **A failed install, uninstall or WordPress update alerts**. A **Software changes** check goes amber on the dashboard with each failure and why, for up to a week. Acknowledge it to clear those; another failure alerts again, and one that later works for the same app clears by itself.

- **Update WordPress plugins, themes and WordPress itself from Rollcall** (Windows agent 2.1.13): an **Update** button by each one with a newer version in a site's WordPress section, and **Update all** for a site's plugins and themes (admins, with Actions on).
    - Rollcall downloads the release from wordpress.org and checks every file against wordpress.org's own checksums for that version (plugins and WordPress; wordpress.org publishes none for themes, so a theme is taken as served over HTTPS), then signs the zip's SHA-256 into the request.
    - The agent checks its download against that SHA-256, unpacks it beside the old folder (so the files get the site's own permissions), puts the site into maintenance mode for the swap, then loads its home page: if it now errors, the old version goes back.
    - wp-config.php and the database are never opened. If a new WordPress needs a database update, WordPress asks the next admin who signs in. The old files are kept for a day in the agent's own folder, never left where the web could reach them.
    - Must-use plugins, single-file plugins and plugins not on wordpress.org are left to WordPress.

- **Get more from Rollcall brought up to date**:
    - New rows: Self Service (where there are Windows workstations), app updates from Rollcall, the compromise check, and One PC, several operating systems (once Rollcall sees devices that look like one PC).
    - Macs count: in Agents on your computers, the agent service, and Agents that update themselves (macOS on its own; before, a Mac was counted as pfSense / FreeBSD).
    - Updates and restarts from Rollcall now mentions installing and uninstalling apps.

- **Spam and email threats on the Overview open the firewall's Email log**, searched for that sender, rather than the firewall's Overview. Attacks on the Overview's firewall card open its Attacks log the same way, searched for the address.

## 1.143.0 - 2026-12-25

- **Install an app from Rollcall** (Windows agent 2.1.12): **Install an app…** on a Windows device's **Software** list (admins, with Actions on) opens Rollcall's list of well-known apps, in groups: browsers (Chrome, Firefox), media (VLC, Audacity, HandBrake, OBS Studio), compression (7-Zip, PeaZip), passwords (KeePassXC, KeePass, Bitwarden), documents and PDF, email and meetings, graphics, remote support, utilities, development tools and runtimes.
    - Each is installed silently for everyone on the computer: its newest version from winget's catalogue, downloaded from the publisher, checked against its SHA-256 and run by the agent, as app updates are.
    - Only apps with a silent installer for the whole computer are on the list (one that installs per user would install for the agent's own account). The list shows what's installed already, with **Update** where it's older than the newest and **Reinstall** where it's current. Each group's heading stands out from the apps under it.

- **Uninstall a program from Rollcall** (Windows agent 2.1.12). An **Uninstall** button by each program on a Windows device's **Software** list (admins, with Actions on), e.g. to remove the older of two VLC copies, 32- and 64-bit.
    - Rollcall names only the entry, by its Uninstall key, name and version. The agent checks it's still that program and version, then removes it silently: with Windows Installer for an MSI, the program's own quiet uninstall where it has one, or NSIS's or Inno Setup's silent switch. One that would wait for someone to click isn't started.
    - Asked in Rollcall's own dialog: straight away (closing it if open), once nobody has it open, or after warning whoever is signed in (5 to 60 minutes). It's done when the entry has gone from the list. The Software list shows how far each one has got (asked, waiting, uninstalling, failed with why), so the button isn't offered again while one is on its way; the same for installs.
    - Programs installed for one user only, and Rollcall's own agent, can't be removed this way.

- **Installed applications on a Mac** (macOS agent 1.2.0), on the device's **Software** tab as for Windows and Linux: each application's name, version, publisher (from who signed it: Apple, the Mac App Store or the developer), date and whether it's for one user. Test build 13 fix: the Software tab wasn't shown for Macs. Apple's own are those in Applications (Safari included), not its helpers elsewhere. Read with `system_profiler` once a day, or when /Applications changes; applications in the Applications folders that it misses (it relies on Spotlight, which can be off) are read from their own bundles.
    - Homebrew's formulae and casks too, with the newer version where Homebrew already knows of one (from its own cache: nothing is downloaded or updated).
    - Apple's own updates are counted by the update check, as before.

- **A Mac's agent logs** (macOS agent 1.2.0): **Show the agent's logs** on the Mac's **Agent** tab (admins). A Mac keeps no connection open, so Rollcall asks for the log and it comes with the next report: within seconds with the agent service on, else within 5 minutes. The dialog waits for it.

- **A Mac's IPv6 addresses** (macOS agent 1.2.0): its details listed only IPv4. Now IPv6 too, except link-local, loopback and the temporary privacy addresses macOS replaces each day.

- **Failed sign-ins show the name of the address they came from**: Rollcall looks up each address's name by reverse DNS and shows it beside the address on the Security tab (e.g. "admin from 192.168.1.50 = pc01.contoso.local (PC01)"). Looked up when the page opens, at most two seconds, and kept for six hours.

- **Latency on the device's Network tab**: the ping time, when it was checked, where from (a relay) and the last 24 hours' uptime, at the top of the Network tab as well as in the dashboard's Latency column.

- **Spam and email threats on the Overview show the subject**: each sender's newest subject line, and how many other subjects it sent (editors and admins, as before).

- **Fix: a new Mac agent waited half an hour before updating**. A new agent version goes to one device first, and Rollcall waited 30 minutes for a server to try it before a workstation could. Macs are all workstations, so every Mac update waited. The wait now applies only where that kind of agent has servers.

- **Compromise check on Linux and macOS** (Linux agent 2.0.7, macOS agent 1.1.0). It said it needed a Windows agent; now the Linux and Mac agents send their own list every 15 minutes, compared with each device's normal as on Windows.
    - Compared: systemd services and timers, cron jobs, launchd daemons and launch agents, sign-in and start-up scripts, SSH keys allowed to sign in (as fingerprints, never the keys), sudo rules and a Mac's configuration profiles and hidden administrators.
    - Red whenever found: a library in `/etc/ld.so.preload` and a second account with root's user ID.
    - Protections: the firewall, SELinux or AppArmor, System Integrity Protection and Gatekeeper turned off, and a Mac's Remote Login or Screen Sharing turned on.
    - Commands running from a temporary folder, downloading and running something, decoding hidden text or opening a shell over the network are called out.
    - The device page says which agent version it needs, and the router and firewall agents no longer show the check at all.

- **Agent service on a Mac** (macOS agent 1.1.0). A second launchd job that posts the Mac's status every 30 seconds, so Rollcall knows within a minute or two when it's gone, shows a shutdown as Restarting, and Check now runs at once. Turned on like the Windows and Linux ones (the **Agent service** option, or the Mac's Agent tab); Macs count as workstations.

- **Fix: "update check failed" on a Mac** (macOS agent 1.1.0; macOS 10.15). With no update from macOS's updater in its install history, the agent called its whole update check failed. It now reports the waiting updates and leaves out when one was last installed.

- **A macOS tab** on the Overview, for devices with the Mac agent (they were under Linux), and **macOS (agent)** in views' Operating system rule.

- **Fix: a Windows agent could stop reporting after updating itself** (Windows agent 2.1.10). Its log said "Agent update: Cannot create a file when that file already exists". Another run of the agent (an action it had just started) still had the old script open, so the old copy was deleted but the new one couldn't take its place, leaving nothing to run.
    - The new version is now swapped in with Windows' own replace, which never leaves the script missing. It's tried again if the file is briefly busy, and put back from the new or old copy if it has somehow gone.
    - The update goes in before an action starts, and waits for the next report while an action is running.

- **Fix: choosing a device's icon on a phone.** Tapping **Icon** in Edit seemed to do nothing: the fields stack on a phone, and the list opened below "Line under the name", out of sight under the Save bar. It now opens straight under the Icon button and scrolls into view.

- **Apps read through the agent follow redirects that stay on the computer** (Windows agent 2.1.11, Linux agent 2.0.6). An app sending its API to its URL base or its https port on localhost used to show "redirected (HTTP 302)".
    - A redirect that stays on this computer (localhost, 127.0.0.1 or ::1, http or https) is followed, up to three times, with the key.
    - One that points anywhere else isn't, and the key never goes there. The check now says where it pointed, without its query.
    - A redirect to the app's login page says the app didn't take the key. A web page instead of the API says to check the URL base.

- **Fix: apps read through a Windows agent stayed on "waiting for the agent to read it"** (Windows agent 2.1.10). Windows PowerShell 5.1 passes a list of answers on as one item, so Rollcall couldn't read them. Now also tested in Windows PowerShell 5.1 on GitHub's Windows machines.

- **Group Policy update in Actions**, for one computer or many: **Group Policy update (gpupdate /force)**, under Group Policy.
    - The agent gets the computer's settings, then runs `gpupdate /target:user` in each signed-in user's own session for their settings, as the Group Policy console's "Group Policy Update" does. A console window may show for a moment.
    - User settings need Windows agent 2.1.8; older agents get the computer's settings only. Self Service's "get the latest settings" gets both too.

- **Download and request apps, read with their API keys**: Sonarr, Radarr, Lidarr, Readarr, Prowlarr, Bazarr, SABnzbd, Ombi, and Overseerr or Jellyseerr. Tick the app on a device (e.g. **Sonarr (API key)**) and enter its key. A device can have any number of them, each with its own address and key.
    - Amber for the app's own health warnings and errors, queue errors, a nearly full folder, a paused SABnzbd or a failed download, requests in Overseerr needing a restart. Red, with an alert, if it stops answering.
    - Shown: version, update available, the queue (SABnzbd's speed and what's left), free space, failed downloads and requests waiting for approval, with each app in full on the device's new **Apps** tab.
    - Read only. Each key goes only to its own address, is never shown again, and is in backups only when sealed with a passphrase.
    - Test build 2 fix: the Apps tab said "Couldn't read it" above each reading. The check's line is now short enough not to be cut off; the Apps tab has the app's messages in full.
    - **Apps listening on localhost only** can be read through the device's agent instead: tick **Read it through this device's agent** (Windows agent 2.1.9, Linux agent 2.0.5). Rollcall sends the key signed, only over its HTTPS. The agent reads the app at once with its own fixed requests, on its own computer only, and sends the answers (never the key) with its next report.

- **A macOS agent**, for Macs on macOS 10.15 or later. It's a shell script using only what macOS has (curl, openssl, launchd), so nothing needs installing: **Agents → macOS → Download**, then `sudo sh rollcall-agent-macos.sh --install`.
    - It reports uptime, CPU, memory, load, disks (the startup disk and other local disks) and network interfaces with traffic and errors.
    - It reports the macOS updates waiting (checked once a day) and when one was last installed.
    - **Mac security:** FileVault, the firewall, Gatekeeper and System Integrity Protection, amber when any is off.
    - It updates itself, taking only updates signed with Rollcall's key, and uses Rollcall's HTTPS like the other agents.
    - Tested on a real Mac in GitHub's checks.

- **One PC, several operating systems** ([#29](https://github.com/shoey79/rollcall/issues/29), thanks to [tomvining](https://github.com/tomvining) for the request). A PC that starts more than one operating system, each with its own agent, can be combined into one PC: on a device's Overview, **Same PC as another device? → Combine**.
    - Only the PC's main entry is listed and counted. Its row shows whichever operating system is running ("Running Ubuntu · also Windows 11").
    - The one running is monitored as usual. The others show as not running and never alert for being off. Rollcall tells which is running from the agents, as a ping answers for whichever is up.
    - With none running, the main entry stands for the PC and alerts by its own monitoring schedule.
    - Each keeps its own agent, checks and history. **Separate again** puts them back as they were.
    - **Not needed here** hides the offer on a device, and **Hide on every device** turns it off everywhere. **Settings → Display → Offer "Same PC as another device?"** brings it back, on every device.
    - **Suggested from the hardware** (stage 3): devices with the same serial number or the same physical network card are suggested as one PC, on the Overview (**Same PC?**) and on the device's page, with **Combine** and **Not the same PC**. Names and addresses aren't used, as they may differ or match. Two devices running at the same time aren't suggested, and neither are virtual machines (a VM doesn't dual-boot; cloned VMs can share a serial or MAC address).
    - **A tab for each operating system** (stage 2) along the top of each one's page, the running one with a green dot, opening on the same tab.

## 1.142.0 - 2026-12-24

- **Self Service, tidied up** (Windows agent 2.1.4, tray program 1.0.3):
    - **Files holding passwords:** **Show files** now lists every file, each with its own **Show** button, instead of opening only the first. A new **Ignore** keeps them as they are and tells IT: the computer's page says "jsmith chose to keep files holding passwords". A new file asks again.
    - **Restart is gone** from Self Service: no restart button, tool or setting. A saved setting that allowed it loads without it.
    - **No update button for apps IT delivers through Software Center.** That covers Software Center's own updates, and Chrome or Edge with their own updates turned off by policy. The window says "IT delivers this update through Software Center".
    - **An update's button stays away once it's done**, until the next software check confirms the new version. It used to come back with the next reply, so an app could still say "Update" after it had updated. While it runs it says "Updating now", then "Updated. This goes once the next software check confirms it". If that check still shows the old version, the button comes back.
    - **A Check again button** at the bottom of the window (F5 still works too), and the **Rollcall icon** at the top.
    - **The hourly limit is shown.** When the computer has used its presses for the hour, the window says so and when they can ask again, in place of the buttons. A refused press now says "Not done: …" in the window. Before, the refusal only showed on Rollcall's own page.

- **Check for updates and Install updates also run Configuration Manager's own cycles** on computers with the client (Windows agent 2.1.7), from the dashboard and from Self Service alike.
    - First Machine Policy Retrieval and Evaluation, so updates and apps deployed since the client last looked are known.
    - Then Application Deployment Evaluation, Software Updates Scan and Software Updates Deployment Evaluation.
    - Last, Hardware and Software Inventory, so the Configuration Manager console sees the result.
    - Check reports how many updates and apps are waiting in Software Center. Install runs the evaluations and inventories again once the updates are in.

- **App updates keep to the installed copy's kind** (VLC, 24 Dec: updating a 32-bit VLC put the 64-bit one in beside it, so both were listed and the old one still looked out of date).
    - An update now uses the installer of the same architecture as the copy being updated, 32-bit for 32-bit, so it replaces it. If the app has no installer of that kind, Rollcall says so instead of adding a second copy.
    - Where an older copy sits beside a newer one of the other kind, the device's Software tab says "A 64-bit copy of 3.0.24 is also installed: remove this one", with no Update button. Self Service says the older copy is IT's to remove.
    - If Rollcall can't get an update's installer details, Self Service says "This can't be updated from here at the moment" instead of "Getting the update ready" for ever. Rollcall tries again every 6 hours.

- **The Self Service "files holding passwords" window is as wide as its longest location** (up to the screen's width), so each stays on one line. It's now an ordinary window: it no longer stays on top of everything, has a taskbar button, and can be resized or minimised (tray program 1.0.5, Windows agent 2.1.6).

- **No more "Agents report over plain HTTP" above the download tabs** when agents report over Rollcall's own HTTPS. It only looked at the own-certificate setting. The HTTPS section on the same page already says when agents really do report over plain HTTP.

- **The Linux agent's install command no longer takes an Immich API key** (Linux agent 2.0.4). Set the key on the device's page instead (**Immich → API key → Set…**). A key given at install by an older agent is kept until one is set there.

## 1.141.0 - 2026-12-24

- **Rotate a LAPS password now.** A device whose password Windows LAPS manages has a **Rotate now** button in its LAPS section (and the action is in Actions under LAPS), so an overdue password needn't wait for LAPS's next run.
    - The agent runs Windows LAPS's own `Reset-LapsPassword` as SYSTEM. LAPS makes the new password and backs it up where its policy says; the agent never sees it.
    - Offered only where Windows LAPS is in use: legacy LAPS rotates only when its expiry passes.
    - Needs Windows agent 2.1.3.

- **A firewall upgrade clears its "update available" straight away.** After upgrading pfSense to 2.9.2, the Updates row still said "2.9.2 available" until the next day's check.
    - The firewall agent (2.0.4) checks again as soon as the installed version changes.
    - Rollcall also ignores an "available" version that's no newer than the installed one (2.9.2-RELEASE counts as 2.9.2).

- **Alerts sit higher on the Overview**, straight under Needs attention and above Keep an eye on.

- **One disk forecast, and a steadier one.** The Disks card and a drive's graph could disagree, for example "full in 12 days" on the card and "155 days" on the graph, because the graph drew one line through whatever range it showed, spikes and clean-ups included. Both now use the same forecast:
    - It covers the time since the last big clean-up, within the last 90 days.
    - The rate is the weighted median of the slopes between every two days, so a single spike or dip barely moves it, while growth in batches still counts.
    - Recent days count more (a day 10 days ago counts half as much as today), so a drive that has stopped growing drops out of "full within 30 days" within a few weeks.
    - The graph says what the forecast is from, for example "Since the clean-up on 10 Dec".

- **A pfSense update waiting goes amber**, as Windows and Linux updates do, in its own **Updates** check: "pfSense 2.9.2 is available (this firewall has 2.9.0-RELEASE)". Before, it was only mentioned. **Ignore** next to the update turns it off for that firewall.

- **pfSense updates show again** (firewall agent 2.0.3). pfSense's own check says "2.9.2 version of pfSense is available", which the agent didn't read, so Rollcall showed no update. Both wordings are now read. An answer the agent can't read is asked again after an hour rather than a day, and noted in its log.

- **The Defender card matches the other cards**: a ring of devices that need attention, have warnings or are protected, with any problems listed first. Underneath, it shows how many have definitions updated today, definitions 1 to 7 days old, a quick scan in the last 7 days, and real-time protection on.

- **Router and firewall agents left behind by Rollcall's certificate move are easier to spot and fix** (firewall agent 2.0.2, router agent 2.0.3):
    - Before the move, the list of agents still to move says which won't follow by themselves because updates are off for them. Before, they were listed as able to update.
    - After the move, an agent that still trusts only Rollcall's old certificate authority goes amber on its device: Rollcall's own HTTPS fails for it ("self-signed certificate in certificate chain"). It says what to do: wait for the update, press Update by it, or download it again.
    - When an update fetch fails, the agent's log says the HTTP code and why, and Rollcall's log says why it refused one. Before, the agent only logged "Couldn't fetch agent".
    - A run stopped by a signal (a stuck run that was stopped, or a shutdown) now removes its temporary folder, and older leftovers (`/tmp/rollcall.XXXXXX`, over an hour old) are tidied away.

- **The Replication card uses its space**: Active Directory, SYSVOL and DFS Replication side by side, each with how many servers are fine and the servers by name (click one to open it). Any with a problem are listed first, in their colour.

- **Agent run timings show only what the agent reports.** Firewall and router agents don't measure CPU time or peak memory, so those no longer show as "?".

- **Security fixes from the 1.141 review** (Windows agent 2.1.2 with tray 1.0.2, Linux agent 2.0.3, OpenWrt agent 2.0.2):
    - **Self Service could let a user delete files as SYSTEM.** A user could turn their own requests folder into a link to another folder, and the agent then read and deleted files there, or emptied a whole folder there when Self Service was taken off. The users' folders now have their own folder beside the agent's, made and checked by the agent. Users can only add files to their requests folder, and the agent only reads them, never through a link. The icon deletes its own handled requests, and the folders are removed without following links.
    - **Self Service showed "getting ready" all day.** The users' folders were inside the agent's own folder, which the agent locks down after every run, so users lost access to their own status. Fixed by the move above.
    - **App updates sent from Rollcall could be swapped before they ran** (since 1.135.0). The download went to the shared Windows Temp folder under a predictable name, and was checked, then run as SYSTEM. It now goes into a new folder of its own inside the agent's folder, which only SYSTEM and Administrators can change, and is removed afterwards. Diskpart, omreport and the tray program's build use that kind of folder too.
    - **The Linux agent opens website files more carefully.** A named pipe in a website's folder could hold the agent up for good, and a link there could make it read a file only root can read. Files in websites' own folders are now opened without following links or waiting, ordinary files only. This matters most on CyberPanel and other shared hosting, where each site has its own user.
    - **The OpenWrt agent never writes through a link in /tmp.** Its trimmed log, where it read the system log up to, and its run lock are written somewhere private first, or made again from scratch.

- **The dashboard's answers are compressed** (gzip) for a browser or API client that asks, about 50 times smaller for the device list. Through Home Assistant this already happened: Home Assistant compresses at its end.

- **Memory and CPU limits for switches, routers and other SNMP devices.** Cisco's and Juniper's memory and CPU checks always went amber at a fixed 90%. Each device can now have its own levels: on its SNMP page, choose **Change** under the CPU and Memory tiles (0 turns one off). Where a device's logs also give its free memory, such as a Cisco SPA ATA, it's one limit for both: setting either one sets the other.

- **Fixed: acknowledged SNMP problems alerted again after a restart.** If one reading came back without a problem, for example a slow first reading after Rollcall started, its acknowledgement was forgotten, and the next reading alerted again. An acknowledgement is now forgotten only after the problem has been gone for three readings in a row.

- **The Immich API key can be set on the dashboard** (Linux agent 2.0.2). Admins can now set, change or remove it in the device's **Immich** section, instead of only when installing the agent. Rollcall sends the key only to that device's agent, signed and over HTTPS, and only when the agent's own key differs. The agent reports a fingerprint of the key it has, never the key itself. The key is never shown again, and in exports it's kept with the other passwords and keys, behind the export passphrase. The install option still works; a key set on the dashboard replaces it.

- **CyberPanel** (Linux agent 2.0.1; [#28](https://github.com/shoey79/rollcall/issues/28), thanks to [tomvining](https://github.com/tomvining) for the request). On a server running CyberPanel, the **Software** tab shows its version, OpenLiteSpeed's version and how many sites it serves. A new **CyberPanel** check turns amber when a newer CyberPanel is out, using the latest version from cyberpanel.net. Its sites are searched for WordPress too, so they get the WordPress checks.

- **The compromise check no longer lists the Self Service icon** as a new, unsigned scheduled task or sign-in program. Rollcall builds the icon program into `Program Files\Rollcall`, which only administrators can change. Only that program, run with nothing after it, is left out, and any it already listed are cleared.

- **Self Service: the icon appears straight away** (Windows agent 2.1.1, tray 1.0.1). It used to appear only when a user next signed in. Now it's started for anyone already signed in when Self Service is turned on for their computer, and again after the tray program is updated.

- **Faster, calmer start-up.** Rollcall now answers agents, the dashboard and syslog first. Only then does it start its checks, spread over up to a minute rather than all at once, and its background work (software, browser and vulnerability lists, uptime). The clean-up of old history and the daily database check wait until Rollcall has been up for two minutes and answering promptly for one. Reading the agent versions at start no longer reads the whole Windows agent script once per agent.

- **Fixed: Rollcall could stop answering for minutes after a start** (a spinning page, agents timing out). The hourly clean-up of old syslog, firewall and event-log messages deleted them all in one go, which on a large history held everything else up, and a restart began it again. It now deletes a batch at a time, keeping each batch, with the page and agents served in between.

- **Self Service** (Windows agent 2.1.0): a Rollcall icon by the clock on the Windows workstations you choose (**Manage → Self Service**, admins; off until turned on, never on servers). Users see what they can fix on their own computer in plain words, with one button each: a waiting restart, Windows updates, Chrome and Edge, virus protection. A Software tab shows how each out-of-date app can be updated, and a Tools tab has Windows' own tools in one place. Files holding passwords are listed only to the user whose profile they're in, by where they are, never what's in them. Every button press is a single-use action Rollcall has signed for that computer, limited per hour, and IT sees each one.

- **Failed-logon filters can match the process** that asked for the logon, such as `MSExchangeMailboxAssistants.exe`. **Filter…** fills it in, so a group with no account name (Exchange trying a disabled mailbox) can be filtered without covering failed logons by anyone.

- **New actions, from Rollcall too** (Windows agent 2.1.0): get the latest settings (gpupdate), fix the network connection (renew the address, clear DNS) and check system files (a check only).

## 1.140.0 - 2026-12-22

> **⚠ BREAKING CHANGES**
>
> - **Agent 2.0.** Windows agents older than **1.0.53** and Linux agents older than **1.0.21** can no longer update themselves. They keep reporting, but they need **reinstalling** with the install script or MSI, and may ask to be approved again. **Manage → Agents** lists any you have. Every newer agent updates itself to 2.0 as usual. Actions from Rollcall, system file repair and fetching an agent's logs now need agent 2.0 or later.
> - **Router and firewall agents without usign or openssl** (the ones that can't check Rollcall's signature, and so can't update themselves) need **downloading again** from **Manage → Agents** to move to Rollcall's new certificate authority. Until they are, Rollcall keeps using the old one, unless an admin presses **Move now…**. Once they've used HTTPS they also stop falling back to plain HTTP: if you turn Rollcall's HTTPS off or change its port, download them again.
> - **Read-only users** no longer see a device's syslog messages or its Home Assistant readings, only the status of those checks.
> - **Exports** keep the enrolment key only when you choose a passphrase. Without one, the install you import into keeps its own key, so download scripts and installers again from there to enrol new devices. An export with a passphrase is now encrypted as a whole and can only be opened by Rollcall: **if you lose the passphrase, the export can't be used.**

- **Agent 2.0.** The Windows, Linux, router and firewall agents are all now version 2.0.0, updating themselves as usual (one device first):
  - **The old way of updating is gone.** Agents older than Windows 1.0.53 or Linux 1.0.21 could only check an update with a key made from their own token, so they needed HTTPS or an admin's go-ahead for a week. Rollcall no longer sends updates that way: those agents keep reporting, Manage → Agents lists them as too old to update, and they need reinstalling with the install script or MSI (a reinstalled agent may ask to be approved again). The week-long **allow their updates** switch is gone.
  - **One rule for features:** actions from Rollcall, system file repair and its weekly check, and fetching an agent's logs all need agent 2.0 or later, in place of a different version for each. An older agent is told to update first (it does this itself).

- **Security review of 1.140: the fixes.** An independent review found no critical or high-severity problems, and these smaller ones, all fixed:
  - **The enrolment key is no longer in exports in the clear.** It was in the agents file as plain text, so a passphrase didn't protect it. It now goes in only with a passphrase, locked with it, like the private keys. Imported without it, an install keeps its own key.
  - **Router and firewall agents never go back to plain HTTP once they've used HTTPS** (router and firewall agents 2.0.1). Before, one without usign or openssl still fell back if HTTPS stopped answering, so someone on the network who blocked HTTPS could make it send its token in the clear. One that can't check Rollcall's signature now waits for HTTPS instead, and its log says to download it again if Rollcall's HTTPS was turned off or moved.
  - **Rollcall's certificate authority has its own key.** It was made with the HTTPS key itself, so that one key did both jobs. Now the authority has a separate key used only to sign certificates, and the HTTPS key, which Windows and Linux agents check, stays the same. Router and firewall agents that can check Rollcall's signature move across by themselves in two steps; **Manage → Agents** lists any still to move, and Rollcall switches once there are none (or when an admin presses **Move now…**).
  - **Read-only users can't see raw syslog or Home Assistant readings.** A device's Logs tab and Home Assistant tab are for admins and editors, as the Home Assistant controls already were.
  - **A crafted export can't use up memory when imported.** The manifest and each JSON file in it are read with a size limit, whatever size the zip claims.
  - **Many agents behind one address can recover together.** The "is HTTPS on?" question allowed 20 a minute from one address, so a site with more agents behind one NAT could be turned away; it now allows 240, and Rollcall keeps at most 4,096 addresses in its count.
  - **An export with a passphrase is now encrypted as a whole**, not just its keys and passwords. It downloads as a `.rcx` file that only Rollcall can open, with the passphrase; a wrong passphrase, or a file that's been cut short or changed, is refused before anything changes. An export without a passphrase is an ordinary zip, as before, with the secrets left out. Older exports import as they always did.
  - **A staged agent update counts as sent only when it really goes out.** A refused or unsigned request marked the pilot as having had it, so the rollout could later time out and stop.

- **Update the RD web client from Rollcall** (Windows agent 1.0.110, Actions from Rollcall, admins): in an RD Web Access server's RD web client section, **Install … on the test page…** downloads the newest from Microsoft and publishes it to the test page only; then **Publish … to users…** gives users the version you tried there.

## 1.139.0 - 2026-12-21

- **Cancel in the Pause window works whatever is typed in it** ([#27](https://github.com/shoey79/rollcall/issues/27), thanks to [tomvining](https://github.com/tomvining) for the report). A time limit of 0 stopped it closing. No window's Cancel or Close depends on what's typed any more.

- **Pause with no time limit**, until someone presses Resume ([#27](https://github.com/shoey79/rollcall/issues/27), thanks to [tomvining](https://github.com/tomvining) for the request): a tick in the Pause window, or `"until_resumed": true` through the API. It holds through restarts, and the device says "no time limit" while it's paused.

- **Failed logons with no account name** now say so ("No account name") instead of showing "?" or nothing, on a device's Security tab and the Failed sign-ins card. Windows leaves the name out of some, such as for a disabled account. Windows agent 1.0.109 also says which account asked for the logon, or finds the name from the account's SID when the event has one. Exchange trying a mailbox whose account is disabled (`MSExchangeMailboxAssistants.exe`) is pointed out as expected, with Filter… to stop counting it.

- **More Overview cards, chosen in Settings** (Dashboard and access, Overview: Keep an eye on), for everyone. Each person can still hide a card for themselves, and a card with nothing to show stays hidden:
  - Health: **Outages** (last 7 days), **Restarts waiting**, **Replication** (Active Directory, SYSVOL, DFS), **Agents**.
  - Security: **Known vulnerabilities**, **Spam and email threats** and **Attacks the firewall blocked** (from a Sophos firewall's syslog), **Defender**.
  - Updates: **Software versions**, **Windows updates**, **Windows and Linux versions** (end of support).
  - Network and hardware: **Hardware and power**, **Printer supplies**, **DHCP scopes**, **VPN tunnels**.
  - Disks, Backups, Certificates and Failed sign-ins are ticked to start with, so the Overview looks the same until you choose.

- **RD web client versions** (Windows agent 1.0.108): on an RD Web Access server, the Software tab shows which Remote Desktop web client version users get, what's on the test page and the newest from Microsoft. When users get an older one, it turns amber with "update available" (never an alert; Ignore turns it off), with the commands to update.

## 1.138.0 - 2026-12-20

- **Four new cards on the Overview, under Keep an eye on** (new look):
  - **Disks**: a ring of every drive by how soon it fills at the last 90 days' rate. Ignored drives are left out.
  - **Backups**: a ring of every job's last run: failed, warning or OK.
  - **Certificates and licences**: a ring of when they expire, from the agents, the HTTPS checks and a Sophos Firewall's licences.
  - **Failed sign-ins**: the last 24 hours by hour, lockouts, and the busiest accounts (editors and admins).

  Click a line of a ring's legend, or **Show all**, for a window with the full list, filtered by state. Each line there opens its device at the right place. Each person can hide any card.

- **Sophos Firewall: much more from its own MIB**: model and firmware, disk, memory and swap, temperatures, fans, power supplies, PoE, high availability, the state of its 21 services, and its licences and subscriptions with when each expires. A dead or frozen service, a faulty HA unit or the disk over 90% full goes amber; a power supply down goes red.

- **Each interface's addresses on SNMP devices**, IPv4 and IPv6 (e.g. a firewall's address on each internet line), on the device page, as Home Assistant sensors for the internet-facing ones, and in the read-only API.

- **Pause and resume devices through the API**, e.g. from a patching tool at the start and end of its window ([#26](https://github.com/shoey79/rollcall/issues/26), thanks to [tomvining](https://github.com/tomvining) for the request):
  - API keys are now **Read only** or **Read and pause**. Existing keys stay read only. Nothing else can be changed through the API.
  - `POST /api/v1/devices/{device}/pause` and `/resume`, or `POST /api/v1/pause` and `/api/v1/resume` for a list of devices, a group or all of them. Devices can be named by name, host name or address.
  - The device shows who paused it and why ("Paused by WSUS: patching").

- **Pause can stay paused through restarts** until you resume it or it reaches the time limit, for updates that restart more than once. The Pause window also takes a reason, and each device's page lists its last pauses.

- **DC health checks from Rollcall** (agent 1.0.107): **Health checks…** in a domain controller's Active Directory section runs the checks you tick (dcdiag, repadmin replication summary, errors and queue, FSMO roles, time across the DCs, finding a DC, and optionally DNS on every DC and full dcdiag). Each comes back as one line in plain words, with what the tool printed a click away in a log-style view. The last 5 runs are kept.

  ![DC health checks](https://raw.githubusercontent.com/shoey79/rollcall/main/docs/images/dc-health.png)

- **No Backups card when there's nothing to show** in it, e.g. when every job is ignored.

- **Documentation brought up to date.** Every screenshot is new and shows the new look, with made-up devices. The docs now cover the read-only API, updating apps from Rollcall and the Remote Desktop button, and the README lists actions, the compromise check and devices on other networks. The Linux actions are back under Actions from Rollcall (they'd slipped under Alerts), and need Linux agent 1.0.35. The screenshots come from `tools/docs_screenshots.py`, which runs Rollcall on made-up data, so they can be made again when the dashboard changes.

## 1.137.0 - 2026-12-19

- **Agent logs from a laptop over the internet.** Fetching them could end with "didn't answer in time": four logs could be over the agent service's 2 MB limit once sent, and it gave itself only 5 seconds to send them over a slow link. The service now compresses each log (about a tenth of the size), allows bigger answers and more time to send them, and Rollcall waits up to 45 seconds (agent service 1.8.3, Windows agent 1.0.106). The logs window also no longer shows the last device's name and logs while it fetches.

- **Phones through the Home Assistant app.** Link a phone's Companion app device and choose the new **Home Assistant app** under **How to tell it's up**: it's never pinged, so it doesn't go red when the phone leaves home or sleeps. It's up while the app reports to Home Assistant and amber after a quiet time you set (24 hours by default), never red. Its Details show Android version, security patch level (amber over 90 days old), battery, free storage, connection and last report. Nothing about where it is.

- **Force AD replication** on domain controllers (Windows agent 1.0.105): a **Force replication…** button in the DC's Active Directory section runs `repadmin /syncall /AdeP` and reports "no errors" or each partner that failed, with its error. One DC at a time, admins only, signed like other actions.

- **The compromise check's Expected everywhere list is tidier.** It's folded under **Expected on every device**, grouped into services, scheduled tasks, Run keys and so on, with the short name first, the path after it and a **Remove** button on each. The summary above it is on separate lines.

- **Compromise check findings are easier to read.** Each one shows its name, what it runs, its details (e.g. "Manual as LocalSystem") and why it stands out on separate lines, then when it was found.

- **Microsoft Store apps no longer count as unsigned.** A program under `C:\Program Files\WindowsApps` in a package from Microsoft is treated as signed by Microsoft, as its package is, even though the file itself isn't signed.

- **A fix that's off again can be turned on again.** After an in-place upgrade reset a fix, its row kept saying "Turned on" with no button. Now it says the fix is off again and shows **Turn on**; a finished **Undo** also brings the button back. The results name the Wow6432Node copy of a value set in both places (Windows agent 1.0.104).

- **A failed Wake's message goes after 24 hours,** like the "Wake sent at …" line.

## 1.136.0 - 2026-12-18

- **Out-of-support Windows is amber.** A Windows version whose security updates have ended (e.g. Windows 11 22H2 Home/Pro) was green on the Vulnerabilities check when Microsoft had no updates left to compare it with. It's now amber until it's upgraded, or ticked under End-of-life systems if it's kept on purpose.

- **Secure Boot certificate errors are readable.** "InProgress, error 2147942405" now shows as "InProgress, error 0x80070005 (access denied)", and the fix's row says Windows couldn't finish it instead of showing a tick, with where to look.

- **Turn on for a fix shows how it's going.** After you press it, the fix's row shows that it's waiting for the agent, turning on, done or failed, and updates by itself. When it's done it says whether a restart is needed (with a Restart button) or, for Secure Boot certificates, that Windows finishes over the next restarts. Failed or not picked up in time shows Turn on again.

## 1.135.0 - 2026-12-17

- **The agent service's restarts don't count the agent's own updates.** Each time the agent rebuilt its service for an update it counted starting it again as a restart, so a day with three agent updates turned devices amber ("3 in the last day"). Now only stops the agent didn't make count, and an agent from this version starts counting afresh. Windows agent 1.0.103.

- **Turn on a fix from Rollcall.** For a computer Group Policy can't reach, each row under Installed but not turned on (the Vulnerabilities tab) has a **Turn on** button, for admins with actions on. It shows exactly what it writes or removes, that fix's warning and whether it needs a restart, and stays greyed out until you tick that you've tested it on another computer. Once ticked for a fix, Rollcall remembers who confirmed it and when, and doesn't ask again for that fix on any device. Rollcall sends only the fix's name, signed for that one computer; the agent has its own fixed list of what each writes, and checks again that it applies (domain controller fixes only on a DC, Spectre only on a server). It keeps the values that were there before, and **Undo** (under Turned on from Rollcall) puts them back; the Secure Boot certificates can't be undone. Windows agent 1.0.101.

- **Fixes counted with vulnerabilities.** The Vulnerabilities check now says how many CVEs have their fix installed but not turned on. It still alerts through Fix settings only, so not twice.

- **An agent's own logs, from Rollcall.** On a device's Agent tab, **Show the agent's logs** (admins) fetches the end of its logs through its agent service: agent.log and service.log on Windows, agent.log on Linux, with the old copies. Filter by text or warnings only, and download. Each fetch is logged in Rollcall's own log. Windows agent service 1.8.2, Linux agent 1.0.37.

- **Device web pages through a Linux agent too** (Linux agent 1.0.36), as through Windows ones.

- **Agents on PCs you don't look after, over WireGuard** ([#24](https://github.com/shoey79/rollcall/issues/24), thanks to [tomvining](https://github.com/tomvining) for the request). For a friend's or relative's PC, without opening the agent port. Set up Home Assistant's WireGuard add-on, then fill in Settings › Agents › WireGuard. In Manage › Agents › Remote PCs over WireGuard, enter the PC's name and press Make its installer: you get a zip to run on that PC (it installs the official WireGuard for Windows, checks it's signed by WireGuard LLC, adds the tunnel and installs the agent pointed at Rollcall's tunnel address), and the peer lines to add to the WireGuard add-on, plus the same as a standard `[Peer]` section for any other WireGuard server (a firewall, a router, wg-quick). With WireGuard away from Home Assistant, set Rollcall's address to Home Assistant's address on your network: the PC's tunnel then carries that address too. The PC's private key is only in the zip: Rollcall doesn't keep it. Remove a PC there, and take its peer out of your WireGuard server.

- **Open a device's web page through its agent.** For a device you can only reach on its own network, such as a printer on a customer's network. In the device's Edit, set Web page through its agent to the ports allowed (e.g. 443 or 80,443); it needs a device checked through an agent service. Its details then have a Web page button that opens the page in a new tab: the agent service fetches each request, only from that device's address and those ports, signed by Rollcall each time. Links and redirects are rewritten to come back through Rollcall. The device's cookies are kept in your browser under that device's page only, and the page's own headers (such as a login token) are passed on, so logins work; Home Assistant's and Rollcall's own cookies are never sent to the device, and the page can't call Rollcall's own API. Administrators only, and each opening is logged. Simple device pages (printers, switches, UPS cards) work; some large script-heavy pages may not. Windows agent service 1.8.1, Linux agent 1.0.36.

- **Update out-of-date apps from Rollcall.** Turn on Settings › Vulnerabilities and software › Other programs › Update apps from Rollcall (it needs Actions from Rollcall on). Out-of-date apps on the allowed list (VLC, 7-Zip, Notepad++, Firefox, Zoom, Adobe Reader, Java, WinSCP and PuTTY unless you change it) get an Update button on the device's Software tab: straight away, or once nobody has it open. Rollcall reads the newest version's installer from Microsoft's winget catalogue and the agent fetches exactly that file, checks its SHA-256 and installs it silently; the address, fingerprint and options are all signed by Rollcall. Apps installed per user, or with no silent install, aren't offered. Admins only; it shows in the device's Actions like the others. Windows agent 1.0.98.

- **Fixes installed but not turned on.** Some Windows fixes need a setting as well as the update. The Windows agent reads them (read only) and the device's Vulnerabilities tab lists any not turned on, with the setting, why it matters and Microsoft's article, and a Fix settings check goes amber: the WinVerifyTrust padding check (CVE-2013-3900), Spectre/Meltdown on servers, the Secure Boot 2023 certificates (BlackLotus), Print Spooler RPC privacy, and on domain controllers Netlogon, strong certificate binding, Kerberos PAC signatures, LDAP signing and channel binding. Ignore one with `fix:<name>` (e.g. `fix:cert_padding`). Windows agent 1.0.98.

- **A read-only API for other programs** ([#25](https://github.com/shoey79/rollcall/issues/25), thanks to [tomvining](https://github.com/tomvining) for the request). Turn on Settings › Dashboard and access › Read-only API and make a key there (shown once, kept only as a fingerprint, removable, with when it was last used). Then, on the agent port: `/api/v1/devices`, `/api/v1/devices/{key}` (and its `history`, `software` and `vulnerabilities`) and `/api/v1/alerts`, with `Authorization: Bearer <key>`. GET only, 120 requests a minute per key, and never passwords, tokens or keys. Its Swagger page is at `/api/v1/docs`, served by Rollcall itself (nothing from the internet), and the description at `/api/v1/openapi.json`.

- **No Agent warning on a computer that's off as expected.** A "No report for..." that came up just before Rollcall saw the computer go off stayed amber on its Agent badge the whole time it was off. It now goes grey ("Not expected while it's off") and comes back with the next report.

- **No "Reboot pending" for a moment while Edge updates.** A restart asked for only by Windows' component servicing, with nothing installed found, now counts only once it has stayed an hour; until then the Updates check says "Windows is finishing an update". Files Edge's and Chrome's updaters leave to delete at the next restart aren't listed as files waiting to be replaced, and the odd "*1\??\" no longer shows at the start of those paths. Windows agent 1.0.97.

- **The compromise check stops flagging signed updaters.** Run, RunOnce, startup and task entries that start a program under Program Files or Windows, signed by Microsoft, Google, Mozilla, Adobe, Dell, HP, Intel or Lenovo, count as known good (e.g. Edge WebView's msedge_cleanup_ entry after each update). Anything unsigned, or kept anywhere else, is still a finding. "Expected everywhere" now still matches after an update: IDs and version numbers in the name become *.

- **Graphs open under the row you pressed.** Graph on the Inlet or Exhaust row of an iDRAC's Temperatures table opened the graph up in the tiles; now it opens under that row.

- **Remote Desktop button.** Windows devices with Remote Desktop turned on (from the compromise check), or with a port 3389 check that's up, get a Remote Desktop button by Refresh. On Windows it downloads a .rdp file for the device; on a Mac, iPhone or Android it opens Microsoft's Windows App. Only the device's name goes in it, never a user name or password. Set your RD Gateway under Settings › Dashboard and access › Display; turn the buttons off there, or for one device in its Edit.

- **Tabs can filter by OS version and build.** New conditions: "OS version (agent)" includes / doesn't include / is exactly (e.g. Server 2019, Windows 11, Ubuntu 22.04, picked from the versions your agents report), and "OS build (agent)" is older than / at least (e.g. 17763.6532). There's also an OS build column under Edit columns, which sorts in build order.

- **Settings sections are easier to tell apart.** Each section's heading sits on a shaded bar, in Settings and the Manage pages.

- **Exchange and its cluster on the preferred side.** The Exchange check warns when a database is active on another server than its preferred one ("DB01 is active on EX02, not here, its preferred server"), and when the DAG's cluster core group is on a server whose databases are all active elsewhere. Windows agent 1.0.97.

## 1.134.0 - 2026-12-15

- **The dashboard opens quickly again.** It could take 10-15 seconds to open, while Rollcall worked out the uptime line on the Overview. That now takes a fraction of a second: past days and hours are worked out once and kept, the line is kept up to date in the background, and dashboards opening at the same time share the work. (Measured with 40 devices checked every minute: the 30-day line took 7.4 seconds, now 0.03.)

- **Wake-on-LAN is also sent from a computer on the same network.** A wake from Rollcall doesn't always reach a computer, even when Home Assistant is on that network. Rollcall now sends it from itself and from up to two computers on that network that run Tools (never the one being woken), and says where it was sent from, e.g. "Sent through Rollcall and PC02".

- **Known-bad addresses in a firewall's log go on its page, not in Rollcall's own log.** Every line naming a known-bad address used to be a warning in Rollcall's log, even when the firewall had dropped it. Now each firewall that sends its log to Rollcall (Sophos Firewall/XG, Sophos UTM, pfSense, OPNsense) gets a Known-bad addresses box on its page: how many lines were blocked coming in and from how many addresses, the top addresses with what they're listed as, and the last 24 hours or 7 days. One that got through to an address on your side shows amber at the top, with Add as a device, Show the log lines and Acknowledge, and under Needs attention. A device with an agent still gets its red finding, as before. pfSense and OPNsense's "pass" now counts as allowed.

- **Wake says where it was sent from, and keeps it.** After Wake on a device's page, a line by the buttons says when, who and where it was sent from, e.g. "Wake sent at 17:13 by admin, through Rollcall and PC02. Couldn't send it from SRV01." It stays for a day, after a reload and on a phone. Errors show there too, instead of a pop-up.

- **Manage › Agents says less at once.** The longer explanations (internal networks, automatic updates, the installer, HTTPS, each agent's requirements and update notes, and the warnings) are behind "i" buttons, with a short line left showing. The out-of-date warning no longer says router and firewall agents only update when downloaded again: since 1.133 they update themselves.

- **The Windows agent service can't get stuck stopping.** One sat in "Stop Pending", and every run after that failed with "cannot be stopped". The service now finishes stopping within 10 seconds whatever it's waiting on, and if Windows still can't stop it, the agent ends the service's process and starts it again. Its page says "Stuck stopping" (amber) instead of "Not connected yet", and when the agent last had to end it. Windows agent 1.0.96, agent service 1.7.1.

- **Edit columns applies to the tab you're in, unless you choose every tab.** "Only in <tab>" is now the default and listed first; "In every tab" is the last option.

## 1.133.0 - 2026-12-14

- **Where the agents report to: the two easy mistakes are caught.** The addresses stay editable (Home Assistant's address can change), but:
  - Typing Rollcall's own HTTPS address (`https://...` on its HTTPS port) is refused with the reason, and a button puts back the `http://` form. Agents turn each `http://` address into Rollcall's HTTPS themselves, trusting only Rollcall's own key; given `https://` they'd check the certificate against the usual authorities instead, and Rollcall's isn't one of them.
  - A new address is tried from Rollcall itself before it's saved. If nothing answers there as Rollcall, it says so and saves only on **Save anyway** (an outside address often can't be reached from inside), since every agent picks the addresses up at its next report.
  - While HTTPS is on, a line under the boxes says what agents actually use, e.g. "Agents use `https://server.example.local:8101` from this, trusting only Rollcall's own key", and that the box stays `http://`.

- **A failed agent download says what refused it.** "Download failed (403)" with nothing else usually meant something between the browser and Rollcall, such as a web filter blocking script files. The message now says that what answered wasn't Rollcall, and quotes the start of what it said.

- **Edit columns: a long list of columns now works.** With many columns, the end of the list was cut off and its sideways scroll bar sat below the last device, so with a lot of devices you had to scroll right down to reach it. When the columns don't fit, the list now scrolls in its own box sized to the window, so the scroll bar is always on screen; the heading stays at the top, and Status and Name stay at the left while you scroll across. Rows with many columns are shorter too, and the newer columns wrap long text rather than stretching.

- **Get more from Rollcall: more to try.** New items, each showing only where it applies: **Agents that update themselves** (which kinds of agent here have it on: Windows, Linux, and router and firewall agents once they can check an update), **Updates and restarts from Rollcall**, **Messages to signed-in users** (both off until an admin turns them on, since they act on the devices), and **Known-bad lists for the compromise check** (with a free abuse.ch key).

- **Firewall agents update themselves too.** pfSense, OPNsense and FreeBSD agent 1.0.2 checks Rollcall's own signature (the key the Windows and Linux agents use) with the `openssl` command, which all three have, so nothing needs installing. It updates itself when **Update pfSense / FreeBSD agents automatically** is ticked under Agents, taking only an update Rollcall signed, through the same staged rollout. Once it has reported over Rollcall's HTTPS it uses only that, and goes back to plain HTTP only when Rollcall says, signed, that HTTPS is off (or has moved). Download each firewall agent once more to build in the key; from then on it keeps itself up to date.
  - It also actually moves to Rollcall's HTTPS now. Before 1.0.2 it looked for the HTTPS port in Rollcall's reply without allowing for the space after each colon, never found it, and stayed on plain HTTP.

- **Edit columns on the device list.** An **Edit columns** button at the end of the list's heading lets each person add, remove and reorder its columns, for every tab or just the one they're in. Status and Name stay first. New columns: agent version, agent service version, OS, last agent report, group, make and model, who's signed in, CPU, memory, disk, updates, restart waiting, compromise check and time since boot. Each sorts like the others, and the choice is kept for that person on any computer or phone, like the new or classic look.

- **One set of network alerts for a device with both an agent and SNMP.** The same network card showed twice, as an SNMP port and as the agent's network adapter, each with its own Alert tick, so one link could be ticked and alert twice. Rollcall now matches them (by MAC address, then name, then the port's description), marks each pair (**adapter** on the port, **+ SNMP** on the adapter) and gives them one Alert tick: ticking or unticking either is the same tick. The link alerts once, from the agent while it's reporting and from SNMP when it isn't. Ticks you'd already set on either side carry over. SNMP now reads each port's MAC address too.

- **Router agents update themselves.** Router agent 1.0.7 updates itself, as the Windows and Linux agents do, where the router has `usign` (OpenWrt's own signature checker, built into most OpenWrt; otherwise `apk add usign` or `opkg install usign`). Rollcall keeps a separate key, in usign's format, just for routers, and the agent installs only an update that key signed. Tick **Update OpenWrt agents automatically** under Agents; the staged rollout works as for the others. Routers without usign carry on as before, and the Agent version check says how to let them update. This takes one more download of each router agent, to build in the key.
  - With usign, a router agent that has reported over Rollcall's HTTPS also no longer falls back to plain HTTP. If HTTPS stops answering, it asks Rollcall over plain HTTP, without its token, whether HTTPS is off or has moved, and believes only an answer signed for a random number it has just made up.
  - The router key goes into a passphrase-locked export with the others, never into a plain one.

- **Rollcall starts sooner.** The vulnerability lists now load in the background after Rollcall starts, rather than before the dashboard can open. Until they have, each device's Vulnerabilities check keeps what it said before the restart.

- **Rollcall's own disk reads: no more "0 KB/s" peak.** On a day when Rollcall read nothing from the disk itself, the Rollcall card still named a "most in the last day" of 0 KB/s. Rollcall counts only what the disk actually had to fetch, and files Linux already holds in memory cost the disk nothing. The card now says nothing was read from the disk, and also shows what Rollcall read in all (mostly from memory). The start-up log line for the vulnerability lists gives both figures.

- **Red alerts that are over count as cleared.** The Overview's "Red alerts, last 24 hours" could say "14 still red" with nothing red on the dashboard. A red alert only counted as cleared when a 🟢 "back up" notification went out for it, and many never get one. Now it's cleared when what it was about is over, whichever way that happens:
  - the device or check is back, including with "back up" notifications turned off, or red going to amber;
  - a syslog alert's check going green again (it only ever took the notification away);
  - the check is acknowledged, or the device is paused, off its schedule, set never to alert, or deleted;
  - another VPN tunnel on a firewall, once the firewall's check is back;
  - a failed backup job, at its next good run or once the job is ignored (not just because its server is off for the day);
  - a one-off notice (a Defender threat not removed), once nothing on the device is red.

  Ones already stuck clear by themselves after the update.

- **An acknowledged compromise check alerts again on something new.** Acknowledging it covered the whole check, so anything found afterwards stayed green and quiet while the acknowledgement stood. It now remembers what it was acknowledged for, as vulnerabilities and WordPress already do: anything new alerts again. On the device's Security tab, acknowledged findings now say Acknowledged instead of Red or Amber; they stay listed until marked Expected. A compromise check acknowledged before this update alerts once more, so it can be acknowledged again knowing what it covers.

## 1.132.0 - 2026-12-13

- **Agent version: a check on every agent.** Each device with an agent now has an Agent version item. It turns amber when the agent is older than the one in Rollcall, whatever the reason, and says what to do:
  - Windows and Linux agents with updates turned off for their system (or never turned on): amber straight away, pointing to Agents to turn updates on or update that one.
  - Updates on: a day for the staged update first, then amber if it still hasn't updated (a stopped rollout, say).
  - Router (OpenWrt) and firewall (pfSense, OPNsense, FreeBSD) agents, which never update themselves: amber, with "download it again from Agents".
  - A router or firewall agent without Rollcall's certificate built in while Rollcall's HTTPS is on (it stays on plain HTTP): amber, for the same reason. Router agent 1.0.6 and firewall agent 1.0.1 say whether they have it.
  - A Windows agent service older than its agent builds (one that couldn't be rebuilt): amber, pointing to the agent log.

  The Agents page also says how many agents are out of date at the top. The firewall agent (1.0.1) no longer trusts the first certificate it's sent either, as the router agent already doesn't.

- **Linux updates that actually run.** Asking a Linux agent to install updates or restart said "Sent" (or "Waiting") and nothing happened. The agent got the action, but its report runs as a short systemd job, and when that job ends systemd stops everything it started, the program doing the update included, within a second. Linux agent 1.0.35 runs actions in a systemd unit of their own (`rollcall-agent-actions`), and Rollcall sends actions only to Linux agents from 1.0.35 on. If one was stopped part way through apt, `sudo dpkg --configure -a` tidies up.

- **Security review of 1.131: the fixes.** Two independent reviews of 1.131 found the same two main problems, and some smaller ones. All of these are fixed:
  - **Exports no longer hold private keys or passwords in the clear.** The key agents check updates and actions with, Rollcall's HTTPS key, the Fire TV key and device passwords (iLO, SNMP, VMware, OPNsense, Jellyfin, Plex, Starlink) were in every export as plain files, and a passphrase locked only the Configuration tab's passwords. Now they go in the file only with a passphrase, locked with it, together with the Configuration tab's ones. Without a passphrase they're left out: imported back here, this install keeps its own; on a new install, agents need downloading again and device passwords entering again. The export dialog says what's in the file. Exports from before still import.
  - **No falling back to plain HTTP.** An agent that has reported over Rollcall's own HTTPS once now uses only that (Windows 1.0.95, Linux 1.0.35). Before, if HTTPS failed it tried plain HTTP next, so someone on the network who blocked HTTPS could make it send its token in the clear. If HTTPS stops answering, it asks Rollcall over plain HTTP (without its token) whether HTTPS is off or on a new port, and believes only an answer signed with Rollcall's key for a random number it just made up, so an old answer can't be replayed. "HTTPS is off" in a report's reply is now signed too: a reply without the HTTPS details no longer counts as HTTPS being turned off.
  - **The router agent no longer trusts the first certificate it's sent.** A router agent downloaded while HTTPS was off took the certificate from its first reply, which came over plain HTTP, so someone on the way could have sent their own. Rollcall no longer sends it, and the router agent (1.0.6) moves to HTTPS only with Rollcall's certificate built in: download it again from Agents. One that already has a certificate keeps it. The router agent can't check signatures, so it still falls back to plain HTTP if HTTPS stops answering; turning plain HTTP off in Rollcall is what closes that.
  - **Relays do only what Rollcall signs.** Being a relay, the ports it may use and opening the firewall for syslog came unsigned, and so did each check Rollcall asked of it. Now being a relay is signed, and so is each check: for that one computer, with an expiry (agent service 1.7.0 with Windows agent 1.0.95; Linux agent 1.0.35). The description that said the agent service accepted only "run your checks now" is corrected.
  - **Editors by username only.** The editors list matched a Home Assistant display name as well as a username, so someone whose display name was an editor's username was let in. Only usernames count now. If you put display names in editors, the log says which, so you can change them to usernames.
  - **iLO passwords and SNMP communities stay with their address.** Changing a device's address kept its iLO password and SNMP community (or v3 passwords) and sent them to the new address, so an editor could point a device at a machine of theirs. The Edit form now asks for them again when the address changes, as it already did for Jellyfin, Plex, VMware and OPNsense.
  - **Nothing from the PATH runs as SYSTEM.** The Windows agent looked for omreport, bpdbjobs, omnirpt and PowerShell 7 on the PATH, where a folder may be writable by other users, and ran what it found as SYSTEM. It now looks only where they install, in Program Files. And when Chrome or Edge is updated, the browser's switch-over command from the registry is no longer run through cmd.exe: only the browser maker's own signed program in Program Files is run.
  - **Smaller ones.** Agents remember an action's id until it expires, not only the last 20, so a captured action can't be sent again later. VMware answers with a DOCTYPE are refused, as iLO and Plex ones already were. Ask AI about a log entry sends the entry as Rollcall has it, not as the browser described it. The syslog receiver's limit counts messages, not datagrams, takes at most 20 lines from one datagram, and no longer forgets every sender's count once there are 2,000 of them. Rollcall's pages tell browsers not to guess file types and to keep the address to themselves.

## 1.131.0 - 2026-12-12

- **Apps updating themselves aren't a compromise.** Edge, Chrome, OneDrive, Teams, Copilot and friends put a version number, an ID or a user's SID in their scheduled tasks', services' and Run keys' names and paths, so every update showed up as something new. The compromise check now compares them with those taken out, so a new version of the same thing is the same thing. What it does still notice: the same thing no longer signed by whoever signed it before ("Service no longer signed by Google LLC"). What's already listed from updates clears by itself.

- **Compact tells the truth.** Compacting the database said "1.6 GB → 1.6 GB" when it had really gone under 800 MB: the result sits in the write-ahead log until it's folded back in, and Rollcall measured before that. It folds it in first now.

- **Red alerts on the half hour.** The Overview's red alerts chart now has 48 clean half-hour bars on the clock (07:30–08:00), not hours ending at whatever minute it happened to be.

- **Yesterday is yesterday.** The uptime box's "Lowest" said 08:00 at seven in the morning; it now says "yesterday 08:00".

- **Even buttons on a phone.** A device's Check now, Pause, Edit, Actions, Refresh and Close sit in an even grid of three, rather than two tall ones and a wrapped heap.

- **Actions for Linux.** Linux agents (1.0.34) can be asked to check for updates, install them (or security updates only) and restart, one device at a time or many at once, with apt, dnf, yum or zypper, whichever they have. Restart waits until nobody's signed in, or warns everyone signed in first. Signed for each computer and admins only, as on Windows.

- **Rollcall's own disk reads.** Home Assistant's disk was found reading hundreds of MB/s, and Rollcall was a suspect. The Rollcall card and Manage → Database now show what Rollcall itself reads from disk, with the day's peak and what it was doing then, and a minute over 50 MB/s goes in the log with what it was busy with. Start-up logs how long the vulnerability lists took to load and how much they read. Either it clears Rollcall's name or it catches it.

- **"i" bubbles that stay in their bubbles.** In Settings, the explanation behind an "i" was printed beside some ticks and headings, a word per line. Settings shows every bit of text in a tick's row, and the bubble's hidden text counted. It stays hidden now.

- **Wake-on-LAN leaves out virtual machines,** which are started by their host, not by a magic packet.

- **Tools, put right.** Whois said "the registry answered 403": it went through rdap.org, which turns away programs that don't say who they are. It now asks the registry that holds the domain or address directly, found through IANA's list as whois does, and says who it is. MAC maker had the same trouble with the IEEE ("418": I'm a teapot, apparently); it says who it is too, and falls back to Wireshark's copy of the same list. And Wake-on-LAN said "no MAC known" for every device: it was reading the agents' network adapters in the wrong shape. It finds them now, a Hyper-V host's physical adapter included.

- **Up if any address answers.** A laptop or phone is on your network over Wi-Fi one moment and on the VPN the next, and every one of its addresses had to answer, so it was always half red. A new tick under **Other addresses** makes them either/or: it's up while any of them replies, says which (*via VPN*), checks its ports there, and goes red only when none answer, which is the bit you want to know: that it couldn't reach home at all ([#23](https://github.com/shoey79/rollcall/issues/23), thanks to [tomvining](https://github.com/tomvining) for the request).

- **Compromise check, the rest of it.** Four things from the list:
  - **Seen together**, on the Overview: the same finding on several devices within a day (one bad address, one new service turning up everywhere at once), which no single device's page could show.
  - **Known-bad programs:** Windows agent 1.0.94 sends the SHA-256 of each program that starts by itself, and Rollcall matches them with ThreatFox's and MalwareBazaar's known-bad files (needs the free abuse.ch Auth-Key you may already have set for ThreatFox). Each file is read once, and only its hash leaves the device.
  - **Requests to flagged web pages:** when a page looks like a web shell, the agent reads the site's IIS logs from the last week for requests to it (Exchange's OWA and ECP included): how many, from where, and whether anything was sent to it. Sent something, or asked for by a known-bad address: red.
  - **Offline data** now carries the known-bad addresses and files, so a Rollcall without internet gets them too.

- **Actions on many devices.** Manage → **Actions on many devices** asks the same thing of many Windows agent devices at once: "Update Google Chrome" on the twelve whose Chrome is behind, "Install updates" on a tab, a restart on a search. **Suggested** ticks the devices whose own checks say they want it. Each device still gets its own action, signed for it alone, so nothing about how they're trusted has changed. A progress page follows them (sent, waiting, running, done, failed) and can withdraw the ones that haven't started; **Earlier requests** keeps the last fifty. Admins only, and only with Actions from Rollcall turned on.

- **Log and tools.** Manage → Log is now **Log and tools**: Rollcall's log, plus the things you'd otherwise open a terminal for. **Ping**, **Traceroute**, **Port** (open, refused or dropped, and what it says first), **Web page** (its answer, redirects, certificate and TLS version), **DNS** (the old "Look up a name", moved out of Settings, plus reverse DNS), **Whois**, **SNMP** (the basics, or a walk under an OID), **Wake-on-LAN**, a **Subnet** calculator that also says which of your devices are in it, and **MAC maker**. Most can **run from** a device's agent service on a network Home Assistant can't reach, once an admin allows it there. Nothing is kept: the page shows the answers until you close it. Tools that send anything on the network are for admins; Subnet and MAC maker are for editors too.

- **Wake.** A device that's down, paused or off schedule has a **Wake** button on its page, if Rollcall knows its MAC address (from its agent's wired adapters, or set by hand). Rollcall sends the magic packet itself when Home Assistant is on that network, or has an agent service on it send it, because magic packets don't cross routers. Who woke it is logged.

- **Windows agent 1.0.93** (agent service 1.6.0) and **Linux agent 1.0.33**: the agent service can trace a route and send a Wake-on-LAN packet when Rollcall asks. That's all that changed in them.

- **Ignores and exceptions, now with a Remove button.** Each row can be taken back from the list itself: an ignore un-ignored, an acknowledgement withdrawn, a check turned back on, a filter or hide rule deleted, a pause ended, a Settings entry taken out. Tick several to remove them in one go. It asks first, needs edit rights (a log hide rule that stops events being kept still needs an admin), and anything it couldn't do is listed with why. Every heading sorts, click again to reverse, and a **Devices** picker narrows it to the devices you tick or one of your tabs, with or without what applies to every device.

- **Find software suggests.** Before you type, it shows the ten programs on the most devices, versions and "(x64)" taken out so they count together; click one to search for it.

- **Weak TLS has somewhere to go.** Its chip opened the Security tab, which had nothing about TLS on it. The Security tab now has **Old TLS and weak ciphers**: each protocol on or off and how it's set (Windows' default, or in the registry), the weak cipher suites (or SSH algorithms on Linux), what to do about them, and Ignore for one item you've decided to live with. When it's all fine, it says so. The vulnerabilities chip was pointing at a heading that doesn't exist either; it opens the tab now, which is where it landed anyway.

- **Less to read in Settings.** Long explanations under a setting, a section or a dialog's title are down to their first sentence, with the rest behind an **i**, as in Add/Edit device. Set-up steps with links and bold stay as they are. Tips open on hover, tap or the keyboard, not because a dialog put the focus there.

- **Live figures that live.** A device whose agent service posts its status every minute (because something on the way won't keep a connection open) only ever had one point on its Live graph and "no history yet" on its CPU and memory tiles: each post started the record again, keeping the latest reading and forgetting the rest. It keeps them now, and the Live graph says "every minute" for these rather than claiming every 30 seconds.

- The Possible compromise tile's dot is red, as intended, rather than grey.

## 1.130.0 - 2026-12-11

- **Leave a device out of a tab.** A tab's conditions place devices well, but some need leaving out whatever the conditions say. In the tab editor, the devices that match now have a × each: it leaves that one out for good (listed underneath as "Left out by hand", with ↺ to put it back).

- **The agent no longer looks like the thing it's looking for.** Windows agent 1.0.91 was blocked by Defender as "malicious content": its list of attack tools to watch for named them, and that's exactly what antivirus looks for in a script. The rules for web shells and suspicious PowerShell now live in Rollcall and reach agents (1.0.92) signed and Base64-encoded, read into memory only when used, so the agent script names none of them. Devices stuck on 1.0.90 move on by themselves.

- **Chips that go somewhere.** An agent check's chip under a device's name (Exchange updates, Browser updates, Compromise check and the rest) now opens the device straight at that check, not just its first tab. So does the Updates (MECM) tile on a device's Overview, which was the one that didn't.

- **Passwords left in files, folded.** Findings you've ignored now fold away under **Show the N ignored**, so a long list you've already been through doesn't fill the Security tab; only the ones still to look at are listed.

- **Compromise check.** Tripwires for a break-in on Windows devices (agent 1.0.89): every 15 minutes the agent lists the ways an intruder stays in (services, scheduled tasks, Run keys, startup folders, WMI subscriptions, debuggers attached to programs, Defender exclusions, hidden accounts) and the protections one switches off (Defender, the firewall, Remote Desktop). The first list is each device's normal; anything new after that is listed on its Security tab, in plain words with what stands out about it ("runs from ProgramData", "an encoded PowerShell command", "isn't signed"), until someone marks it Expected, here or everywhere. Passwords kept readable in memory and a replaced Sticky Keys are red whenever found; three new things within an hour go red together. It also looks for **web shells** (agent 1.0.90): new or changed pages on IIS sites, Exchange's OWA and ECP included, and pages that match a web shell rule (a page handing what it's sent to `eval`, PHP in WordPress's uploads folder), matched on the server so only the page's name, size, time and the rule leave it; a CU or plugin update changing hundreds of pages at once is noted as an update rather than listed. And **suspicious PowerShell** (agent 1.0.91): script blocks in PowerShell's own log matched on the device against known tricks (Mimikatz, AMSI bypasses, download-and-run, Kerberoasting and friends), sending only the rule, script path, time and count. And **known-bad addresses**: abuse.ch's botnet-controller list (and ThreatFox's, with a free key) matched with each device's connections and with your firewall's syslog as it arrives, red on the device it concerns ("in FW01's log (allowed)"). Rollcall's own scheduled tasks and service (run from its protected folder) don't count, so the agent changing them isn't news; nor do Windows' per-user services (AarSvc_216594 and friends, a fresh copy for everyone who signs in), which are known by Windows' own names when they run Windows' own programs (Windows doesn't show its templates to the agent, so looking for those wasn't enough), and ones already listed go straight away. Read only, on by default, and honest about being tripwires rather than an EDR.

- **Exchange updates.** Rollcall now checks Exchange Server's own version, not just its mail flow: the build (from the program file, which goes up with each security update) against the security updates Microsoft lists for its CU, from the same Microsoft data it already uses for Windows. A new **Exchange updates** check goes amber when a server is behind ("Exchange SE 15.2.2562.37 is behind its latest security update (15.2.2562.60, KB…), which fixes 3 CVEs"), when a newer CU is out, or when it's Exchange 2016 or 2019, which got their last security updates in October 2026. The CVEs themselves are on the Vulnerabilities tab with the programs. (Microsoft's data is downloaded again once to pick up Exchange; an air-gapped install keeps using what it has until its next import.)

- **Events you can actually acknowledge.** On a busy server the device page's Events tile could say "2 alert-worthy event(s) in 24h" and offer only Ignore: the page looked for them among the 100 newest log entries, and a chatty log had already pushed them out. Rollcall now counts them itself, so **Acknowledge** is there whenever something is keeping the tile amber (Security too).

- **Actions from Rollcall.** Admins can now ask a Windows agent device (agent 1.0.87) to check for or install its updates, restart, update Chrome or Edge, update Defender's definitions or run a quick scan, from the device's new **Actions** button or a button beside the issue. Anything that would close someone's work asks how: later, when nobody's using it, or now with a warning on their screen first, and a browser comes back with its tabs. A browser update asks the browser's own updater to check and install, as its About page does. Each action is signed, for one device only and expires, and the agent only does things on its own list, so Rollcall still can't send it a command. Off by default (Manage → Settings → Agents → Actions from Rollcall), admins only, and every request is listed on the device with who asked and what happened. For the PCs whose Chrome has been "about to update" since October.

- **Moving house, properly.** Found by actually moving Rollcall to a new install:
  - **Plain HTTP came back on** after an import (and HTTPS went off): Rollcall read its HTTPS settings before applying the import, then saved those old settings over the imported ones. It now reads them again afterwards.
  - **Passwords and API keys can come too.** The export leaves them out unless you tick the new option and choose a passphrase; they're then in the export encrypted with it, and import asks for it. A wrong passphrase stops the import before anything changes.
  - **More of the install is in the export:** installed-software history (Recent changes), password-scan findings, messages and who gets them, the Fire TV pairing key (no more allowing Rollcall on each TV again), backup windows and the last network scan.
  - **"May still need plain HTTP"** no longer lists devices whose last report already came over HTTPS and are just switched off (a server that's only on at night, say).

- **Browsers that can't update themselves, found.** A new Windows check (agent 1.0.86) reads Chrome's and Edge's update policy and their updaters' scheduled tasks, and says in plain words why one isn't updating: "Chrome only updates when someone opens its About page (policy: manual updates only)", "Edge's update task is disabled", "Chrome's update task hasn't run since 3 Nov". Updates turned off with Configuration Manager there to do it instead is fine, and an update that's downloaded and only waiting for the browser to be closed and opened is mentioned, not alerted. The Software tab gets a **Browser updates** box (with the latest version beside what's installed, from Google's and Microsoft's own release feeds, so "behind" has a number (for Chrome, the version most people are getting: a new one going out to half a percent of people first is shown as "rolling out", not as the one you're behind); the winget catalogue only when offline, as its Edge turned out to be months behind what was actually installed), the Overview a tile, and a Chrome vulnerability that won't go away now says why. (Thanks to a PC that only updated Chrome when someone looked.)

- **Messages arrive in a minute, not five.** Sending a message asks each device's agent service to run there and then, so it shows within a minute, and again a minute later so "Shown" comes back without waiting for the next report. Devices without the service carry on showing it at their next report. The form says which is which once it's sent.

- **No hover text on phones.** Rollcall's own hover text treated a tap as hovering, so on a phone "Menu" sat over the side menu after opening it, with no way to move away. Touch screens now go without, and any tap hides it everywhere else.

- **Big exports import again.** Import refused anything over 1 GB once unpacked, which more than a year of history (uptime, graphs, event logs, syslog) easily is, so an install could export itself and then not import the result: "The export is too large". The limit is now what Home Assistant's disk has room for, with half a gigabyte to spare, and when it really won't fit it says how much is needed and how much is free.

## 1.129.0 - 2026-12-10

- **The uptime box does more than a week.** **24h**, **7d** and **30d** buttons in the Overview's uptime box: the last 24 hours hour by hour, or 7 or 30 days day by day, with "Lowest" naming the worst hour or day. Each person's choice is remembered. 30 days appears once History keeps that long; a week's history can't be stretched to a month, however nicely it's asked.

- **Check results no longer go missing now and then.** The log's occasional "Couldn't save 22 check results: bad parameter or other API misuse" was two threads using one database connection at once: a page reading history in the background (the Overview's week, a device's graphs, the Logs search) while the monitoring loop saved, and a second of results was lost each time. Background reads now have connections of their own, all saving stays with the monitoring loop, and a save that fails anyway keeps its results and tries again a second later, saying once a minute rather than every second.

- **Machine keys: folders on another server are counted, not listed.** A virtual folder on `\\server\share` that the server's own account may not read (usual: IIS reaches it with its own credentials) sat under "Couldn't read" on every report, looking like a problem. It's now checked when it can be read and otherwise just counted ("1 folder on another server not checked"). Windows agent 1.0.85.

## 1.128.0 - 2026-12-10

- **One locked folder no longer hides every machine key.** On a server with a site in a folder SYSTEM isn't allowed to read, the whole ASP.NET machine keys check gave up with "Access is denied", so that server's Security tab had no machine keys section while its identical twins did. The agent now skips what it can't read, checks the rest, and lists the files it couldn't read and why. Windows agent 1.0.84.

## 1.127.0 - 2026-12-10

- **Keys that never get changed, now noticed** ([#22](https://github.com/shoey79/rollcall/issues/22), thanks to [tomvining](https://github.com/tomvining) for the request). Windows agent 1.0.83:
  - **ASP.NET machine keys** on IIS servers. A site with a fixed key is listed on the device's Security tab, and goes **red** if the key is one of the 3,000-odd that Microsoft found copied from documentation and code samples onto real servers. Whoever has the key can run code on the server, so this is not one to leave for later. **Amber** once a fixed key has gone unchanged for 180 days (`agent_machine_key_days`). The keys never leave the server: the agent compares them there with Microsoft's list.
  - **Entra Seamless SSO.** Where it's set up, the `AZUREADSSOACC` account's key goes amber after 30 days without a rollover (`agent_sso_key_days`), as Microsoft recommends and almost nobody does.
  - **KRBTGT's 180 days is now a setting** (`agent_krbtgt_days`), for those with a stricter policy.

- **CPU and memory graphs for devices without an agent.** Devices read over SNMP that have the standard HOST-RESOURCES-MIB (NAS units, the Windows SNMP service and other Linux-based kit), and Cisco and Juniper kit, get CPU and Memory tiles at the top of their SNMP tab, with the same small graph of the last day as an agent's. Memory leaves out Linux's cache and buffers, which Linux counts as used and nobody else does.

- **"Fixed in" means fixed.** The Vulnerabilities check named each CVE's own fix, which could be an older version that still leaves the program's other CVEs open; the Vulnerabilities tab named the one that fixes them all. The check now says what the tab says: update to that and the lot goes.

## 1.126.0 - 2026-12-10

- **The new look, fixed where it let you down.** From your first days with it:
  - **Open …** in a device's Needs attention now opens the tab. It was a button that Rollcall carefully ignored, because it was a button.
  - **Every device's page opens beside the menu**, not only ones with an agent: plain devices, SNMP, iLO, VMware, Home Assistant and the rest were still taking over the whole screen.
  - **"All good" means all good.** A box only folds away on a tab with nothing wrong; a vulnerable program could fold up as "All good" while its tab said 1.
  - **Close** sits after Refresh at the top of a device's page, beside Back.

- **A job you run by hand stays green.** The Backups table knew a Veeam job was **Runs by hand**, but the Backups check didn't, so after a couple of days it went amber "no successful run". They now agree, agent policies with no schedule included.

- **Device pages, nicer to read** (new look):
  - CPU and Memory have a small graph of recent use along the bottom of their tiles, like a Home Assistant sensor card, with a dotted line where the check turns amber; click for the full graph (so the Graph buttons lower down have gone).
  - The Resources check's limits and **Change** sit under those tiles, where they apply, instead of floating between two boxes.

- **Hover text you can read.** Pointing at a tile, a tab's bar or anything else with more to say shows Rollcall's own box, one line each with room to breathe, instead of the browser's squashed tooltip. It shows for the keyboard too. Both styles.

- **Smaller things:**
  - Thin scroll bars in the theme's colours; the side menu's only shows while you're pointing at it, instead of Windows' white slab.
  - The side menu's logo and Overview stay put while your tabs scroll.
  - Services' amber says what's wrong and only that: "Set to start automatically but stopped: …", not first how many are fine.
  - An end-of-life system's own vulnerabilities (Windows 10, say) fold under a one-line summary, since they don't alert and there can be a hundred of them. **Show list** opens it; Rollcall remembers.

- **The agent service looks after itself** (Windows agent 1.0.82, Linux agent 1.0.32):
  - It always had Windows set to restart it; the agent now puts that back if it's gone, and adds restarting after a stop with an error, not just a crash.
  - The Agent tab shows how many times it had to be restarted, and a new **Agent service** check goes amber at 3 or more in a day.
  - **Blocked by Defender:** when Microsoft Defender's attack surface reduction stops it (the "prevalence, age, or trusted list" rule dislikes a program built on the spot, which this one is), the check says so and how to allow that one file. Rollcall still never touches Defender, or any service but its own.

## 1.125.0 - 2026-12-09

- **A failed backup is red even when the retries never finish.** A Veeam job that failed, was retried, and had its last try cut short by the backup server switching itself off for the day stayed amber, because "will be retried" and "stopped" are both amber on their own. Now:
  - a failure Veeam will retry is amber for up to 3 hours; if nothing has worked by then it turns red and alerts, worked out by Rollcall's own clock, so it doesn't wait for the server to come back on that night;
  - a job stopped part-way after failing is red, saying how many times it failed (Windows agent 1.0.81);
  - a job stopped on its own, with no failure before it, is still amber.

- **The new look, tidied after its first night out.** From your review:
  - **Up means up.** A tab whose four servers all answer but three want a restart said "1 of 4 up", which reads like three are down. It now says "4 of 4 up · 3 need a restart" (or "need attention" when the reasons differ), with each device's reason when you point at the bar. The ring says **Up, all clear** and **Up, needs attention**.
  - **Needs attention** only shows the kinds of problem you have, each with just its number. All clear? It says so.
  - **A device's page opens beside the menu** on a desktop, so the menu still works; picking anything in it, Back or Esc leaves the device. On a phone it's still the whole screen.
  - **Manage is one button again**, as in classic, rather than listed down the menu.
  - **Your tabs fold away** in the menu, and stay folded for you.

## 1.124.0 - 2026-12-09

- **A new look, if you want it.** Rollcall now comes in two styles, and everyone picks their own. **Classic** stays exactly as it was, for anyone who'd rather not have their furniture moved. **New** has:
  - a menu down the side with your tabs and everything from **Manage**;
  - an Overview with charts: devices up and down, red alerts by hour over the last day, a week of uptime, one tile per kind of problem across every device (restarts waiting, updates, vulnerabilities, disks, certificates, backups, weak TLS, security, stopped services, quiet agents), and a health bar for each of your tabs;
  - a **Show** row to narrow a tab down (down, needs attention, restart needed and so on) without leaving it;
  - a full page for each device: its tabs down the side, what needs attention first, then CPU, memory, disks and uptime, with boxes that have nothing wrong folded away.

- **Light or dark on purpose.** The new look's menu has **Look**: the device's own setting (as before), always light, or always dark, for the wall screen that should stay dark whatever the PC thinks.

- **Your choices follow you.** Style, light or dark, and the tab Rollcall opens on (**Open Rollcall on this tab** in a tab's Edit) are kept by Rollcall for each person, not in one browser. An admin can make the new look the default for people who haven't chosen (Settings, Display, `ui_style`; classic until then).

## 1.123.0 - 2026-12-08

- **Check now asks about old TLS again.** The old TLS and weak cipher answer is kept for a day per service, which is polite to the service but not to someone who's just switched an iDRAC to TLS 1.2 only and pressed **Check now** to see it go green. It carried on saying TLS 1.1 until the next day. **Check now** now asks the service again; scheduled checks still ask once a day.

## 1.122.0 - 2026-12-08

- **Accept weak TLS on one device.** Some kit can't be fixed: an iDRAC 6 will speak TLS 1.0 until the end of time, or at least until the end of its fans. A device's Edit now has **Accept old TLS and weak ciphers here**. Its certificate checks and its agent's **Weak TLS** check still say what it accepts, marked *accepted for this device*, but stay green. Everywhere else still gets flagged. (The agents' Weak TLS check could already be acknowledged per server, and something new turning up alerts again.)

## 1.121.0 - 2026-12-08

- **Action1 automations.** Rollcall now reads Action1's scheduled automations and their recent runs.
  - Each device's details list the automations that cover it, in words (*every 6 hours*, *Mon, Thu at 22:00*), with what they do, the next run and the last three runs. Any automation that can restart the computer is marked **may restart**.
  - If a device stops answering while one of those is running, it's held amber as *restarting for Action1* rather than alerting, as for a backup.
  - Settings lists any run in the last week that didn't succeed.
  - Also fixed: Action1 writes its times as `2026-12-08_18-24-00`, which Rollcall didn't understand, so **Last heard from** was blank and an endpoint Action1 had lost touch with never went amber. Built from a real, redacted sample.

- **Old TLS and weak ciphers, from both ends.**
  - **Certificate checks** now also ask each service, once a day, whether it still accepts SSL 3, TLS 1.0, TLS 1.1, or RC4, 3DES, DES, NULL, EXPORT or anonymous suites, and go amber saying which (`cert_weak_tls`, on). Python's TLS can no longer even offer the oldest of these, so Rollcall writes its own hello and reads the server's reply, without finishing a handshake.
  - **The agents** report what each computer allows, as a **Weak TLS** check (`agent_weak_tls`: warn, show or off). On Windows (agent 1.0.80): SCHANNEL's protocols and the weak cipher suites enabled. On Linux (agent 1.0.31): SSH's weak ciphers, MACs and key exchanges, and OpenSSL allowing TLS below 1.2.
  - Fair warning: Windows Server 2019 and 2022 still have TLS 1.0 and 1.1 on by default, so expect amber until they're turned off, or set `agent_weak_tls` to `show`.

- **Certificates and HPE iLO through a relay (agent service 1.5.0, Linux agent 1.0.31).** A relayed device's certificate checks (the weak TLS check included) and its iLO health are now read from the relay, on the device's own network. The relay only opens connections to its devices' certificate ports and an iLO's HTTPS port.
  - Also fixed: the server took agent-service messages of up to 16 KB, which a busy relay's syslog batch could exceed, dropping its connection. It's now 8 MB.

## 1.120.0 - 2026-12-08

- **Get more from Rollcall.** Nobody reads the manual, and the changelog even less (hello). So there's now a checklist of what Rollcall can do that isn't in use here yet: email, phone and voice alerts, the daily summary, agents, the agent service, relays, the passwords-in-files scan, the system file check, HTTPS for agents, Action1, WordPress vulnerabilities and hints from AI.
  - Rows tick themselves as things are set up. A row only appears where it would help, so you won't be offered WordPress without WordPress.
  - **Set up** goes straight to the right setting, and **Not needed** hides a row.
  - It's in the menu, behind an **N more to try** button by **Manage** (admins only), and the What's new pop-up points to it.

- **Emails, redone.** The alert email was a bare table that put the time on one side and everything else somewhere over the horizon. Alerts and the daily summary now have a coloured strip for the overall state and one block per alert: a label (PROBLEM, BACK UP, CLEARED, WARNING), the device and check, what happened and when.
  - The daily summary leads with counts: red now, amber now, and red in the last 24 hours.
  - **The daily summary now lists every red of the last 24 hours**, cleared or not, with how long each lasted. Something that went red at 3am and recovered by 4 still gets mentioned. Reds are recorded even with red emails off, and kept across restarts.

- **A Live view in the CPU and memory graph.** With the agent service connected, **Live** shows the readings every 30 seconds for the last hour, and keeps updating while it's open.

- **Check now says what it's doing.** It used to flip straight back to **Check now**, then show **Checking** a few seconds later, or sometimes nothing at all, which isn't reassuring from a button. It now says **Checking…** from the moment it's pressed until the result is in. If the press didn't reach Rollcall, it says so.

- **A Refresh button in the Agents window.** The window also refreshes itself every 20 seconds while it's open, so you can watch agents update themselves without closing and reopening it. It waits while you're typing in one of its fields.

- **Hardware is read again after a restart or a memory change (Windows agent 1.0.79, Linux agent 1.0.30).** The hardware was read once a day, so a VM given more memory kept showing the old amount until the next day, while the live figures already knew better. It's now read again after every restart, and when the total memory moves by more than 5% (at most hourly for that), so the change shows at the next report.

## 1.119.2 - 2026-12-08

- **System file check: the details Windows had already packed away (Windows agent 1.0.78).** The 1.0.77 fix found the files newer Windows names. Then it turned out the devices asking were on Windows 10, which is like being told your parcel's arrived at a house you don't live in. A full scan writes so much that Windows moves CBS.log aside as `CbsPersist_<time>.log`, then compresses that into a `.cab`, sometimes before the agent gets to read it. The agent already read the moved-aside log. Now it also unpacks recent `.cab` files into its own folder (with Windows' own `expand.exe`), reads them, and deletes the copy, so the files Windows found should be named again.

## 1.119.1 - 2026-12-08

- **System file check: the files newer Windows names, and Repair when it names none (Windows agent 1.0.77).** Some devices kept reporting integrity violations while insisting there was nothing to see, and offered no Repair either. Two separate problems:
  - Windows 11 24H2 and Server 2025 check drivers as well, and log a bad one as `DEPLOY [Pnp] Corrupt file: <path>`, not under the `[SR]` lines Rollcall was reading. Those files are now named (with their full path), and a repair's `Repaired file` lines count as repaired.
  - When Windows still names no file, the **Repair** button now shows. It was hidden because there were no files to count, which isn't the same as nothing to fix.

## 1.119.0 - 2026-12-07

- **The agent service and relays, on Linux too (Linux agent 1.0.29).** Windows had been getting all the attention lately, and Linux had noticed. A Linux agent can now run the agent service as well, with everything the Windows one does:
  - A systemd unit, `rollcall-agent-live`, beside the agent's timer. Nothing is built or downloaded: it runs the agent's own script in a second mode, so it updates with the agent.
  - The connection kept open, live CPU and memory, **Restarting** rather than down when the computer says it's shutting down or restarting, and **Check now** running the checks straight away.
  - It follows the journal for what Rollcall alerts on and starts the agent's run at once: failed SSH, sudo and su logins past the threshold, any service failing, watched services changing state, and critical kernel messages.
  - A Linux device can be a relay: pings, ports, web pages, SNMP and syslog for the devices around it, with UDP 514 opened in ufw or firewalld where either is on.
  - Turned on as on Windows, per device or with `agent_service`, which now covers both (Linux devices count as servers). If you'd set it to `servers` or `all`, your Linux servers join in at their next report, so you may want to try one first.

- **Menus tidied.** A few things had ended up wherever there was room at the time:
  - **Checked from** has moved to the **Device** tab of a device's Edit, beside Upstream device. It's about where the device is on the network, and it was hiding under Schedule and alerts. When no device can be a relay yet, it says how to make one.
  - Settings → Agents has its own **Agent service and relays** section, and the system file check has its own section, **System file check (Windows)**, instead of sharing one with LAPS and BitLocker.
  - A device whose agent service is on but isn't relaying for anything now explains, in its **Agent service** section, how to make it a relay.

## 1.118.0 - 2026-12-07

- **Relays say what they did with syslog.** A relay used to pass syslog on in dignified silence. Now its service log notes the first message from each sender. Its details (**Agent → Agent service**) show whether it's listening, how many messages it passed on, how many were filed, and which senders' messages weren't filed because no device checked from it has that address. Rollcall's own log says the same, once an hour per address.

- **SNMP through relays (agent service 1.4.0).** A device checked from a relay now has its SNMP checked from there too, so switches, firewalls, iDRACs and UPSes on the far side of a relay get their ports, sensors and readings without SNMP having to cross the internet (which, to be fair, it was never dressed for). Rollcall still builds every request itself, v3's encryption included; the relay only carries the packets to the device's SNMP port and back, and sends UDP nowhere else.

## 1.117.1 - 2026-12-07

- **System file check: "Integrity violations", but in which files?** (Windows agent 1.0.75.) Some scans reported violations without naming anything, which is about as helpful as a smoke alarm that won't say which room.
  - A long scan can fill Windows' servicing log, which Windows then moves aside and starts again. The agent read only the new one, losing everything before the move; it now reads both.
  - Windows sometimes words it differently: a file whose stored copy is also corrupt, or a component whose manifest is damaged. Those are now picked up and named too.
  - When Windows still names nothing, the result now says what Windows did log about the problem, so there's something to go on.

## 1.117.0 - 2026-12-07

- **Fix: Veeam backups missed after Veeam was reinstalled or upgraded.** The agent reads Veeam's event logs from where it left off, by record number. A log made afresh numbers its records from 1 again, and the agent kept waiting politely for numbers it had already passed, so every backup since looked like it hadn't happened. It now notices a log that has started again and reads its last 30 days afresh. This applies to both Veeam Agent on a computer and Backup & Replication's log on the Veeam server.

- **WordPress in Docker and Podman containers (Linux agent 1.0.28).** Containerised WordPress sites used to be invisible to the agent, hiding in volumes like a cat in a cardboard box. It now asks Docker (or Podman) where each running container keeps its web folder on the server, and reads the versions there like any other site, named after the compose service or container. Nothing is run inside the containers.

- **Relays: checking devices on networks Home Assistant can't reach.** A Windows device with the agent service on can now check the devices around it: pings, ports, web pages and their syslog, over the connection it already keeps open, so a branch office needs no VPN and no holes in its firewall. Choose it under **Checked from** on each device there. If the relay drops off, its devices show as not checked rather than all going red at once, so one dead branch link no longer looks like the end of the world (it only looks like a dead branch link).

- **Watched services, live.** With the agent service connected, a watched Windows service stopping, or any service crashing, starts the agent's run straight away, so the alert arrives within a minute or so instead of at the next 5-minute run (agent service 1.2.0, which the agent builds itself).

- **Live CPU and memory.** With the agent service connected, the Overview's CPU and memory come from the last 30 seconds (marked **live**) instead of a report up to 5 minutes old. Each 5-minute point on the graphs is now the average of those readings, keeping the lowest and highest, so a spike between reports no longer slips through unseen. The Agent service section's "Right now" row went: it was saying the same thing twice.

- **Backup jobs that haven't run, and the ones that aren't meant to.**
  - A job whose warning had been acknowledged, and which then hadn't run for days, alerted "no successful run" with no way to acknowledge that: the row only offered **Undo** for the old warning. Its not running now has its own **Acknowledge**, which lasts until it runs again.
  - **Runs by hand** on a job's row: for jobs only ever started by hand, such as a laptop's. No alert for not having run lately; a failed or warning run still alerts.
  - A Veeam agent policy with no schedule is recognised as run by hand automatically (Windows agent 1.0.74 on the Veeam server), both for its computers on the Veeam server and for each computer's own Veeam Agent job. Rollcall no longer nags about backups nobody scheduled.

- **Weekly system file checks take turns (Windows agent 1.0.74).** Every device used to start its check at the same moment, which on a Hyper-V host meant all its VMs reading every system file at once and the host's disks quietly begging for mercy.
  - VMs on the same Hyper-V host, and the host itself, now run one at a time, each starting as soon as the last one's result is in. Rollcall already knows which VMs live where, from the hosts' own agents.
  - Everything else starts at the hour plus its own steady offset, spread over `agent_sfc_spread` minutes (120 by default).
  - With the agent service connected, a device starts the moment it's its turn. Run now and Repair also start straight after the report that asks for them, rather than at the one after.
  - The day and hour are now in Rollcall's time, so one clock decides whose turn it is.

## 1.116.0 - 2026-12-06

- **The agent service now listens to the event logs (Windows agent 1.0.73).** A lockout, someone added to Domain Admins or the Security log being cleared used to wait politely for the next 5-minute run before anyone heard about it. Now the service hears it as it's written and starts the agent's run there and then, so the alert arrives within a minute or so.
  - It listens for what Rollcall already alerts on: the Security log's alerting IDs, failed logons (once there are as many in 5 minutes as your threshold, not one run per mistyped password), Critical and watched System events, Critical Application events, Defender finding something, and the alerting IDs of other event logs you've chosen. Change those settings and the service follows at the next report.
  - The agent still reads and reports the events as it always has; the service just says "now". Early runs are at most one a minute, and 12 an hour, so a chatty log can't keep the agent permanently busy.
  - The device's **Agent service** section shows whether it's listening, and the last run it started early and why.

## 1.115.0 - 2026-12-06

- **Agent service (Windows, agent 1.0.72).** Rollcall used to find out a server had gone the way you find out a friend has moved house: by noticing they haven't been in touch for a while. Now each Windows agent can also run a small service that keeps a connection open to Rollcall, so it hears straight away.
  - **Gone, faster:** a device whose service drops off without a word (and no report since) is amber after about 90 seconds and down after 6 minutes, even if it doesn't answer ping, instead of the 10 to 15 minutes the agent's reports alone take.
  - **Restarting, not down:** when Windows says it's shutting down or restarting, the device shows as **Restarting**, without an alert, for up to 15 minutes. Patch night gets a lot quieter.
  - **Check now** also asks the agent to run its checks straight away, so a fix can be confirmed without staring at the clock for five minutes.
  - The checks still run every 5 minutes in the scheduled task, as before. The agent builds the service from code inside itself, with the compiler Windows already has, so nothing is downloaded; it installs it, starts it again if it stops, updates it and removes it, all on its own. The only thing the service accepts from Rollcall is "run your checks now".
  - Off to start with: turn it on for some or all Windows devices in **Settings → Agents → Joining and reporting → Agent service**, or for one device in its details (**Agent** tab). The device's **Agent service** section shows the connection, its CPU, memory and uptime, and anything that stopped it.

## 1.114.0 - 2026-12-05

- **Voice announcements.** An Alexa set up as a notification read the whole thing out, emoji, IP address and all, which is a lot to take in while making a cup of tea. **Settings → Alerts → Voice announcements** now says a short sentence instead: *"Rollcall: SRV01 is down."*
  - On an Alexa (Alexa Media Player, as an announcement), any media player through text-to-speech, or a Home Assistant Voice device. Rollcall suggests the speakers Home Assistant has, and **Announce a test** tries them.
  - Only for the devices you tick (**Announce on speakers**, in Edit, Schedule and alerts), since most of the house doesn't care that the print server sneezed.
  - Only problems, and recoveries if you want them; alerts close together are one announcement; and only between the hours you set (07:00 to 22:00 to start with). Phone and email alerts carry on as before.

## 1.113.2 - 2026-12-05

- **Fix:** 1.113.1's "a repository low on space isn't a failed backup" covered jobs on the Veeam server but not a Veeam Agent backup reported by the computer it backs up, which gives its reason in a different place, so that one kept warning. It's covered now.

## 1.113.1 - 2026-12-05

- **Veeam: a full-ish repository isn't a failed backup.** Once a backup repository drops below Veeam's free-space threshold, every job writing to it finishes "with warnings", and Rollcall dutifully went amber about each one every night, as though the backups hadn't happened. When the run's only warning is *Backup repository is getting low on free disk space*, the job now shows as Warning with a note and doesn't alert. Any other warning still does, and a repository that actually runs out fails the job, which is red as ever.

- **System files: restarted means restarted.** After a **Repair**, the section kept saying "restart the device to finish" until the next weekly scan, however many times the device had been restarted in the meantime. It now checks the device's uptime: restarted since the repair finished, it says *restarted since, so it's done*.

- **Documentation and screenshots brought up to date**, again, the last lot having aged about as well as milk. New screenshots of the Overview's grouped alerts, Details, the Add device form's tabs, security filters, Vulnerabilities and Agents, plus new ones for backup windows, DFS-R during a backup, the Events tab's full messages, the Sophos firewall's Email view and Search logs. The guide now covers the device form's tabs, how Details behaves on phones and big screens, computer names, full event messages and unticking a watched service; the README lists Action1 and MECM, backup windows, Search logs and WordPress on Linux.

## 1.113.0 - 2026-12-04

- **Maintenance, from an independent security and performance review of 1.112.2.** Nothing here was on fire; it was mostly Rollcall doing sensible things in the most laborious way available.
  - **History saves:** every ping and service result was saved to disk on its own. The history database now runs in WAL mode (safe if the add-on stops at any moment), and each device's results are saved together in one transaction: all of them or none, so a save cut off part-way leaves the database as it was. Far fewer writes, which an SD card will appreciate.
  - **Service checks at once:** pings were limited to 32 at a time, but each device's port, web, SIP and other checks then all ran at once, so many devices due together could open hundreds of connections in the same moment. They now share one limit, 64 by default (**Settings → Timing → Service checks at once**, 8 to 512); the rest wait their turn.
  - **File permissions:** the data folder (the agents' enrolment key and token hashes, saved passwords, device inventories, security events) is now readable by the add-on only. Files are made that way as they're written, and anything already there is put right when the add-on starts.
  - **Request size:** the dashboard accepted request bodies of up to 512 MB everywhere, for the sake of one import. Now 4 MB; an export being imported still streams in, with its own 1 GB cap.
  - **Pruning old history:** the hourly tidy-up read the whole history table to find the old rows. It now goes straight to them: about six times quicker on a large install, with no extra index (one was tried and measured; it made the database a third bigger and every save slower).

## 1.112.2 - 2026-12-04

- **Event messages you can read to the end.** The Events tab's System and Application errors stopped each message at 300 characters, generally just before the useful bit. The agent (Windows agent 1.0.71) now sends the whole message, with its line breaks and with anything that looks like a password hidden, and a long one shows its first line: click it for the rest.

- **Long computer names stay in their own column.** A device's **Name** in its details showed the full DNS name, and a long one (`workstation-finance-07.branch-office-north.corp.example.local`) ran straight over the field next to it. It now shows the computer's own name, with the full DNS name in small type under it, and any long value in those details panels wraps in its own column instead of trampling its neighbour.

## 1.112.1 - 2026-12-04

- **Fix:** 1.112.0's new Hyper-V check decided that replica VMs' checkpoints were backups someone forgot to tidy up, and said so. They're the replicas' restore points, kept on purpose. Replicas (Veeam's or Hyper-V Replica's) are now left alone, and the check only looks at VMs Rollcall has Veeam backup windows for, once their backup has finished, rather than guessing from a checkpoint's age.

## 1.112.0 - 2026-12-04

- **Backup windows.** Every night Veeam snapshots the file servers, they freeze for a moment, and Rollcall dutifully reported each one as though it were news: DFS-R "connection to a partner interrupted", a run of "restored", the odd missed ping. Rollcall now knows when each server is being backed up, and treats what a snapshot causes as expected.
  - The Windows agent on a Veeam Backup & Replication server (agent 1.0.70) reads when each job started and when each VM's part of it finished, from the *Veeam Backup* event log (events 110 and 150). VMs are matched to devices by name. A VM backed up at about the same time on most nights also gets a usual window, so the blip at 00:03 is understood before the Veeam server's next report arrives.
  - While it's being backed up, and for 15 minutes after: a device that stops answering stays amber for up to 20 minutes instead of alerting; disk retries and resets, VSS warnings, clock jumps, SQL Server's frozen writes and DFS-R partner interruptions are tagged *during backup* and don't alert; a busy CPU doesn't turn Resources amber. Anything still wrong after that alerts as usual.
  - DFS-R's events fold each "interrupted" and its "restored" into one muted line, all the partners at once, with the backup it happened in. A partner that took over an hour to come back stays highlighted.
  - Hyper-V hosts: a backup's checkpoint still there after the backup finished turns Hyper-V amber, before it quietly eats the disk.
  - Each device's Overview has a **Backup window** section (being backed up now, last backup, usual time), and its graphs shade when it was being backed up.

## 1.111.3 - 2026-12-03

- **A device's Logs use the whole window.** On a big screen the Logs view now stretches to fill it, so the Sophos firewall's **Email** and **Attacks** tables show whole senders, recipients and subjects instead of a column of words one per line and a scroll bar along the bottom. On a phone (or a narrow window) each row becomes a little block instead: subject first, then when, who from, who to, why and what happened, with nothing cut off. The **Messages** list does the same, and the per-day count stops falling off the end of its bar.

- **Wide tables everywhere else behave on a phone too.** Every table of three columns or more (Software, Vulnerabilities, WordPress, DHCP scopes, Hyper-V, Agents, Database and the rest) used to scroll sideways on a phone, hiding half of each row off the right-hand edge. Each row is now a block: the first column as its heading, then the others with their names in front (**Installed:** 8.0.10 **Fixed in:** 8.0.11). On a big screen, any window whose contents don't fit (a very long address, say) widens to the screen rather than growing a scroll bar. The Software tab's filter box also stops shrinking to "Fil".

## 1.111.2 - 2026-12-03

- **Fix:** unticking **Watch here** on a service (or taking it off **Settings → Extra services to watch**) didn't stop it alerting until the agent had sent another two reports, because the agent only finds out in the reply to its next one. Rollcall now drops it straight away, from the alert and from the device's **Role services** list, and quietly ignores it in that one report the agent sends before it hears the news. A service the computer was told to watch when the agent was installed is still shown, as before.

## 1.111.1 - 2026-12-03

- **HPE servers pair with their iLO too.** The **Management controller** pairing that came in for Dell iDRACs now works for HPE iLO 3 and iLO 4 (read with an iLO login): the iLO reports the server's serial number, the server's agent sends the same one, and they're paired. Or choose it in **Edit**. The server then shows its iLO's health, power draw and inlet temperature, a dead server says **Powered off (iLO)** when that's all it is, and the iLO's alerts sit under the server's.

- **Add / Edit device has tabs**: **Device**, **Checks**, **Home Assistant** and **Schedule and alerts**, so the schedule no longer lives at the bottom of a very long scroll. In **Checks**, each group of services folds away (it opens with just the groups you've ticked something in, with a count on each), searching opens the groups with a match, and **Expand all** / **Collapse all** are there for the brave.

- **Fixes:**
  - The **Resources check** line and its **Change** button are back under **System**, next to memory and CPU, rather than wandering down to whatever section came before them (MECM, lately).
  - **Updates (MECM)**: Windows' "outside business hours" (from Software Center) was listed as a maintenance window called "your business hours", which was the opposite of true. It's now listed apart as **Outside business hours**, and a window that ends on another day says which day.

## 1.111.0 - 2026-12-03

- **Updates from Action1.** If you patch with Action1, Rollcall can now read it with an API key (**Settings → Agents → Action1**; a read-only key is enough, and nothing is ever changed in Action1). Each device Action1 manages gets an **Updates (Action1)** check, amber for critical updates waiting or an endpoint Action1 hasn't heard from for 14 days, and an **Updates (Action1)** section in its details. Settings shows the gaps both ways: computers with Rollcall's agent that Action1 doesn't know, and Action1 endpoints Rollcall has never heard of. Two systems disagreeing about what exists, now with a list.

- **Updates from MECM.** On a computer with the Configuration Manager client, the Windows agent now reads the client itself (no site server, no account): a new **Updates (MECM)** section shows each update deployed to it with its state and deadline, its maintenance windows, and when it last sent inventory. The new check goes amber for an update that failed to install (with its error code), one past its deadline, or a client that's stopped sending inventory. And a server that stops answering inside its maintenance window now says **Restarting for updates** and only alerts if it isn't back after the window, so patch night no longer looks like the end of the world. Needs Windows agent 1.0.69.

- **Ignores and exceptions report.** **Manage → Ignores and exceptions** lists everything switched off, ignored or acknowledged, on every device and in Settings: ignored checks, acknowledgements, devices with notifications off or paused, checks turned off, security filters, password-scan folders, System files that don't count, vulnerabilities not alerted, hidden backup jobs and log hide rules. Each shows who did it and when, oldest first, so the "just for now" from last spring is easy to spot. Filter it, export it as CSV, or print it. Ignores made from now on record who and when; older ones say **not recorded**.

- **Extra services to watch: pick them from a list.** The agents now send the names of every service their computer has (only when the list changes), so Settings → **Extra services to watch** lists them to tick, with how many devices have each and a search box, instead of you remembering that the Print Spooler is really called `Spooler`. The typing box is still there for anything no agent has reported. And to watch a service on just one server, its details now have **Services → All services**, with **Watch here** next to each. Needs Windows agent 1.0.69 or Linux agent 1.0.27.

- **iDRACs paired with their servers.** A Dell server with an agent is paired with the iDRAC that reports its service tag, automatically (or choose it under **Management controller** in the server's **Edit**). The server's row names its iDRAC and the iDRAC's names its server; the server's details show the iDRAC's health, power draw and inlet temperature with a link to its web page; and the iDRAC's alerts are listed with the server's. Best of all, a server that stops answering now says **Powered off (iDRAC)** when that's what its iDRAC says, or that it's powered on and so hung or off the network, instead of leaving you to wonder which.

- **iDRAC 7 and later: sensors and storage over SNMP.** Rollcall used to ask an iDRAC how the server was and accept "non-critical" as a complete answer. Now it reads the details, over the SNMP you already have (no password): power draw in watts, inlet, exhaust and CPU temperatures with the iDRAC's own warning and critical levels, fans, power supplies, the RAID controller with each virtual and physical disk, and memory. Each part alerts on its own, by name (**Drive Physical Disk 0:1:2: Critical**, **Temperature Inlet Temp: 39.5°C**), and can be acknowledged or ignored on its own. Power draw and temperatures have graphs. Read every 5 minutes.

- **Hardware specs.** Each device's details now have a **Hardware** section: processors (model, cores, threads), memory (total, type and speed, slots used of how many, the most it takes, and each module with its make and part number), BIOS version and date, motherboard, and disks (model, size, SSD or HDD). Read daily and only sent when something changes, so finding out how much memory a server has no longer involves a screwdriver. Needs Windows agent 1.0.69 or Linux agent 1.0.27, which update themselves; on Linux, memory modules need `dmidecode`.

- **Make and model in Details.** A device's **System** section now shows its make and model, and its serial number (**Service tag** on a Dell), whatever the line under its name is set to. Before, unless that line showed the make and model, you had to take Rollcall's word for it that the agent knew.

## 1.110.3 - 2026-12-02

- **WordPress: acknowledging no longer hides updates that come out afterwards.** Acknowledge the WordPress check (say, for a plugin closed on wordpress.org, which updating can't fix) and new updates arriving later stayed quiet, because the check was only amber again and an acknowledgement lasts until things get *worse*. A very relaxed definition of "worse". It now remembers exactly what it was acknowledged for, as the Vulnerabilities check does: another update, a newer version of one already waiting, or another closed plugin alerts again. Updating things only ever makes it quieter. An acknowledgement made before this goes once, so make it again.

## 1.110.2 - 2026-12-01

- **Alerts: a device with several is now a heading.** Instead of one alert in charge with **+N more** underneath, a device with more than one alert shows its name and how many (**SRV01 4**), and opens to list them all alike. If its agent has stopped reporting, the heading says so and that alert comes first, with the rest marked as from the last report. A device with a single alert is one row, as before. ([#21](https://github.com/shoey79/rollcall/issues/21))

## 1.110.1 - 2026-12-01

- **Alerts, one row per device.** The Overview's Alerts list now shows each device once, with its worst alert and **+N more** to open the rest, so a device with four problems no longer takes four rows. When a device still answers ping but its agent has stopped reporting, the rest are folded under the agent's **No report** alert: what its checks say is from its last report (now marked as such), and a check that fails meanwhile is most likely the same problem. Notifications are unchanged. ([#21](https://github.com/shoey79/rollcall/issues/21), thanks to [tomvining](https://github.com/tomvining) for the request, and for the RAM-starved mind it was designed around)

## 1.110.0 - 2026-12-01

- **System files: files that don't count.** Some files fail the system file check every week and never repair, so the alert came back every week too, like a smoke alarm with a low battery. Now there's a list of file names that don't count: for every device in Settings (**Agents → System files that don't count**, `*` for any part of a name), or for one device with **Ignore** next to the file in its **System files** section (**Count again** undoes it). Ignored files are still listed, marked **Ignored**, but a check that only found those is OK and doesn't offer **Repair**. `LServer_PKConfig.xml` and `tls_branding_config.xml`, two well-known examples on Windows Server, are on the list out of the box. A damaged component store still counts.

- **WordPress on Linux.** The Linux agent now finds WordPress sites too, so they get the same **WordPress** tab, update checks and Wordfence vulnerability checks as sites on IIS. It finds them from Apache's and nginx's site configs (named by `ServerName` or `server_name`, with `Alias` folders), and under `/var/www`, `/srv/www` and `/usr/share/nginx/html`, up to two folders down. As on Windows, it only reads `version.php` and the plugin and theme headers; `wp-config.php` and the database are never opened. Sites in Docker containers aren't found yet. Needs Linux agent 1.0.26, which updates itself.

## 1.109.0 - 2026-11-30

- **System files: Repair.** When the weekly check finds files that don't match, or DISM finds the component store damaged, the device's **System files** section now has a **Repair** button, so you no longer have to log on to the device just to type two commands you already know. After you confirm, the agent runs `DISM /RestoreHealth`, then `sfc /scannow`, in the background, and the section follows it through: asked, repairing, then repaired (and which files) or what it couldn't fix. It doesn't restart the device; you do that, when it suits you. The check itself is still read only, and nothing is repaired unless someone presses the button (editors and admins; the add-on log says who). Needs Windows agent 1.0.68, which updates itself.

## 1.108.2 - 2026-11-29

- **Search logs uses the whole screen.** It opened at a polite 980 pixels wide whatever the screen, so on a desktop the messages were squeezed and on anything smaller the table ran off the right-hand side with no way to read the end of a message. It now fills the window, and the message gets the room. When there isn't room for columns (a phone, a narrow window), each event is a block instead: time and device, source, ID, level and user, then the whole message and its details underneath, nothing cut off. On a phone the filters fold away under one **Filters** heading, so the results aren't a long scroll down.

## 1.108.1 - 2026-11-29

- **The agent stops filling the PowerShell log with warnings.** Each run of the Windows agent left six *Error Message = System error* warnings (event 4100) in Windows PowerShell's log, on every computer, every few minutes. It was checking whether the old *Ping Monitor Agent* tasks were still there, by asking `schtasks`, which answers "not there" with an error, which Windows PowerShell faithfully logged as a warning about Rollcall, rather than about the tasks being gone since the rename. From Windows agent 1.0.67 it asks Task Scheduler directly, which answers with a list. A few checks for things that aren't installed (Dell OpenManage, NetBackup, Data Protector, Veeam, LAPS, an IIS certificate store) now look before asking too, so the leftover noise in `$Error` is gone.

- **Local admins' SIDs are read.** The agent read each member of Administrators' SID as a list of numbers rather than bytes, and quietly gave up, so no SID was reported and the *built-in Administrator* note never appeared. Fixed in Windows agent 1.0.67.

## 1.108.0 - 2026-11-29

- **Search logs: tick boxes, saved searches, hide rules and asking an AI.** The first version found things; this one helps you stop finding the same thing every day.
  - **Filters** down the side: the devices, sources and logs, event IDs, levels and users in what was found, with counts. Untick what you don't want, or pick **only** one. Columns can be hidden too.
  - **Saved searches**, by name, words, time, buttons and tick boxes included, one click away above the search box. No more retyping `id:8004 -svc_backup log:applocker` every morning.
  - **Hide rules:** **Hide events like this…** on any event, for one device or all of them, by source, log, event ID or text, with a note saying why. They're hidden on each device's own pages too, always counted, with **Show hidden** to see them. Alerts aren't affected. Admins can also choose not to keep them at all, for the truly chatty.
  - **Ask Claude, ChatGPT or Gemini** about one event, or to sum up a whole search: what stands out, what to check first and what's just noise. You see what would be sent before anything goes. Names, domains, users (even in `C:\Users\…` paths) and addresses become stand-ins, and are put back in the answer here only. Security events, failed logons and passwords are never sent.

## 1.107.0 - 2026-11-29

- **Search logs: every device's logs in one search.** Rollcall kept logs from all over the place, and the only way to look through them was one device at a time, which is fine if you already know which device. **Manage → Search logs** searches them all at once:
  - what agents report (events and errors, security events, failed logons, Defender), other event logs you've brought in (AppLocker and friends), syslog, and the Sophos firewall's mail and attacks;
  - plain words, `"phrases"`, `-exclusions`, and `id:4625`, `device:PC01`, `user:jbloggs`, `level:error`, `log:applocker`, `source:syslog`;
  - buttons for when, level and source; summaries of events over time and the devices, event IDs and users with the most, each clickable to narrow the search; each row opens its device on the right tab;
  - Export CSV, up to 10,000 rows.

  What agents report about their events and security is now kept for `history_days`, not just 24 hours, so "who's been locked out since Friday?" has an answer. Admins and editors only, with security events for admins only, as everywhere else. Searching 300,000 stored events takes well under a second, so there's no time to make a coffee.

## 1.106.1 - 2026-11-29

- **Laptops report on battery.** The agent's scheduled task kept Windows' default of *Start the task only if the computer is on AC power*, so a laptop off its charger didn't report, or update, at all, and one unplugged mid-run was stopped. Rollcall would only hear from it once it found a socket. From Windows agent 1.0.66 its tasks run on battery too. Agents already installed change their own tasks after their next report, which, being the problem, is the next time they're plugged in. The system file check, being 10 to 30 minutes of disk work you start by hand, still waits for mains power.

- **The agent's installer can be uninstalled.** Removing the Rollcall agent from *Installed apps* failed with *error 2762*, silently from MECM too. Its step that removes the agent's task was sequenced "before the files go", and the tool that builds it can take that to mean before Windows Installer has even started its transaction, a detail it didn't share with the tests, which uninstalled without checking it had worked. Rollcall now puts its steps in exact places and refuses to build an installer with them anywhere else. The tests uninstall three ways on real Windows and check each. Also, removing it with the installer's screens no longer ends by announcing the agent is "installed and running".
  - Devices installed from an older .msi still have the old one, which Windows uses to uninstall. Install a new .msi over it, then remove it as usual. Or, to remove it there and then, see [the Windows installer](https://github.com/shoey79/rollcall/blob/main/rollcall/DOCS.md#windows-installer-msi) in the docs. Both are tested on Windows against an installer built the old way.

## 1.106.0 - 2026-11-29

- **Other event logs, AppLocker and friends.** Windows keeps hundreds of logs Rollcall never looked at. From Windows agent 1.0.65:
  - Each agent sends the list of logs its computer has with something in them (names and sizes, never contents), daily. **Settings → Agents → Event and security logs** lists them across all your devices to tick, with useful ones **Suggested** and explained: AppLocker, App Control, Defender, NTLM auditing, Remote Desktop sign-ins, Task Scheduler, firewall rule changes, Sysmon.
  - For each, bring in errors and warnings, everything, or only the event IDs you list, and choose IDs that alert (like AppLocker's 8004, blocked).
  - Each device's **Events** tab gains **Other event logs**: a button per log, search, events per day, and each event with its details. AppLocker also gets a summary of what it blocked, or would have in audit mode, grouped by program, publisher and user. That's the list of everything that would break if you switched AppLocker to enforce, so you can find out before the phones start ringing.
  - Admins and editors only. PowerShell's script contents are never collected, whatever's ticked, and `password=…` or `-Password …` in event text is hidden.
  - The list of logs to read is signed with Rollcall's own key, so a reply changed on the way can't make agents send logs nobody chose.

## 1.105.5 - 2026-11-28

- **Programs and Features now admits the agent has been updated.** An agent installed from the MSI updates itself, but Programs and Features went on showing the version the MSI installed, which is exactly the kind of fib we've just caught Chrome telling. From Windows agent 1.0.64, the agent sets the version shown for its own entry to the one that's running, both in the Uninstall key and in Windows Installer's own copy, so Programs and Features, Rollcall's Software tab and anything else that reads it agree. Only the version shown changes: the MSI's own version number is left alone, so installing a newer MSI or reinstalling works as before. Rollcall's entry only, and only written when it's wrong.

## 1.105.4 - 2026-11-28

- **Email that can't get through now says why, instead of a shrug and a 502.** A mail server whose name has an address at each site, with a slow lookup and a first address that didn't answer, could keep Rollcall's test email busy for the best part of a minute, long enough for Home Assistant or a proxy in front of it to give up with a bare "Not sent: 502". Nothing was logged either, so the trail went cold. Now ([#20](https://github.com/shoey79/rollcall/issues/20), thanks to [tomvining](https://github.com/tomvining) for the report and the thorough DNS tests):
  - Rollcall looks the name up itself, timed, and tries each address in turn, 10 seconds each, all within 30 seconds. The certificate is still checked against the server's name.
  - When it fails it says which step: *couldn't look up …*, or each address with what happened (*no answer after 10 s*, *Connection refused*), TLS or signing in.
  - Failed sends, test or real, are written to Rollcall's log.
  - If the browser still gets a 502 or 504 with no reason, it says Rollcall didn't answer, rather than just "502".

- **Look up a name.** Settings → Dashboard and access now has a test that shows what Rollcall's own container makes of a name: its addresses, how long the lookup took, and the DNS settings it uses. Rollcall runs in its own container, so that can differ from Home Assistant's terminal, and now you can see it without `docker exec`.

## 1.105.3 - 2026-11-28

- **Starting up doesn't fix your vulnerabilities after all.** A computer switching on gets its start-up allowance, and any check failing during it showed *starting up* instead, including ones that were already red before it was switched off. Leaving red counted as a recovery, so you got a cheerful "Vulnerabilities no longer critical" just because the PC booted, and the same alert again 15 minutes later. A check that's already red now stays red through the allowance: no false recovery, no repeat alert. The allowance still holds back new problems, as before, and port and service checks get the same fix.

- **Windows 11, by feature update.** Rollcall knew when Windows 10 and Server lose support, but treated Windows 11 as one release, when it's really one per feature update, with Enterprise and Education getting a year longer than Home and Pro. So a Windows 11 21H2 Enterprise laptop got a shrugging "Microsoft hasn't released updates for this... probably out of support". Now:
  - The end-of-life ticks in Settings list Windows 11 by feature update and edition (*Windows 11 23H2 Enterprise/Education* and so on), with Microsoft's end dates. An existing `Windows 11` tick or line still covers them all.
  - A version that's out of support says so outright, with the date its updates stopped.
  - One that's only just gone out of support (24H2 Home/Pro in October, 23H2 Enterprise/Education this month) shows *out of support* on its Vulnerabilities check while Microsoft's last updates for it are still in the data, rather than looking fine for another year.

## 1.105.2 - 2026-11-27

- **Chrome 120, take two.** 1.105.1 cleared a leftover Chrome in someone's profile, but there was a second hiding place: two of Chrome's business installer (MSI) entries for everyone, the one for 158 and an orphan for 120 that the upgrade left behind under its old product code. Programs and Features hides an orphan like that; Rollcall didn't, and neither entry names chrome.exe for the file check to catch it. Now:
  - For programs with one copy per machine (browsers, 7-Zip, Notepad++, VLC) only the newest entry is checked, unless the agent found an older copy's file. This works as soon as Rollcall updates.
  - Windows agent 1.0.63 checks installer entries against Windows Installer, as Programs and Features does, and marks the orphans **Left over** for any program.

- **VLC is version 3.0.21, not 3.** VLC writes its file's version with commas (3,0,21,0), and 1.105.1 read only the first number.

## 1.105.1 - 2026-11-27

- **Chrome no longer cries wolf about a copy that isn't there.** Some machines showed Chrome 120 (from December 2023) as exploitable while Program Files held 158. The agent reads every signed-in user's list of programs, not just the one Programs and Features shows you, and one of them still had an entry for a per-user Chrome that had long since been deleted without being uninstalled. Rollcall took the registry's word for it. Now:
  - Windows agent 1.0.62 checks each entry's program file: one that's gone is marked **Left over** on the Software tab and isn't checked for vulnerabilities, and the file's own version is used for browsers, 7-Zip, Notepad++ and VLC (Chrome's business installer leaves its entry at the version it first installed, which doesn't help either).
  - Until the agents update, a user's entry older than the machine's own copy of the same browser is taken to be a leftover.
  - A copy that really is in someone's profile now says so on the Vulnerabilities tab, with whose profile and the folder, as that's the one place you weren't going to look. The Software tab's **For** column names the user too.

## 1.105.0 - 2026-11-27

- **Sophos Firewall: email and attacks on the Logs tab.** A Sophos Firewall (XG or XGS) sending its logs to Rollcall now gets **Email** and **Attacks** views beside **Messages**, built from the lines it was already sending. **Email** lists what its email protection quarantined, rejected or let through (sender, recipient, subject, reason, action, size, and where it came from); **Attacks** lists what intrusion prevention and web server protection caught (signature, classification, priority, rule, source and destination, Detect or Drop). Each has a search box, counts per day and the usual suspects at the top. They're kept for `history_days`, apart from the firewall's chatty traffic log so it can't crowd them out, and only admins and editors see them, as senders and subjects are personal data. Display only: nothing new alerts.

- **End of life means the operating system, not everything on it.** Ticking Windows 10 as end of life (or **Treat this device as end of life**) silenced the whole device, so an old Firefox or a WordPress plugin with a known hole went quiet with it. It now quietens only the operating system's own vulnerabilities; programs and WordPress keep alerting, since they can usually still be updated. For when they can't:
  - **End-of-life systems: their programs too** in Settings, and **…and its programs too** on one device, quieten its programs as well.
  - **Don't alert** on one program on one device (an application stuck on an old version, say) quietens just that one. It's marked **Not alerted**, listed under **Ignored on this server**, and **Alert again** undoes it.
  - The check's detail says how many weren't alerted and why.

- **Vulnerabilities, sorted into headings.** The tab was one list with Windows CVEs wedged between WinRAR and Chrome. It now has **Operating system** (one line per CVE, with the build and KB that fixes it), **Programs** (one line per program: installed, fixed in, how many CVEs, the worst score, whether one is exploited; click the count for the CVEs) and **WordPress** (by site), each saying whether it alerts and what was checked. Still one tab.

- **Ignore all versions of a service.** Services with their version in the name (GoogleUpdaterService159.0.8140.0 and friends) came back under a new name after every update, so **Ignore** lasted about as long as the version. Ignores now take `*` (`service:GoogleUpdaterService*`), **Ignore all versions** next to **Ignore** sets that up, and matches show as **Ignored (all versions)**. Works in `agent_ignore` too.

- **Security filters get their own heading.** With none set, the note about them ("Expected changes, such as a managed account being recreated…") sat under **Passwords left in files**, looking for all the world as if it belonged there. It now has a **Security filters** heading of its own.

- **Acknowledge on Vulnerabilities now sticks.** It remembered only Windows' own vulnerabilities, so a program's (Chrome's, say) looked brand new the moment it was acknowledged and the check stayed amber, however many times you pressed it. It now remembers everything the check counts, and only something genuinely new brings it back. If you pressed it before updating, press it once more.

## 1.104.1 - 2026-11-27

- **No more tracebacks for computers that are off.** When a ping ran out of time at the very moment it finished, Rollcall tried to stop a process that had already gone, tripped over the empty space, and logged "Check failed for PC01" with a page of traceback. It's now simply no reply, as it should have been all along.

- **No more pause after updating.** Checking every device's programs against the vulnerability data was done afresh on every check, comparing each installed version against thousands of CVEs one by one, so with a lot of Windows devices Rollcall could stop answering for a while (16 seconds, in one estate) after an update. Each product version is now worked out once and each device's result kept until its programs or the data change, which is the sort of thing that seems obvious once it's been pointed out by a log message.

## 1.104.0 - 2026-11-27

- **Settings, tidied.** Ten tabs became seven, and the 33 settings that had piled up under **Agents** now sit in titled sections with a line on what each is for: **Checking**, **Alerts** (phone and email together), **Agents** (joining, the agent port, disks and resources, services, updates and roles, event logs, LAPS/BitLocker/system files, passwords, messages), **Vulnerabilities and software**, **Device limits**, **AI hints**, and **Dashboard and access**. The search box still looks everywhere, and every setting keeps its name, so the Configuration tab and existing installs carry on as they were. Finding something no longer requires archaeology.

- **Folders whose password findings never count, for every device** (follows [#19](https://github.com/shoey79/rollcall/issues/19), thanks to [tomvining](https://github.com/tomvining)). Alongside **Ignore folder** on a finding, **Settings → Agents → Passwords left in files** now has a list of folders, one per line. `*` stands for any part of a folder's name and a line starting `*\` can be at any depth, so `*\Logs` covers every folder called Logs on every drive of every server. Findings there are still listed, marked **Ignored (Settings)**, but never turn anything amber. Rollcall-side, so no agent update.

## 1.103.2 - 2026-11-27

- **Documentation and screenshots brought up to date.** New screenshots of the Overview, a server's Details (notes included), Add device and Agents (which still showed the agent by its old name, version 1.0.43, from back when Rollcall was younger and more naive), plus new ones for the WordPress and Vulnerabilities tabs. The guide now describes the grouped Manage menu, and the README lists what Rollcall does these days rather than what it did a fortnight ago.

- **Small tidy-ups.** Links in the Overview's alerts name the tab properly (**Details: Vulnerabilities**, **Details: WordPress**, not "Vulns" and "Wordpress"); Manage → Agents no longer says there's one agent for Windows and one for Linux, as there are four; and "1 months" of Microsoft data is now "1 month".

## 1.103.1 - 2026-11-27

- **Ignore a whole folder of password findings** ([#19](https://github.com/shoey79/rollcall/issues/19), thanks to [tomvining](https://github.com/tomvining) for the request). Daily log files arrive under a new name every day, and the password scan greeted each one as a fresh discovery. **Ignore folder** next to **Ignore** quietens everything in that folder and below it, including tomorrow's file. It's all on Rollcall's side, so no agent update is needed, and like other ignores it can be applied to every server.

## 1.103.0 - 2026-11-27

- **WordPress sites.** On IIS servers, the agent now finds every WordPress install from IIS's own site list and a new **WordPress** tab shows each one: its WordPress version and every plugin and theme with theirs. It goes amber when updates are waiting, and calls out plugins wordpress.org has closed (usually for a security problem). Everything is read from the files: `wp-config.php` and the database are never opened, so no passwords are read or sent, and only plugin and theme names go to wordpress.org. Add a free Wordfence API key in Settings and their known vulnerabilities are checked too. Needs Windows agent 1.0.61, which updates itself.

- **Vulnerabilities in other programs.** Chrome, Firefox, 7-Zip, Notepad++, Adobe Reader, PuTTY, VLC, TeamViewer, AnyDesk, .NET, Python, Veeam and about 40 more are now checked against the National Vulnerability Database, which Microsoft's data never covered. Only programs on Rollcall's own vetted list are matched, so "Google Chrome Remote Desktop Host" doesn't get blamed for Chrome's sins; you can add your own as `program name = vendor:product`. Findings show in the Vulnerabilities tab and on the Software tab, and only product names are sent to the NVD.

- **Run now in System files says it's been asked.** It used to look as though nothing had happened (the only sign was a sentence at the end of the small print). The section now says when it was asked for and that it starts at the agent's next report, and the button shows **Asked** until it does.

- **Hints don't whisk you off the Overview.** Opening "What would be sent" under **Ask Claude** in a Needs attention item no longer jumps to the check's tab; only clicking the item itself does.

## 1.102.0 - 2026-11-26

- **End-of-life operating systems are ticks now, not typing.** Settings lists the releases your agents actually report, each with how many devices run it and when its security updates end, so the ones past it stand out. Tick the ones you're keeping on purpose; anything no agent reports yet can still be typed under **Others**. Your existing lines carry over as ticks where they match.

- **LTSC is no longer caught by "Windows 10".** Excluding Windows 10 also silenced Windows 10 Enterprise LTSC and IoT machines, which are supported until 2027-2032 and very much should still alert. LTSC, LTSB and IoT editions are now releases of their own (worked out from the build number, as Windows often leaves the year out), only excluded when ticked or named. If you'd typed "Windows 10" to cover them on purpose, tick them too.

- **The Manage menu has some order to it.** Grouped under **Devices**, **Activity** and **Data**, with **Settings** at the bottom where you'd expect it, and **Reset all uptime** still last, at arm's length.

## 1.101.0 - 2026-11-26

- **Notes on each device.** Every device's Overview now has a **Notes** box for the things that only live in someone's head: where it is, who to call, which button to hold down when it sulks. Admins and editors write them; anyone who can open Rollcall can read them, along with who last changed them and when. Plain text, up to 4,000 characters, saved with the device (so they're in exports and backups) and left alone when you edit it. Search finds devices by their notes too, so "cupboard" finally turns up everything in the cupboard. A note being typed isn't thrown away when Details refreshes underneath it.

- **Settings stay as you save them.** Changing a setting back to how it was when Rollcall last started (removing a line you'd added, or ticking a box back) said *Saved and in use* but put the old value back, until a restart. Home Assistant only writes the add-on's options file when it starts, and Rollcall was comparing against that file, so it saw no change. The same stale file could also quietly undo a setting changed earlier in the same session, and exports could carry old settings. Rollcall now reads the settings from Home Assistant itself and keeps the file up to date, and changes made in the add-on's Configuration tab take effect without a restart, as they were meant to.

## 1.100.0 - 2026-11-26

- **End-of-life operating systems don't alert on vulnerabilities.** Devices kept on an OS that's out of support on purpose (Windows 10 without extended updates, say) can be left out: list the OSes under **End-of-life operating systems** in Settings (`vuln_skip_os`), or tick **Treat this device as end of life** in one device's Vulnerabilities tab. Their vulnerabilities are still listed in that tab, but never turn the device amber or red or send a notification, known-exploited ones included. Every other device alerts as before.

- **Searching inside a tab shows matches in other tabs too.** The open tab's matches come first, then *N more in other tabs*, grouped by the tab they're in, so nothing is missed. **In** *tab name* goes to that tab, keeping the search.

- **Sort your tabs A to Z.** **A–Z** next to **+ New tab** puts your own tabs in alphabetical order, once, when you press it; Overview, All and the other built-in tabs stay first. Otherwise tabs stay in the order they were made, and new ones go on the end.

- **Hyper-V: VMs that are off line up with the rest.** Up, CPU and memory show a dash where there's nothing in use, with the CPUs and memory a VM starts with underneath, and the row is greyed a little.

- **Settings: each AI provider's model sits beside its API key**, so the Claude, OpenAI and Gemini rows line up.

## 1.99.0 - 2026-11-26

- **What's new after an update.** The first time an admin opens Rollcall after it's updated, a short pop-up lists what changed since the version they last saw (several versions at once if they skipped some), with the full changelog a click away. It's once per admin, wherever they sign in, not once per browser; never for other users; and not at all on a fresh install. **What's new** under the version in the menu opens it again.

- **VMware: ESXi, vCenter and Aria.** With a read-only account, a device can watch an ESXi host or a vCenter Server: hosts (connected, maintenance mode, CPU and memory), hardware health sensors, datastores' free space, VMs on and off, triggered alarms (not ones acknowledged in vSphere), clusters' HA and DRS, and the certificate's expiry. On vCenter 7.0 U2 and later it also reads the appliance's own health, its services, its file-based backup (a failed backup is red) and whether an update is waiting. Aria Operations, Aria Automation and Aria Operations for Logs get their health, version and a login check. Each has a **VMware** tab in its details, any problem can be ignored on that device, and the numbers can be chips. Presets: *VMware ESXi / vCenter health*, *VMware Aria Operations / Automation / Operations for Logs*.

- **pfSense, OPNsense and FreeBSD agent.** A small shell script (nothing to install; pfSense and OPNsense have everything it needs) reports every 5 minutes: CPU, memory, disks and ZFS pools, temperatures, interfaces with their errors, and on a firewall its gateways (down is red; loss or delay amber), CARP, IPsec and OpenVPN tunnels, how full the state table is, and whether a pfSense update is waiting (checked once a day). It installs under `/usr/local`, so it survives firewall upgrades. Read only. Download it from **Manage → Agents**.

- **OPNsense without an agent.** Or read OPNsense through its own API with a read-only API key: gateways, CARP, IPsec, OpenVPN, the state table, memory, temperatures and updates, judged the same way as the agent's report (preset *OPNsense health (API key, no agent)*).

- **Proxmox VE and Backup Server through the Linux agent (1.0.24).** On a Proxmox host the agent adds the cluster (quorum, nodes), every VM and container with its state, CPU and memory, storage and ZFS pools, replication jobs, HA resources, Ceph's health and the subscription. Each vzdump backup's result goes on the **Backups** tab like Veeam's: a failed backup is red. On a Proxmox Backup Server: its datastores (90% full is amber), and the last verify, prune, garbage collection and sync jobs. Read only (`pvesh get`).

- **Cisco and Juniper switches and routers over SNMP.** Recognised by their SNMP object ID: Cisco's CPU, memory pools, fans, power supplies and temperatures, stack members and ring, unsaved configuration changes and ASA failover state; Juniper's CPU, memory and temperature per component, routing engine redundancy, yellow and red alarms and chassis parts. BGP and OSPF neighbours are shown for both, and common Cisco log messages (`%LINK`, `%LINEPROTO`, `%SYS`) get hints. Tested against a stand-in built from the MIBs: if you have Cisco or Juniper kit, `snmpwalk` output (names blanked) on GitHub would be welcome.

- **System file check on Windows agents (1.0.59).** A weekly read-only `sfc /verifyonly`, which never repairs anything, run in the background at a day and hour you choose (`agent_sfc`, off by default; per device in its details, with **Run now**). Files that don't match what Windows expects turn a **System files** check amber, naming them, with what to run to repair them; DISM's `/ScanHealth` of the component store can be added (`agent_sfc_dism`).

- **Offline mode, for networks without the internet.** Turn on `offline` and Rollcall downloads nothing and stops warning that it can't. The vulnerability lists and the winget catalogue come from **Manage → Offline data** instead: export them from a Rollcall that has the internet, import them on the offline one, and the Vulnerabilities and Software tabs say how old they are. Also fixed: the winget catalogue already on disk wasn't used when its download failed.

- **The agents are called Rollcall now.** Windows: `RollcallAgent.ps1` in `C:\ProgramData\Rollcall`, task **Rollcall Agent** (agent 1.0.60). Linux: `rollcall-agent.py`, `/var/lib/rollcall`, unit `rollcall-agent` (agent 1.0.25). Installed agents move themselves at their next update, safely: the new name has to report before the old one is removed, and if the move fails the old one carries on and says why. Nothing to redeploy; the add-on's own ID (`ping_monitor`) stays.

- **Address changes on agent devices: Rollcall asks.** When a device is monitored on an IP address its agent no longer reports (DHCP gave it another), the list shows *agent reports 10.0.1.55* under the address, and the device's Overview asks: **Use** the new address (checks that name the old address move with it), or **Keep** the current one, which may still be right (a second network card, a VPN or a dock). One notification per new address, not one per report. Devices monitored by name aren't affected: their name follows DHCP by itself.

- **Backups: Acknowledge a job's warning.** A job that finished with warnings can be acknowledged on the Backups tab: it's green until the job runs again, and comes back if that run warns or fails too. **Undo** takes it back.

- **Security alerts stay until someone acknowledges them.** Security events and failed-logon bursts used to drop off after 24 hours whether anyone had seen them or not; now they stay on the device (and keep it red) until acknowledged. Failed logons and security events are at the top of the Security tab, and *where the password scan looks* is behind an (i) instead of a block of text.

- **Hyper-V: more about each VM.** The Roles tab shows each virtual machine's uptime, CPU, memory (assigned, in use, and the dynamic range) and checkpoints: how many, how old the oldest is (highlighted after a week) and their names. Needs Windows agent 1.0.58; older agents show the state as before.

- **Device tabs tidied.** LAPS moves to the Domain tab, with Group Policy, and vulnerabilities have their own **Vulnerabilities** tab instead of sitting under Software.

- **Security review fixes.** An independent review of the agents and their server side (1.97.1) found no way to make an agent run commands, and 14 smaller issues, all fixed here:
  - **Router agent 1.0.5** trusts only Rollcall's own certificate authority, built into the script when it's downloaded with HTTPS on, and never takes a certificate or "HTTPS is off" from a reply (which it can't check). Rollcall now has a certificate authority that's never reissued, so this holds when its certificate gains a new address. It keeps its temporary files in a private folder, and installs itself private from the start. Download it again to get 1.0.5.
  - **Linux agent 1.0.23** keeps the copy of itself it makes when updating (which holds the enrolment key) readable by root only, checks it with its other files, and removes it when uninstalled. Keys can come from standard input or an environment variable instead of the command line.
  - **Windows agent 1.0.58** checks its folder really is locked down to SYSTEM and Administrators before installing, and before each run; `-IgnoreCertificate` now only applies to its own request to Rollcall.
  - **Approve all** approves only the new servers that were on screen. A request that would replace an existing agent needs its own Approve, and shows where the existing agent last reported from.
  - Signed replies to agents carry a serial number, so an older one sent again later is refused (Windows 1.0.58 and Linux 1.0.23 on).
  - Older agents (Windows before 1.0.53, Linux before 1.0.21), whose updates are checked with a key made from their token, are only sent updates over HTTPS, or over plain HTTP for a week when an admin allows it under **Agents**.
  - Asking to join is limited per address, and one notification lists every agent waiting instead of one each.
  - In Home Assistant, only Home Assistant itself can open the dashboard, not other add-ons on its internal network. If the dashboard ever stops opening after this update, turn off **Dashboard only through Home Assistant** in the add-on's Configuration tab, and say so on GitHub.
  - Smaller ones: a wrong enrolment key with accented characters is refused properly (it was an error 500); router reports are kept small until they're known to be from an approved router; importing an export works from a file, not all in memory; **Check now** waits 5 seconds between presses on the same device.

- **Windows agent: the Veeam agent policy and NetBackup / Data Protector history are kept between runs.** Since 1.98.0 the agent saved them but read them back as empty, so on a Veeam server it asked Veeam's PowerShell for the policies' computers every 5 minutes instead of once an hour, and NetBackup and Data Protector jobs forgot their history (and wouldn't be spotted overdue). Windows agent 1.0.58.

- **Defender's definitions show their date, not "today".** The agent sends how many days old the definitions are when it reports, and the Security tab showed 0 as *Up to date (today)*, so a PC switched off for 12 days still said *today*, and so did one whose age couldn't be read. The tab now shows when they were updated (Windows agent 1.0.57 sends the date and version), measured from now, with *as of its last report, 12 days ago* when the report is old; older agents get an estimate from the report's date. Definitions that were never updated say so, rather than *65535 days old*.

## 1.98.1 - 2026-11-23

- **Routers without TLS support keep plain HTTP for agents** ([#17](https://github.com/shoey79/rollcall/issues/17), thanks to [tomvining](https://github.com/tomvining) for finding it). Most OpenWrt routers have `uclient-fetch` but not its TLS library, so they can't report over HTTPS at all, and stopped reporting when plain HTTP was turned off. Router agent 1.0.4 only tries HTTPS when the router can actually do it, and tells Rollcall when it can't. **Manage → Agents** then lists those routers as unable to use HTTPS (with what to install, if there's room), the Overview doesn't suggest turning plain HTTP off, and turning it off asks first. Routers on older agents are already caught, since 1.97.2 goes by the port their reports arrive on. The router agent doesn't update itself: download it again to get 1.0.4.

## 1.98.0 - 2026-11-23

- **Fire TV and Android TV.** A new **Fire TV / Android TV** preset watches a Fire TV stick or Android TV box over network ADB, with nothing installed on it. Rollcall connects with a key of its own (the TV asks *Allow USB debugging?* once) and only runs commands that read: it never presses keys, installs anything or changes a setting.
  - The **Fire TV** tab shows the model, Fire OS and Android versions and security patch, uptime and restarts, CPU (sampled over 2 seconds, since Fire OS's load average reads high on an idle stick), memory, storage, Wi-Fi signal, band and link speed, the screen and the app in front, and the apps you've installed, with versions and where they came from. Sideloaded apps show whether they're running and how many services they have.
  - Amber for low storage, CPU busy in 3 checks in a row, disabled apps turned back on (a Fire OS update undoing debloating), a sideloaded app that stopped, or a weak Wi-Fi signal. Every value can be a chip with a limit of your own.
  - Network ADB gives full control of the stick to anything the TV has allowed, so the setup note and docs say so, with what to do about it.

- **Veeam agent policies are judged by their computers' backups.** On the backup server, an *Agent Policy* job's own run only sends its settings to the computers, so it said *no successful run for 198 h* while they backed up every night. Each computer's backups are now listed under the policy, like a copy job's sources, and checked on their own; the policy isn't judged by its age. The Windows agent (1.0.56) reads them with Veeam's PowerShell once an hour (PowerShell 7 for Backup & Replication 13), and computers with their own Rollcall agent fill them in when it can't.

- **NetBackup and Data Protector.** The Windows agent now reads Veritas NetBackup's job list (on the primary server) and HPE/OpenText Data Protector's sessions (on the Cell Manager), into the same **Backups** check and tab as Veeam: failures red, partial successes amber, overdue jobs spotted, with the reason under **Why?** and hints for common NetBackup status codes. Neither could be tested on a real install, so they're built from the vendors' documentation; a sample of the output from anyone who uses them would confirm it.

- **Searching is quick with many devices.** With 150 devices, each keystroke in the search box took about a second: every row's 24-hour bars made a new time format for each bar. Now the bars' times are worked out once, each row is only rebuilt when its device changes, and the search waits for a pause in typing. A keystroke now takes a few milliseconds, and redrawing all 150 rows about 65 ms.

- **The Starlink tab's obstruction map says what went wrong** ([#18](https://github.com/shoey79/rollcall/issues/18), thanks to [tomvining](https://github.com/tomvining) for the report). When reading the map failed in an unexpected way, the tab showed the browser's *JSON.parse: unexpected character* instead of a reason. The map's errors now always come back as words (*starlink.com answered HTTP 403 for the dish's obstruction map*, say), a garbled answer from the dish or starlink.com counts as an error rather than a crash, and anything else unexpected goes in the add-on's log with the details. Through a Starlink account, the log also gets what starlink.com answered at each step (status codes and cookie names only, never values), as the status check already did.

## 1.97.2 - 2026-11-23

- **Turning off plain HTTP for agents waits until it's safe** ([#17](https://github.com/shoey79/rollcall/issues/17), thanks to [tomvining](https://github.com/tomvining) for the report). The Overview's *Turn off plain HTTP* reminder went by the address each agent said it reported to, and only held back for agents that said plain HTTP. One that reached Rollcall through a reverse proxy (an `https://` address of its own that forwards to plain HTTP), or hadn't said, counted as ready, and stopped reporting once plain HTTP was off. Rollcall now notes which port each report actually arrives on:
  - The reminder only appears once every agent that reported in the last 2 days did so over Rollcall's own HTTPS.
  - **Manage → Agents** lists agents still on plain HTTP (directly or through a proxy), ones not seen since the update, and ones quiet for over 2 days. Turning plain HTTP off asks first if any active agent isn't on HTTPS.
  - If agents that were reporting stop for half an hour after plain HTTP is turned off, the Overview names them, with a button to turn it back on.

## 1.97.1 - 2026-11-22

### Changed
- **Hints from AI say what a check is about.** A reading's error on its own, like *1.5% (above 1)*, didn't tell the AI what had been measured. The question now says what the check looks at (e.g. *a reading from a Starlink satellite dish: Obstructed, the share of the time something blocked the dish's view of the satellites*), the limit set in Rollcall, and the related check's state, still with names and addresses replaced. Readings in the picker explain themselves the same way.

## 1.97.0 - 2026-11-22

### Security
Fixes for findings in an independent review of 1.95.0. Thanks to the reviewer.
- **Export and import are for Home Assistant admins only.** An export holds the key that signs agent updates and Rollcall's own HTTPS key, and import replaces everything. Before, anyone named in `editors` could use them too. If you've given editors who aren't Home Assistant admins access, and don't trust each of them with those keys, remove any exports they may have taken. (Installs where only admins can make changes, the default, weren't affected.)

- **Network scan ranges are checked for size before being listed.** Entering a very large range, such as a /8, built a list of 16 million addresses before refusing it, which could stall the add-on. It's now refused straight away.

- **A reminder to close plain HTTP once every agent uses HTTPS.** With Rollcall's own HTTPS on and every agent moved over, admins see a reminder on the Overview with a button to turn plain HTTP off. Off stays off across restarts.

- **A test now tries every route as an ordinary user, an editor and an admin**, so a route given the wrong permission in future fails the tests.

### Added
- **Readings as chips.** Any reading from a device's integrations can be its own chip on the row, with its value (e.g. *Latency 31.5 ms*), and optionally a limit that makes it red and alert like any other check: Starlink (latency, drops, download, upload, obstruction, rotation and elevation off where the dish wants to point, and more), Jellyfin, Plex, iLO, UPS, and linked Home Assistant devices' sensors. In **Edit**, tick **Add readings as chips**. For example, `Rotation=reading:starlink.rotation_off>15` alerts when the dish is knocked out of alignment.

- **Hints from ChatGPT or Gemini as well as Claude.** Settings → Error hints → **AI provider** chooses who answers **Ask**, each with its own API key and model, kept like the others (never shown again, only sent to that provider). The same rules apply to all: off by default, on request only, names and addresses replaced, security checks never sent. **Test the saved key and model** checks they work. Existing Claude settings carry on as they are.

### Fixed
- **Settings → Agent port says when Rollcall's own HTTPS is in use.** With HTTPS turned on under **Manage → Agents**, it still said the agent port was using HTTP, with its own-certificate box unticked. It now says agents use Rollcall's own HTTPS (and whether plain HTTP is still on), and the own-certificate settings, renamed **Use your own certificate on the agent port**, are greyed out while it is: one or the other, not both.

- **Veeam Backup & Replication 13: "Why?" says why again.** Veeam 13's PowerShell needs PowerShell 7.6, which the agent (Windows PowerShell 5.1) couldn't load, so a VM that warned only showed *task has finished with 'Warning' state* from the event log. Windows agent 1.0.55 runs the lookup in PowerShell 7 when the module needs it, and also reads each VM's own warning lines, e.g. *Cannot use CBT: there is no change tracking data available… for disk 'disk0.vhdx'*. Common reasons like that one get a 💡 explaining them. Installed agents update themselves if automatic updates are on.

- **Scheduled tasks no longer warn about runs missed while a server was off.** Windows counts those as missed too, so a server started in the morning reported every run it slept through, including Rollcall's own agent task (*Ping Monitor Agent: missed 140 scheduled runs*). Runs missed before the server started now show as *Missed while off* without a warning, and the agent's own task is left out (its reports already show whether it runs). A task that still hasn't run a day after start-up, or hasn't run for over a week because it's always scheduled while the server is off, is still amber.

## 1.96.0 - 2026-11-21

### Added
- **Starlink alignment and obstruction map.** The Starlink tab now shows where the dish faces and how high it points, against where it would like to (a compass and an elevation gauge), and its obstruction map: the sky as the dish sees it, with blocked areas in red and a summary in words, e.g. *mostly to the north-east and east, low, near the horizon*. The map is read when the tab opens, at most every 5 minutes. A dish 20° or more off the direction it wants (or 10° off its elevation) turns the check amber, saying which way to turn or tilt it. Still read only: Rollcall never changes anything on the dish.

## 1.95.0 - 2026-11-21

### Added
- **Manage → Database.** How big Rollcall's database and data folder are, what takes the room (check history, agent readings, syslog messages, with entries, the oldest and how long each is kept), and the free space on Home Assistant's disk. SQLite's integrity check runs daily and on **Check now**: damage goes red with an alert, saying to restore from an export or backup. Free disk below 10% is amber, below 5% red with an alert. **Compact now** (admins only) gives back the space old history leaves behind, after checking there's room. A new **Rollcall** tile on the Overview shows the database's size and health.

- **Hints for errors.** Amber and red checks with a well-known error now show 💡 *What this usually means*, with what to try: domain sign-in and RPC errors, Group Policy, LAPS, time, Windows Update and WSUS codes, certificates, DFS Replication and backups. Built in, so it's free and nothing leaves your network ([#16](https://github.com/shoey79/rollcall/issues/16), thanks to [tomvining](https://github.com/tomvining) for the idea).

- **Hints from Claude (optional, off by default).** An admin can turn on **Ask Claude** under **Settings → Error hints** with their own Anthropic API key, for a few sentences on any amber or red error. Only on request, cached per error, with a daily limit. Only the check and its error are sent, with device, account and domain names and addresses replaced by stand-ins first (**What's sent?** shows it); security events, account lists and password-scan results are never sent ([#16](https://github.com/shoey79/rollcall/issues/16), thanks to [tomvining](https://github.com/tomvining)).

### Changed
- **LAPS on devices away from the domain network.** When a device can't reach a domain controller (LAPS says so, Group Policy and time sync can't either, or Group Policy hasn't applied for days), the LAPS check says *Hasn't been on the domain network since <date>* instead of a bare error code, and stays amber rather than alerting for LAPS alone. A device that's only just started gets the same allowance ([#16](https://github.com/shoey79/rollcall/issues/16), thanks to [tomvining](https://github.com/tomvining) for the report).

## 1.94.2 - 2026-11-21

### Changed
- **Domain security moved to the Domain tab.** On the domain controller holding the PDC emulator role, the privileged groups, KRBTGT password age and accounts to review are now on the **Domain** tab with Group Policy and Time, instead of the Security tab.

- **SNMP: Check now re-reads the port list.** Port names and descriptions are normally re-read every 6 hours; pressing **Check now** in Details now fetches them straight away, so a port you've just described on the switch shows at once.

### Fixed
- **Starlink account: the sign-in expired after a few minutes.** Rollcall now keeps the starlink.com session alive the way an open browser tab does: at each check it visits the account pages, keeps the cookies starlink.com renews there and drops the ones it deletes (including the browser's short-lived access cookie, which spoiled requests once it had expired). If the sign-in does lapse, the add-on's log now says what starlink.com answered at each step, with cookie names but never their values ([#15](https://github.com/shoey79/rollcall/issues/15), thanks to [tomvining](https://github.com/tomvining) for the report).

## 1.94.1 - 2026-11-20

### Fixed
- **Starlink: the Obstructed tile and pings dropped were missing when they were 0.** The dish leaves zeros out of its status, and Rollcall took that as "not reported"; a clear sky now shows *0.0% of the time*.

## 1.94.0 - 2026-11-20

### Added
- **Starlink.** Tick **Starlink dish** to watch a Starlink dish: online or not, outages and their reason, obstructions, latency, pings dropped, throughput, the dish's own alerts (motors, mast, heat, Ethernet), updates and its last restart, in a new **Starlink** tab and on the device's Overview. It's read from the dish itself on the local network (192.168.100.1:9200, no sign-in; the address can be changed), or, for a dish at another site, through the Starlink account with the starlink.com sign-in pasted under **Edit** (only ever sent to starlink.com, never shown again). An outage, a heat shutdown or the service disabled is red with an alert; the dish's warnings, heavy obstruction and an expired sign-in are amber without one. Rollcall only reads: it can't restart or stow the dish. The documentation covers reaching the dish in bypass mode, including when one of your networks is also 192.168.100.0/24.

## 1.93.1 - 2026-11-20

### Fixed
- **HPE iLO 3 health stopped working after 1.92.1 with "TLS handshake failed (tlsv1 alert internal error)"** ([#14](https://github.com/shoey79/rollcall/issues/14), thanks to [tomvining](https://github.com/tomvining) for the report). The newer base image's OpenSSL (3.5) adds a post-quantum key to the first message of a TLS 1.3 connection, taking it from about 500 bytes to over 1,600, and iLO 3 refuses it. Rollcall now talks to iLOs with TLS 1.2 at most (iLO 3 and iLO 4 don't do TLS 1.3 anyway), so the first message is back to its old size. HTTPS service checks whose handshake fails now try once more the same way, for other old management cards such as Dell iDRAC 6.

## 1.93.0 - 2026-11-20

### Added
- **HTTPS for agents, with Rollcall's own certificate.** Under **Agents → HTTPS**, **Turn on HTTPS** (admins): Rollcall makes its own key and certificate, listens on port 8101, and agents move across at their next report, with nothing to buy or install. Agents trust exactly Rollcall's key ("pinning"), so nothing else can stand in for it: anything else on that port is refused before the agent sends anything, its token included. The port and key are handed to agents signed with the update key, so even that can't be changed on the way; agents downloaded with HTTPS on have them built in. Plain HTTP on 8100 stays on until you turn it off, and the dashboard lists agents still using it first. Agents reaching Rollcall through a reverse proxy with its own certificate (e.g. Let's Encrypt on a firewall) carry on as they are. New installs start with it on; existing ones are offered it on the dashboard. Routers get the certificate itself and trust only that (needs uclient-fetch's TLS support or curl; otherwise they stay on HTTP).

- **Messages to users' screens.** Admins can send a short plain-text message to the agent devices they include (**Manage → Messages**), to every included device, a tab or one device, for 1 hour to 3 days. It's shown under the fixed heading **Message from the Rollcall Administrator**: on Windows as a message box in every signed-in session (console and Remote Desktop), on Linux to terminals and SSH sessions. Each device shows it once (later, if nobody is signed in); **Sent** shows where it was shown and to how many sessions, and **Withdraw** stops it. Off by default (`messages`, admins only), and every message is signed with Rollcall's own key, so nothing on the network can put words on anyone's screen.

- **Several Home Assistant devices on one Rollcall device.** For integrations that split one thing into several devices: link each of them in **Edit**, and Details shows each one's entities under its own heading, with tiles and alerts drawn from all of them.

- **myenergi** (HACS integration): link a Zappi with the hub and any Harvi for tiles for the charger's status, plug, mode, charging power, energy this session and today, lock, the grid now and today, what the home is using, and the supply's voltage and frequency. A Zappi fault is red and alerts; a firmware update, or the supply outside the UK's limits (216-253 V, 49.5-50.5 Hz), is amber. Generation is shown as myenergi measures it, never alerted (a generation clamp can also see a home battery). If Home Assistant loses touch, Rollcall says it may be myenergi's cloud.

### Agents
- **Windows agent 1.0.54, Linux agent 1.0.22:** Rollcall's own HTTPS with key pinning, and messages to users' screens. **Router agent 1.0.3:** Rollcall's own HTTPS (trusting only its certificate), and it now says which address each report went to. Windows and Linux agents update themselves if automatic updates are on; the router agent doesn't: download it again and run `--install`.

## 1.92.1 - 2026-11-19

### Security
- **Agent updates are now signed with a key only Rollcall has.** Before, an update was signed with the agent's own token, and the token goes with every report. Over plain HTTP, someone able to read and change the traffic between an agent and Home Assistant could have captured it, offered an agent a "newer version" and signed it, and the agent would have run it as SYSTEM or root. Now the add-on makes its own RSA key the first time it starts (it never leaves the add-on), each agent script carries the public half, and agents only install updates signed with it. Found by an outside security review.

- **The addresses agents report to are signed the same way**, so a changed reply can't send an agent somewhere else. An agent that gets addresses without a good signature keeps the ones it has.

- **Agents already installed move across once, the old way**: update them while they report over your own network or a VPN (agents reporting over the internet through a reverse proxy with a real certificate, such as Let's Encrypt, are already protected). A failed check never stops an agent reporting, and agents still refuse older versions.

- **Dashboard editing fails closed.** If Rollcall couldn't read Home Assistant's user list and `editors` was empty, anyone who could open the panel could make changes, including approving agents; the panel is open to every Home Assistant user. Now nobody can until the list can be read, apart from names in `editors`, and the dashboard shows **View only for now** with the reason.

- **The add-on is built on Home Assistant's Alpine 3.24 base image** (from 3.20, which no longer gets security updates).

- **The export now includes the key that signs agent updates**, so a restored install keeps updating its agents. Keep exports as safe as a password.

- Docs: turn the syslog port off if you don't use it, and allow TCP 8100 and UDP 514 at your firewall only from the devices that use them.

### Agents
- **Windows agent 1.0.53 and Linux agent 1.0.21:** check Rollcall's signature on updates and addresses. Installed agents get them through the normal update (automatic, or **Update** next to an agent); the router agent doesn't self-update and isn't affected.

## 1.92.0 - 2026-11-19

### Added
- **Resources check: memory and CPU on every agent** (Windows, Linux and the OpenWrt router agent). Memory is amber at 90% used and red, with an alert, at 95% (two reports in a row). CPU is amber when it's 90% or more in each of the last 3 reports, about 15 minutes, so one spike doesn't count; it's never red. Routers are also amber when the 15-minute load is above their number of CPU cores. Each device can have its own limits, or the check turned off, under **Change** in Details (System), and the defaults are in Settings (`agent_memory_warn`, `agent_memory_crit`, `agent_cpu_warn`, `agent_cpu_reports`). Memory isn't checked on SQL Server and Exchange servers, which keep most of the memory for themselves, unless the device has its own limits.

- **Searching from the Overview** opens a temporary **Search** tab with every matching device; clear the search, or × on the tab, to go back. The search box now shows on the Overview too.

- **Microsoft Defender's last quick and full scans** in Details (Windows agent 1.0.52).

- **Icons in the Manage menu.**

### Changed
- **The device form is tidier.** The explanations next to the boxes are now an **i** that shows them on hover or tap. **Other addresses** comes straight after the address, then **Upstream device** and **Group** side by side, then the icon, make and model. Each section has a heading and a line above it. **Home Assistant** is one section with two tick boxes, **Link a Home Assistant device** and **Add Home Assistant sensors as checks**, that open their searches when ticked. The **Custom checks** help is an **i** too, reworded with an example of each kind.

- **Details is easier to scan:** a heavier line between sections than between rows in a table, and bolder section headings. **Group Policy** and **Time** have moved from Roles to a new **Domain** tab. On the Agent tab, **Agent run** comes before **Ignored on this server**. The boxes in Details (e.g. the password scan settings) match the rest of the dashboard in dark mode.

- **Agent files** now says it in one line: who changed the folder's permissions and when the agent reset them, e.g. *changed by CONTOSO\admin; the agent reset them at 14:32 on 19 Nov*. The full list is under **What the agent found**.

### Fixed
- **A device that's off no longer shows people signed in.** While it's down, off schedule or its agent has stopped reporting, Details says nobody is signed in (or not known), and the **Signed-in user** line under the name says nobody, instead of showing who was signed in at its last report.

- **"Up for 2 days (since —)"** when an agent doesn't send its start time: the time is worked out from the uptime.

### Agents
- **Windows agent 1.0.52:** reports Defender's last quick and full scan times. Installed agents update themselves if automatic updates are on.

- **OpenWrt router agent 1.0.2:** reports its number of CPU cores, for the load check. The router agent doesn't update itself: download it again from **Manage → Agents** and run `--install` on the router.

## 1.91.1 - 2026-11-19

### Fixed
- **OpenWrt router agent 1.0.1: a small router could stop responding after a while and need a power cycle** ([#12](https://github.com/shoey79/rollcall/issues/12), thanks to [tomvining](https://github.com/tomvining) for the report). Three things could build up on routers with little memory and flash (e.g. 128 MB RAM and 16 MB flash):
  - it saved a marker to flash every 5 minutes, which wears the flash and can stall a small router while it writes; it's now kept in memory (`/tmp`), so nothing is written to flash after joining, and the old file is removed;
  - its log in `/tmp` (which is memory) grew without limit; it's now trimmed to the latest 16 KB once it passes 32 KB;
  - if a run hung (e.g. `ubus` not answering), cron started another every 5 minutes on top of it; now only one runs at a time, a stuck run is stopped after 10 minutes, and each `ubus` call gives up after 10 seconds.

  The router agent doesn't update itself: download `rollcall-agent.sh` again from **Manage → Agents** and run `sh /tmp/rollcall-agent.sh --install` on the router (it keeps its token).

## 1.91.0 - 2026-11-19

### Added
- **Upstream devices in bulk.** In a router's, switch's or VPN firewall's **Edit**, **Devices behind it** lists your other devices with tick boxes: tick the ones reached through it and they all get it as their upstream device in one save; untick to clear. A device already behind something else says so (ticking moves it), devices it's behind aren't offered (no loops), and the list can be filtered. The Upstream device setting on each device stays.

### Changed
- **Windows agent 1.0.51: its scheduled tasks stop a run after 30 minutes.** They were created with Windows' default of 72 hours, and Windows doesn't start a task again while it's still running, so one stuck run stopped a device reporting for up to 3 days. Each run checks its tasks and sets this if it's missing, so agents already installed fix themselves; no reinstall needed. The agent's own clearing of a stuck run (1.0.49) stays, for runs started any other way.

- **Details no longer says "Up for 2 h" about a device that's been off since yesterday.** That came from the agent's last report. Now, while a device is down it says **Down since** (or **Unreachable since**, **Off since** off schedule), with when it last reported; when it answers but its agent has stopped reporting, **No report since**; and while it's up, the uptime keeps counting between reports.

## 1.90.1 - 2026-11-19

### Fixed
- **Plex (token) check: "connection failed (ClientOSError)"** when Plex's *Secure connections* setting is *Required*, as Plex then drops plain HTTP. The check now tries HTTPS on the same port and keeps using it, as Rollcall's web checks already do.

- **Jellyfin and Plex: changing the address asked for the key again** even when it was the same server, e.g. switching to `https://`, changing the port, or using its name instead of its IP address, and the key was cleared without saying so. A key is kept while the address is on the same machine (names are looked up to check); only an address on a different machine needs the key entering again, and the form now says so when you save, instead of the check complaining afterwards.

- **Plex token hint:** the token is at the end of the **address** of the *View XML* tab, not in the XML itself; the hint (and DOCS) now say so, and also where to find it on the Plex server (`PlexOnlineToken` in Plex's `Preferences.xml`, or the Windows registry).

## 1.90.0 - 2026-11-19

### Added
- **Jellyfin tab in Details**, for any device with the Jellyfin check, with or without an agent (before, Jellyfin only showed on the Overview of a device without one). It shows what's playing: who, on which app and device, what, how far through and whether it's paused, and whether it's played directly or transcoded, and if so to what and why (e.g. *video codec not supported*). Also the server's version and health, users active in the last 15 minutes, plugins that aren't active, how many movies, series, episodes, albums, songs and books the library has, and failed scheduled tasks.

- **Plex tab and check** (preset **Plex (token)**, `plex-api`), the same as Jellyfin's: what's playing and by whom (app and device, remote or at home, progress, paused), and whether it's played directly, direct streamed or transcoded, and what's being converted. Also the server's version, an update waiting (amber, no alert), what Plex is busy with (e.g. a library scan) and each library's size. Enter a Plex token under Edit; it's only ever sent to that Plex server.

- **Jellyfin: why a restart is pending.** Jellyfin asks for a restart when a plugin is waiting to update, failed to load or isn't supported by its version, and a server restart doesn't clear that. The check now names it, e.g. *restart pending (LDAP Authentication: failed to load)*.

## 1.89.0 - 2026-11-19

### Added
- **Veeam: why a job warned or failed** (Windows agent 1.0.50). In Details → Backups, **Why?** on a job that warned or failed shows what went wrong in its latest run: each VM or item with its result and Veeam's reason (e.g. changed block tracking disabled, transaction logs not truncated), and the run's warning and error lines. On the backup server it comes from Veeam's own record of the run (its PowerShell module); otherwise, and for Veeam Agent jobs, from the warnings and errors in the Veeam event log during the run. Each run is looked up once.

### Fixed
- **Jellyfin check: "not Jellyfin? /System/Info didn't answer with JSON" now and then**, which made it miss checks and show a low uptime. It took a single read of Jellyfin's answer, which only gives what has arrived so far, so an answer that came in more than one piece was read half. It now reads the whole answer.

## 1.88.1 - 2026-11-19

### Fixed
- **Windows agent 1.0.49: a stuck run could stop a device reporting for days.** To keep to one run at a time, the agent holds a lock while it runs. If a run hung (a check that never answered), it kept the lock, and Windows lets a scheduled task run for 72 hours, so every later run logged "Another run is still going; skipped this one" and nothing was reported. Uninstalling and installing again didn't help, as that left the stuck run going. Now:
  - a run that finds the lock held by an agent run going for over 20 minutes stops it and carries on, and says in the log and in the device's Details which step it was stuck on (e.g. `hyper-v`), to help find the cause;
  - uninstalling stops any agent run still going, and installing clears a stuck one;
  - running the script by hand meanwhile no longer fails with "Access to the path 'Global\RollcallAgentRun' is denied": the lock was made by the scheduled task, which runs as SYSTEM, so only SYSTEM could open it. Any signed-in user can now wait on it.

## 1.88.0 - 2026-11-19

### Added
- **Upstream devices** ([#13](https://github.com/shoey79/rollcall/issues/13), thanks to [tomvining](https://github.com/tomvining) for the request). Give a device the router, switch or VPN it's reached through (Edit, **Upstream device**). While that's down, the devices behind it show as **Unreachable** instead of Down and don't alert on their own: one alert for the upstream device lists what may also be affected. A device that goes red before its upstream device has been checked waits (up to 3 minutes) while that's checked straight away, so the order checks happen in doesn't matter. Works through several levels, and loops are refused.

- **Jellyfin health (API key)** (`jellyfin-api`), read by the add-on: red when Jellyfin stops answering or is unhealthy; amber, without an alert, for a pending restart, an update, a failed scheduled task (e.g. a library scan) or a degraded server; and the version and number of active streams. The key is never shown again and only ever sent to that Jellyfin server.

- **Named IP ranges** (Settings, Display, `ip_ranges`), e.g. `Servers=10.0.1.0/24` or `IoT=192.168.20.10-200`: the range's name shows under each device's address, in Details and as the sensor's `ip_range` attribute.

### Changed
- **"Device" instead of "computer"** throughout the dashboard, settings, alerts, emails, docs and README, as Rollcall watches far more than computers. Windows' own terms keep the word (computer accounts, Group Policy's *Computer Configuration*), and setting names, entity IDs and saved tabs are unchanged, so nothing needs redoing. The Overview group "Computers and servers" is now "Servers and PCs"; tabs that filter on the old name still work.

- **Automatic (Delayed Start) services** (Windows agent 1.0.48): Windows starts these a couple of minutes after it starts, so they no longer show as stopped in a report sent straight after a restart. They count once the device has been up 5 minutes, the Services check says which are still starting, and Details marks them *delayed start*.

- **Sizes under 1 GB in MB** ([#12](https://github.com/shoey79/rollcall/issues/12), thanks to [tomvining](https://github.com/tomvining)): a router's memory showed as "of 0 GB" and its flash as "0.001 GB free of 0.002 GB"; they now read e.g. "121 MB" and "9 MB free of 12 MB". Routers' small disks also get a Home Assistant disk sensor now.

- **Windows agent 1.0.47: the start-up run waits for the network.** Run a minute after Windows starts, it now waits up to 3 minutes for Rollcall to be reachable, so a restart is still reported straight away on devices whose network takes longer to come up.

### Fixed
- **Settings: the boxes in each row line up** even when one side's help text runs to more lines.

- **Device list: rows stay compact and the buttons stay visible.** A device with many checks showed every check as a chip, making its row very tall; now any check that isn't OK is always shown, and green ones up to six chips in all, with the rest in a "+N more ✓" chip that lists them. If the table is ever wider than the page (long names, browser zoom), the Check now / Details / Pause / Edit buttons move onto two rows instead of running off the edge.

## 1.87.0 - 2026-11-17

### Added
- **OpenWrt agent** for routers and other small Linux that can't run Python: one shell script (`rollcall-agent.sh`, from **Manage → Agents**) that uses only what OpenWrt has built in, so there's nothing to install. Every 5 minutes it reports uptime, CPU, memory and load, storage, each interface's addresses and traffic, OpenWrt's services, and failed SSH (dropbear) and LuCI sign-ins. It's kept through firmware upgrades ([#12](https://github.com/shoey79/rollcall/issues/12), thanks to [tomvining](https://github.com/tomvining) for the request).

- **Internet (WAN) check** for routers: red when an internet connection that's set to start is down, with OpenWrt's reason (e.g. `AUTH_FAILED`); amber when only an IPv6 one is down, as many ISPs don't provide IPv6. Details shows each connection's protocol, address, gateway, DNS servers and how long it's been up. A connection can be ignored by name.

### Changed
- **Agents window: Windows, Linux and OpenWrt are now tabs**, each showing just that agent's download and instructions, with how many computers use it. It remembers the last one you picked.

### Tests
- **GitHub's tests now run the OpenWrt agent inside a real OpenWrt image**, checking its report, that it can join and report with OpenWrt's own tools, and that OpenWrt's `jsonfilter` reads its data as expected.

## 1.86.0 - 2026-11-16

### Added
- **Time check** on domain-joined Windows computers (Windows agent 1.0.46). The agent measures the clock against the domain with `w32tm /stripchart`: members against the domain controller they use, other DCs against the PDC emulator. **Amber** at 60 s out or when Windows Time isn't syncing from anything, **red** at 240 s (Kerberos sign-ins fail at 5 minutes); both are settings (`agent_time_warn_seconds`, `agent_time_crit_seconds`). The PDC emulator is checked for a real time source instead. If the DC can't be reached it says so rather than alerting. On the **Roles** tab.

- **Rollcall's log in the dashboard:** **Manage → Log** shows the add-on's own log (the same as Settings → Apps → Rollcall → Log), with warnings-and-errors and errors-only views, search, follow and download. Passwords, tokens and keys are masked.

### Changed
- **DFS Replication flags any DFS-R error**, not only the ones it had a rule for: e.g. 6404, a replicated folder's local path invalid or unreachable. Errors in the last 24 hours turn the check amber until the folder is back to normal or the error stops recurring, listed with how often they happened; warnings are listed without alerting. An error can be ignored by its ID (Windows agent 1.0.46).

- **The agent summary chip says what it counts:** "Windows ✓ all 14 OK" when everything's fine, and "Windows: 14 of 16 OK" next to the chips for the two that need attention (was "Windows ✓ 14 checks" and "Windows: 14 OK").

## 1.85.3 - 2026-11-16

### Fixed
- **The dashboard held Rollcall up for several seconds at every refresh** with many devices and checks, so agents, Home Assistant and other requests had to wait (shown by 1.85.2's new "Rollcall is held up" log lines). Each device's 24-hour uptime and history strip are now worked out in one pass over its results, instead of once per half-hour segment, and kept for 30 seconds. They're the same figures as before; on a test with 800 devices and checks, a refresh went from about 5 s to 0.02 s.

## 1.85.2 - 2026-11-16

### Fixed
- **"Cannot write to closing transport" tracebacks in the log.** They appeared when an agent gave up and closed the connection before Rollcall answered. They're now one line, at most once a minute: "A client closed the connection before Rollcall answered". The Windows agent (1.0.45) also no longer asks permission before sending a report (`Expect: 100-continue`), which saves a round trip and avoids that half-way point.

### Added
- **A note in the log when Rollcall is held up.** If something keeps the add-on busy for over 5 seconds, so agents and the dashboard have to wait, the log says where it's stuck, then how long it lasted once it's answering again. That shows what to fix if agents start giving up.

## 1.85.1 - 2026-11-16

### Fixed
- **Windows 11 computers showed Windows Server 2025's vulnerabilities.** Desktop Windows and Windows Server can share a build number (Windows 11 24H2 and Server 2025 are both 26100; Windows 10 1809 and Server 2019 are both 17763) but are updated separately, with different revisions. Rollcall mixed Microsoft's data for the two, so an up-to-date Windows 11 computer was listed as missing every Server 2025 fix, mostly in red because many of them are known to be exploited. Each computer is now compared with its own kind of Windows. Microsoft's data is downloaded again once after updating, and the check shows "Waiting for Microsoft's update data" until then ([#10](https://github.com/shoey79/rollcall/issues/10), thanks to [tomvining](https://github.com/tomvining) for the report).

### Changed
- The **Software** tab says more plainly that vulnerabilities known to be exploited are listed whatever their score, even below `vuln_min_score`, and turn the check red.

## 1.85.0 - 2026-11-16

### Added
- **DFS Replication check** on servers with the DFS Replication role (Windows agent 1.0.44). It reads DFS-R's state for every replicated folder (SYSVOL is still checked separately on domain controllers) and its events over the last 7 days.
  - **Amber** while DFS-R recovers its database after an unclean shutdown (event 2212), often a long scan of the volume when files can be unavailable although the server looks fine; while a folder is in initial sync or auto recovery; or when a partner has been unreachable for over an hour.
  - **Red** when replication has stopped: after an unclean shutdown (2213, needs resuming), offline too long (4012), the database couldn't be recovered (2104), a folder is in error, or the service isn't running.
  - On the **Roles** tab, with each folder's state and the recent DFS-R events. A folder, or the whole check, can be ignored.

## 1.84.0 - 2026-11-16

### Added
- **Vulnerability alerts.** Computers with an agent get a **Vulnerabilities** check: known vulnerabilities (CVEs) that an update fixes, from public data downloaded once a day ([#10](https://github.com/shoey79/rollcall/issues/10), thanks to [tomvining](https://github.com/tomvining) for the request).
  - **Windows:** each computer's build is compared with Microsoft's security update data for the last 12 months, which lists the build that fixes each CVE. Works with every Windows agent version.
  - **Linux:** Debian, Ubuntu, AlmaLinux and Rocky Linux packages are checked against OSV.dev's data. Needs Linux agent 1.0.20.
  - Amber for a vulnerability scoring `vuln_min_score` (9) or more; red, and notified, for one on CISA's Known Exploited Vulnerabilities list or that Microsoft says is being exploited, whatever its score.
  - The **Software** tab lists each one with its score, what it's in and the version that fixes it, and marks vulnerable packages; **Find software** marks them too. **Acknowledge** keeps it green until a new vulnerability appears.
  - New options: `vuln_checks`, `vuln_min_score`, and `vuln_linux_source`: `local` (download each distro's data and match it in the add-on, so nothing about your computers is sent anywhere), `online` (send OSV.dev one combined list of package names and versions) or `off`.

- **HPE iLO 3 and iLO 4 health.** The new **HPE iLO health** preset (`hpilo`) logs in to the iLO with a read-only user and reads each drive, fans, temperatures and power supplies every 5 minutes. A failed drive, fan or power supply goes red; a drive predicting failure or rebuilding, a degraded logical drive or a temperature over its caution limit goes amber. An **iLO** tab in Details shows it all, with **Acknowledge** and **Ignore** as for SNMP ([#11](https://github.com/shoey79/rollcall/issues/11), thanks to [tomvining](https://github.com/tomvining) for the request).

### Changed
- Linux agent 1.0.20 also sends the distro's ID and release, and each package's source package, for the vulnerability check. Package lists are sent again once after the update.

## 1.83.0 - 2026-11-16

### Added
- **Ignore an SNMP problem on one device.** **Ignore** next to a problem in a device's SNMP **Checks** stops it ever alerting on that device, e.g. **Server: powered off** on the iDRAC of a server that's only on some of the time. Unlike **Acknowledge**, it stays ignored when the problem clears and comes back. Ignored problems stay listed, greyed out, with **Stop ignoring**; other devices and other problems still alert.

## 1.82.2 - 2026-11-16

### Fixed
- **Acknowledging, filtering and other changes are quick again when Home Assistant is slow.** Each change waited while every sensor for that computer was sent to Home Assistant one at a time, so with Home Assistant busy (e.g. its host patching) an acknowledgement could take many seconds, and several in a row piled up. Sensors are now sent in the background, a few at a time, and several changes to the same computer in quick succession are sent once. Agent reports and the minute-by-minute refresh don't wait for Home Assistant either, so checks carry on on time.

- A Home Assistant update that times out now says "Home Assistant didn't answer in time" in the log, instead of ending in a blank.

## 1.82.1 - 2026-11-16

### Changed
- **Dismiss** and **Dismiss all** now remove acknowledged items from the Overview completely, instead of leaving a "dismissed from this list" line. They stay acknowledged, and alert again if the problem comes back or gets worse ([#8](https://github.com/shoey79/rollcall/issues/8)).

## 1.82.0 - 2026-11-16

### Added
- **Filter expected failed logons.** **Filter…** next to a line in **Failed logons** (Security tab) stops failed logons that happen every time, such as a Remote Desktop Gateway signing in to itself as the server's name, from counting as an attack. Match by account, where it came from and Windows' reason, with `*` wildcards, on this server or all servers. Filtered ones stay listed, greyed out, and don't turn Security red; others still do. They're managed with the event filters under **Security filters**.

- **Dismiss acknowledged items** from the Overview's acknowledged list, one at a time or **Dismiss all**. They stay acknowledged but stop taking up room; when everything's dismissed the list is one line with **Show**. A dismissed item comes back if it alerts and is acknowledged again ([#8](https://github.com/shoey79/rollcall/issues/8), thanks to [tomvining](https://github.com/tomvining) for the request).

- **Merge two entries for the same computer.** When a computer has an entry without the agent (e.g. one added for ping) and another one that has it, the first one's details say so and offer **Merge into this entry**: the agent, its checks, settings and graphs move onto it and the other entry is removed. It keeps its name, history and Home Assistant sensors, and nothing re-alerts ([#9](https://github.com/shoey79/rollcall/issues/9), thanks to [tomvining](https://github.com/tomvining) for the report).

### Fixed
- After the add-on restarted, agent checks that were red (e.g. a stopped service) came back amber, then turned red again at the next report and alerted a second time. They now stay red. A problem seen in only one report before the restart still waits for the next one, as before. The first restart after updating still behaves the old way, once.

### Changed
- On a phone, the security filter forms fit the screen.

## 1.81.0 - 2026-11-15

### Added
- **Choose what's emailed.** The Email alerts settings now have tick boxes:
  - **What to email:** red alerts, when things come back, amber warnings and events as they happen (instead of in the daily summary), and the daily summary.
  - **Email about:** devices not responding, service checks, SNMP and syslog, agent checks and log events, backups, security and updates. Unticked ones aren't emailed or put in the daily summary; phone notifications are unchanged.
  - The test email says what you'll get with the ticks as they are.

### Fixed
- A computer coming back online after a pause was emailed as a red alert instead of as back up.

## 1.80.0 - 2026-11-15

### Added
- **Email alerts.** Red alerts are emailed as they happen (several within a minute come as one email), with an optional email when things come back, and a daily summary of everything that's amber or red. One list of addresses gets them all. Set up under **Manage → Settings → Email alerts**, with a **Send a test email** button.
  - Sends through an internal relay (e.g. an Exchange receive connector), any SMTP server that needs signing in (STARTTLS or SSL), or Microsoft 365 through Microsoft Graph with an app registration. The docs walk through each.
  - Passwords and the client secret are never shown again once saved, and are left out of exports.

## 1.79.0 - 2026-11-15

### Added
- **Acknowledge alerts from the Overview.** Most alerts now have an **Acknowledge** button there, so you don't have to open each device; the same button is on each amber or red check in a device's details.
  - Things that happened (events, security alerts, passwords found, agent file changes) are acknowledged up to now; anything new turns amber again.
  - Things that are still the case (a pending reboot, a stopped app pool, a backup that hasn't run, SNMP warnings) count as OK while they stay as they are or better, and alert again if they get worse, or clear and come back.
  - Not for Defender: a threat is cleared on the computer itself, then the next report clears the alert.
  - **N acknowledged**, under the alerts, lists what's acknowledged, by whom and when, each with **Undo**.

- **Acknowledge additions to Domain Admins** and the other privileged groups, instead of waiting 24 hours for the amber to clear. Anyone added after that turns it amber again.

## 1.78.0 - 2026-11-15

### Added
- **Acknowledge SNMP problems.** Any problem in a device's SNMP **Checks** can now be acknowledged, not just a restart: e.g. a server that's meant to be powered off, or a known non-critical fault. It's greyed out and stops counting, so the device can go green. It shows and alerts again if it gets worse (amber to red), or clears and later comes back. **Undo** takes it back.

## 1.77.0 - 2026-11-15

### Fixed
- **SNMP devices without a network interface table**, such as a Dell iDRAC6, failed with "the device didn't list its interfaces". They're now monitored without a Ports list.

### Added
- **Dell iDRAC server health** over SNMP, detected automatically. The server's overall health shows under **System**: non-critical is amber, critical or non-recoverable is red. iDRAC7 and later also give storage health and the power state (powered off is amber). An iDRAC6 gives overall health only.

## 1.76.0 - 2026-11-15

### Added
- **Sophos RED status.** The firewall always reports a RED's interface (`reds1`, ...) as up, even with the RED unplugged, so the Ports list couldn't tell. Rollcall now reads how much each RED interface has received. A connected RED sends a keepalive every 15 seconds, so one that has received nothing since the previous check shows **Disconnected**. Tick **Alert** on it to be told when it drops and when it's back.

## 1.75.0 - 2026-11-15

### Added
- **Graphs over time for agent computers** ([#7](https://github.com/shoey79/rollcall/issues/7), thanks to [tomvining](https://github.com/tomvining) for the request). Rollcall now keeps the disk space, network traffic, CPU and memory from each agent report. **Graph** in a computer's details shows them over 24 hours, 7 days, 30 days, 90 days or a year, with the figures on hover.
  - **Disks** (Storage tab): used space against the disk's size, how fast it's growing, and roughly when it'll be full at that rate.
  - **Network adapters** (Network tab): received and sent traffic, as averages or peaks, with how much of the link it uses.
  - **CPU and memory** (Overview tab, next to CPU).
  - Kept for a year by default: every report for two days, then hourly, then daily figures, a few MB per computer. New option `metrics_days` (7–1825) in Settings.
  - No agent update needed. History builds up from this update onwards.

## 1.74.1 - 2026-11-15

### Fixed
- **Veeam agent backup jobs weren't listed** (Windows agent 1.0.43). Jobs that back up computers through Veeam Agent and are managed by the backup server write their result to the backup server's event log differently: without quotes round the job name (*Agent Backup job Laptops finished with Success*). Rollcall skipped those lines, so these jobs never appeared, and didn't alert when they failed or stopped running. They now show in the Backups tab with their last result, when they finished, last success, and the usual failed and overdue alerts.

### Added
- **Veeam Agent results on the computer itself.** A computer backed up by Veeam Agent for Microsoft Windows now gets its own Backups tab, read from its *Veeam Agent* event log. It works for standalone agents and for ones managed by a backup server, through an agent backup job or a **backup policy**.
  - A backup policy doesn't record anything in the backup server's log, so this is how to see those results.
  - A failure Veeam Agent will retry is amber; one it won't is red. A computer whose backups stop running goes amber once it's overdue.

## 1.74.0 - 2026-11-15

### Added
- **Start-up time for computers that are only on now and then.** A computer set to **Whenever it's switched on** now gets a start-up allowance each time it comes on, as timed schedules do (**Allow … minutes**, 15 by default). Until it ends, failed services and agent checks show as *starting up* instead of red, and nothing alerts. Anything still failing after that alerts straight away.
  - Timed schedules now hold back service and agent alerts during their allowance too. Before, the allowance only covered the computer replying to ping.
  - Restarting the add-on while such a computer is on doesn't start a new allowance or repeat its alerts.

- **VPN status for Sophos firewalls** (SFOS: XG and XGS). With SNMP ticked, the SNMP details list each IPsec connection with its type and status.
  - A connection switched on in the firewall goes red if it's down, and amber if it's only partly up. Connections switched off in the firewall are just shown.
  - Untick **Alert** for one that's only up when needed.
  - A second connection dropping while the firewall is already red gets its own alert, and you hear when each comes back.
  - Sophos UTM isn't covered: it's end of life.

- **Agents choose the inside or outside address by network.** Agents tried the address that worked last first, so one failed attempt at the inside address could leave them on the outside one for good.
  - New under Agents: **Internal networks** (e.g. `10.0.1.0/24`). Home Assistant's own networks are offered as a start.
  - With these set, each agent chooses afresh at every report, going by its own IPv4 addresses. On an internal network it tries the inside address first; anywhere else, the outside one. The other is the fallback, and it goes back to its usual address at the next report.
  - Needs Windows agent 1.0.42 or Linux agent 1.0.19. Agents that update automatically get it at their next report.
  - The **Approved** list now shows whether each agent last reported through the **internal** or **external** address. A ⚠ marks one that doesn't match its own network.

- **Ombi** service preset (Media): checks its web page on port 5000.

### Changed
- **Manage > Add computer** is now **Add device**, since it's used for switches, printers, cameras and the like too.

## 1.73.0 - 2026-11-14

### Added
- **The agent installer (.msi) says when it's finished.** Installing it by double-clicking now ends on a **Rollcall agent installed** screen. It says the agent is running, that the computer will appear in Rollcall within a minute or two, and that a new computer needs approving under Manage > Agents.
  - If the install fails, a screen says nothing was changed and how to get an install log.
  - Silent installs (`/qn`, e.g. MECM or Intune) show no screens, as before.
  - Download the installer again from Agents to get the new version.

- Tests: GitHub builds a test installer and installs it on Windows both silently and interactively, checking the right screens appear.

## 1.72.3 - 2026-11-14

### Fixed
- **Agent folder permissions weren't fully put back** (Windows agent 1.0.41). When someone opens the folder in Explorer and clicks **Continue**, Windows adds their account to the folder itself, and that access is passed down to the files inside. The agent's repair only reset the files and re-granted SYSTEM and Administrators, so that account kept access, and the check stayed amber as each run found it again.
  - The agent now replaces the folder's permissions whole, in one step (owner Administrators, SYSTEM and Administrators only), then resets everything inside to inherit just that.
  - The Windows test now opens the folder the way Explorer does, and checks the access is gone and stays gone.

## 1.72.2 - 2026-11-14

### Added
- **Acknowledge for the Agent files check.** When an agent has put its folder's permissions back, press **Acknowledge** on the check, or in the Security tab's new *Agent files* section, to turn it green straight away instead of waiting 24 hours. A later change turns it amber again; **Undo** brings it back.

## 1.72.1 - 2026-11-14

### Changed
- **Rollcall opens much faster when you come back to it.** Home Assistant rebuilds the panel every time you return to it.
  - The browser now keeps its copy of the dashboard page and only checks it's still current, instead of downloading it again each time. An add-on update still shows straight away.
  - The dashboard draws the last status it had in that browser tab at once, then refreshes it a moment later. That copy is kept only for the tab (cleared when it closes) and only if it's less than 30 minutes old.
  - In testing, coming back took 0.15 seconds instead of over a second.

## 1.72.0 - 2026-11-14

### Added
- **Agents keep their own files locked down** (Windows agent 1.0.40, Linux agent 1.0.18). Each run, the agent checks that its folder and files still belong only to SYSTEM and Administrators (root on Linux) and aren't open to anyone else, and puts back any change, e.g. after someone opened the folder up to read the log.
  - A new **Agent files** check shows what was found and put back. It's amber for 24 hours, and visible to admins and editors only.
  - The first check after updating only tidies up, without the amber, since hand-installed agents on Windows 10/11 are owned by whoever installed them.
  - It runs after the report is sent, so it can never stop one.

- Tests: on GitHub's Windows machines, opening the folder up is put back and reported.

## 1.71.1 - 2026-11-13

### Fixed
- **The Manage button moved to the left on some tabs**, mostly Overview, and on phones its menu could open off the screen. It now stays at the right on every tab, and the menu opens towards whichever side has room.

## 1.71.0 - 2026-11-13

### Changed
- **Tidier service list in the Add/Edit form.**
  - Short names such as *SNMP*, *Syslog*, *Certificate expiry*, *Remote Desktop* and *VoIP / SIP*; the longer explanation now shows when you hover over one, and the search box still finds it.
  - The line under each name reads plainly, e.g. *SNMP polling*, *certificate on 443* or *HTTPS 443 /owa*.

### Added
- **More services to tick:**
  - **Windows:** RD Web Access, RD Gateway.
  - **Network:** TP-Link Omada controller, MikroTik (Winbox), Openfire / XMPP chat, ONVIF camera (e.g. TP-Link Tapo: RTSP 554 and ONVIF 2020).
  - **Home & automation:** Heatmiser neoHub (its local API on TCP 4243), Zigbee2MQTT, Z-Wave JS UI, ESPHome dashboard, Philips Hue bridge, Shelly devices.
  - Searching *tapo*, *heatmiser*, *zigbee*, *xmpp* or *winbox* finds them.

## 1.70.0 - 2026-11-13

### Added
- **Why a restart is pending** (Windows agent 1.0.39): a computer's details now say what's asking for the restart and what's waiting on it.
  - **Asked for by:** Windows Update, Windows component servicing, the Configuration Manager client, and folders with files waiting to be replaced (common after Exchange or SQL Server updates).
  - **Installed since the last restart:** from Windows Update history, and packages the Setup log says need a restart to finish.
  - The Updates check names them too, e.g. *Reboot pending (KB5048661 and 1 more)*.
  - Configuration Manager's own "restart pending" now counts as well.

- **Last update installed shows the update's name**, not only a KB number, which some updates don't have in their title.

## 1.69.2 - 2026-11-13

### Changed
- **Tabs are easier to tell apart:** each tab has its own outline, the selected one is highlighted with a blue outline and underline, and **+ New tab** has a dashed outline.

## 1.69.1 - 2026-11-13

### Fixed
- **The "agent update stopped" notification needed another agent of the same kind to report.** With a single Windows or Linux agent, a computer that went quiet after updating was flagged as not reporting, but without saying it was the update. Rollcall now checks the rollout every minute.

## 1.69.0 - 2026-11-13

### Added
- **Agent updates go to one computer first.** With automatic updates on, a new agent version is sent to one computer (preferably a server). The other agents only get it once that one has reported on the new version.
  - If it goes quiet for 20 minutes after updating, the rollout stops, you get a notification, and Agents offers **Retry** (on a different computer) or **Update the rest**.
  - This stops a faulty agent version silencing every agent at once, as 1.0.37 did.

- **Release checks:**
  - a new test runs the real Windows agent with PowerShell set to stop on any program error, the way Windows PowerShell 5.1 behaves, and fails unless the report still gets through;
  - tests for the staged rollout.

## 1.68.2 - 2026-11-13

### Fixed
- **Windows agents stopped reporting after updating to 1.0.37.** Its new start-up task check ran `schtasks /Query` before the report. On a computer without that task yet, `schtasks` writes an error, and Windows PowerShell 5.1 treats that as fatal, so every run ended before reporting (the agent log shows `ERROR: The system cannot find the file specified.`). Linux agents weren't affected.
  - **Windows agent 1.0.38** sets up the start-up task only after the report has been sent, and nothing in it can stop a run.
  - **To recover agents stuck on 1.0.37**, create the start-up task on each one; the agent then reports at its next run and updates itself to 1.0.38. Run this as administrator, or across many servers with `Invoke-Command`:
    ```
    schtasks /Create /TN "Ping Monitor Agent (start-up)" /TR "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"C:\ProgramData\PingMonitor\PingMonitorAgent.ps1\"" /SC ONSTART /DELAY 0001:00 /RU SYSTEM /RL HIGHEST /F
    ```
    Reinstalling the agent from the dashboard (Agents → download) also works.

## 1.68.1 - 2026-11-13

### Fixed
- **Paused computers with agents or services could stay "waiting for it to go down" after restarting.** A computer with an agent counted as up for 10 minutes after each report even when it stopped answering ping, so a restart wasn't seen until the agent reported afterwards.
  - While paused, a computer that normally answers ping now counts as gone down as soon as ping fails, and as back when ping answers again.
  - Paused computers waiting to go down are checked every 5 seconds instead of 15, so quick restarts of virtual machines aren't missed.
  - **Windows agent 1.0.37** also runs a minute after Windows starts, so a restart is reported straight away instead of up to 5 minutes later. It adds a second scheduled task, *Ping Monitor Agent (start-up)*, by itself, and two runs never overlap.

## 1.68.0 - 2026-11-13

### Added
- **Settings on the dashboard:** **Manage → Settings** changes everything in the add-on's Configuration tab (apart from the computer list, which is already on the dashboard), grouped into tabs with a search box.
  - **No restart needed.** Changes take effect when you save: shorter check intervals start straight away, new limits apply from each computer's next check or agent report, the log level changes at once, and the agent port switches between HTTP and HTTPS without restarting.
  - Values are checked as you type, and Home Assistant checks them again when they're saved, so the Configuration tab always shows the same settings.
  - Only Home Assistant admins can change **Only admins can make changes** and **Editors**; editors can change the rest.
  - Notification services offers the phone and other notify services Home Assistant has, and the agent certificate fields list the files in `/ssl`.

### Changed
- **Configuration tab changes apply without a restart** too: Rollcall notices them within about 10 seconds.

## 1.67.0 - 2026-11-12

### Added
- **Critical alerts** ([#6](https://github.com/shoey79/rollcall/issues/6), thanks to [tomvining](https://github.com/tomvining) for the request): tick **Critical** on a computer (Edit → Monitoring schedule) and its problem notifications in the Home Assistant app become critical alerts that sound even when the phone is on silent.
  - **iPhone:** a critical alert, which also gets through Do Not Disturb.
  - **Android:** delivered at once on the `alarm_stream` channel, so it plays as an alarm on vibrate or silent.
  - Used when it goes down, a check goes red, or a Veeam backup job fails. "Back up" messages and warnings stay normal.
  - A 🚨 next to its name shows it's set.

## 1.66.0 - 2026-11-12

### Added
- **Networks Rollcall uses** ([#5](https://github.com/shoey79/rollcall/issues/5), thanks to [tomvining](https://github.com/tomvining) for the request): when Home Assistant has more than one network interface, Discover devices lists each one with its subnet, and you choose which ones Rollcall uses.
  - Discovery only suggests and scans the chosen networks.
  - The add and edit form says which interface a device will be reached through, and warns if it's another one.
  - Each device's Details shows **Reached through**, e.g. `eth1 (10.0.1.0/24)` or the default route, marked ⚠ if it isn't one of Rollcall's networks.
  - Home Assistant's host still picks the interface for each check (the one on the device's subnet, or the default route); this keeps Rollcall to the networks you pick and shows where each check goes.

## 1.65.4 - 2026-11-12

### Changed
- **Uptime bar segments are whole half hours on the clock**, e.g. 16:00 – 16:30 and 16:30 – 17:00, instead of half hours counted back from now. The last segment is the current half hour, up to now, and the hover labels match.

## 1.65.3 - 2026-11-12

### Added
- **Uptime bar segments say when they are.** Hovering over a segment of the 24-hour uptime bar, in a computer's or device's details or on the dashboard, shows the half hour it covers and how it went, e.g. *Yesterday 17:07 – 17:37: Up* or *14:07 – now: Down*.

## 1.65.2 - 2026-11-12

### Fixed
- **Turning off the password scan for a computer left its amber check showing** until the agent had reported twice more, or longer if the computer was off. The check and its findings now go as soon as you save. Turning it off in the add-on's options clears the check when the add-on restarts. Each agent still deletes its own scan files on its next run.

## 1.65.1 - 2026-11-12

### Added
- **Ignore all** for passwords left in files: accepts everything found so far on a computer, e.g. after checking a first scan's false positives. Anything found later turns it amber again and is marked **New**, and **Ignore all** accepts those too. **Undo** brings them back.
  - A finding that only moves because lines were added or removed above it keeps its date, so it isn't counted as new.

## 1.65.0 - 2026-11-12

### Added
- **Passwords left in files** (Windows agent 1.0.36, Linux agent 1.0.17): agents can look for passwords saved in plain text. That covers scripts, configuration files, notes, Word and Excel files, setup answer files and command histories, plus Group Policy `cpassword` values, the automatic sign-in password in the registry, cloud access keys and private keys with no passphrase.
  - **Passwords never leave the computer.** For each one found, the agent sends only the file, the line, what kind of thing it is, the setting's name and how many characters it has. It never sends the password, any part of it, a hash of it, or the text around it. Rollcall keeps only those details, and only admins and editors can see them.
  - Off by default. The new `agent_secret_scan` option chooses servers, workstations or all computers, and each computer can be turned on or off, with extra folders, under Details → **Security**.
  - Runs after each report for up to 45 seconds at low priority, carries on where it left off, and re-reads only changed files. Cloud-only OneDrive files are skipped, so nothing is downloaded.
  - A new *Passwords in files* check goes amber at most and never sends a notification. Each finding has an **Ignore** button.
  - `-SecretTest` (Windows) and `--secret-test` (Linux) show what would be reported for a folder, without sending anything.

## 1.64.4 - 2026-11-12

### Added
- **Friendlier Configuration page:** each option in the add-on's Configuration tab now has a plain name and a description, e.g. "UPS runtime warning (minutes)" instead of `ups_runtime_warn_minutes`, plus the ports on the Network section.

## 1.64.3 - 2026-11-12

### Fixed
- **Agents on non-English systems** (Windows agent 1.0.35, Linux agent 1.0.16):
  - **Windows "no events" error:** an event log with no matching events gave a collector error on non-English Windows, because the agent recognised that case by Windows' English message. It now goes by the error's ID.
  - **Certificate bindings:** the certificates bound to IIS and other HTTPS listeners weren't found on non-English Windows, because `netsh` labels are translated. They're now read by their values.
  - **Linux:** commands whose output the agent reads now always run in the C locale, so their output is the same whatever the system's language.

- The docs say what's in English and what follows the system's language (new **Languages** section).

## 1.64.2 - 2026-11-12

### Fixed
- **Pause stuck on "Waiting for it to go down" after a reboot.** A paused computer only resumed once a check had seen it down. Computers checked by their agent (and Automatic ones with an agent) count as up for 10 minutes after each report, so a normal reboot never looked like down.
  - A restart is now spotted from the agent's uptime: if it goes back between reports and the boot was after the pause began, the pause ends as soon as the agent reports again.
  - While waiting for a paused computer to go down, it's checked every 15 seconds, so quick reboots of pinged computers aren't missed either.

## 1.64.1 - 2026-11-11

### Fixed
- **Newer versions:** the winget catalogue couldn't be read ("no such table: productcodes2_map"). Its lookup tables hold the package directly, rather than through a separate join table. Both layouts are now read, and the catalogue already downloaded is used straight away.

## 1.64.0 - 2026-11-11

### Added
- **Newer versions of installed software** (Windows agent 1.0.34, Linux agent 1.0.15). These are highlighted, not alerted: the Software tab shows "Newer: …" under the installed version, with a filter for just those programs, and Find software shows them too.
  - **Windows:** the add-on downloads Microsoft's winget catalogue once a day and matches programs as winget does, by Uninstall key (MSI product code), then by normalised name and publisher.
    - The name matching is a port of winget's own, checked against its 1,137 test cases.
    - Nothing extra runs on the servers, so it works on Server 2016 and 2019 too.
  - **Linux:** the agent reads the newer versions the package manager already knows about, from its local cache.
  - New option `software_updates` (on) to turn it off.

## 1.63.1 - 2026-11-11

### Fixed
- **Agents page:** "(optional)" under **From outside** sat on its own line, pushing that box lower than **Inside your network** beside it. It's now beside the label, and the two boxes line up.

## 1.63.0 - 2026-11-11

### Added
- **Installed software** (Windows agent 1.0.33, Linux agent 1.0.14).
  - A new **Software** tab in Details lists each program with its version, publisher, install date and size, with a filter box.
  - **Recent changes** shows what was installed, removed, updated or downgraded.
  - On Windows the list matches Apps & features: machine-wide and signed-in users' programs, without Windows updates or hidden components. It doesn't use `Win32_Product`. On Linux it comes from dpkg or rpm.
  - The list is only sent when it changes, and the add-on asks for it again if it's missing.

- **Manage → Find software:** search every computer for a program or publisher, and see which computers have it and which versions.

## 1.62.2 - 2026-11-11

### Fixed
- **Overview summary tiles now open matching lists.** Clicking Up, Paused or off, or Agents just opened All, and Need attention opened a list that included down computers too.
  - Each tile now opens a list of exactly the computers it counts, as a temporary tab with **×** to go back to All.
  - Agents opens the agents that aren't reporting properly, if there are any.

- A custom tab can no longer end up with the same internal ID as a built-in one, which made the two hard to tell apart.

## 1.62.1 - 2026-11-11

### Fixed
- **IP address column empty for computers checked by their agent.** These aren't pinged, so their address was never looked up. The IP column showed "—", and an IP address entered as the address was repeated under the name instead.
  - The IP column now shows the address if it's an IP, or else what it resolves to in DNS, or else the first IPv4 address the agent reports.

## 1.62.0 - 2026-11-11

### Added
- **Forget a Veeam job.** On the Backups tab, **Forget** removes a job you've retired on purpose from the list and from alerts straight away, so it's tidy while you reorganise jobs.
  - If a job with the same Veeam ID runs again later, it comes back on its own.
  - Forgotten jobs are listed under the table with **Bring back**.
  - Done by the add-on, so no agent update is needed.

## 1.61.4 - 2026-11-11

### Fixed
- **Backup copy jobs shown as overdue.** A copy job that copies several source jobs only logs its own result now and then, so it could show "no successful run for 62 h" while its copies ran normally.
  - Its **Last success** is now the latest successful copy.
  - It no longer has an overdue check of its own. Each `<copy job>\<source job>` copy keeps its own, so a copy that stops still goes amber.

## 1.61.3 - 2026-11-11

### Fixed
- **Backup copy jobs stuck on Failed.** A backup copy job that copies several source jobs logs each copy as `<copy job>\<source job>`, but the copy job itself only logs a result when one of its own sessions ends. A failed retry of the copy job (`Retry of Backup Copy job '…' finished with Failed`) therefore stayed red even after every copy since had succeeded.
  - It now counts as superseded once copies have finished since it, and none of them failed. Its row shows "Last run failed; N copy sessions have succeeded since".
  - This is worked out by the add-on, so it applies to existing agents straight away.

- "Retry of" no longer appears in the job type on the Backups tab (e.g. "Retry of Replication" shows as "Replication").

## 1.61.2 - 2026-11-11

### Fixed
- **Acknowledge on the Security tab now covers failed-logon bursts.** A burst of failed logons turns Security red and notifies, but Acknowledge only counted security events. So after a burst the tab could say "Acknowledged … Undo" while the check was red, and after Undo there was no Acknowledge button at all.
  - Bursts now count as new security alerts. Acknowledging turns the check green until a later report has another burst, and **Undo** brings it back.
  - The Security check's card on the Overview offers Acknowledge when it's red for this reason too.

## 1.61.1 - 2026-11-11

### Fixed
- **Off-schedule computers no longer hide their problems.** When a computer's monitoring window closed, its failed backup (or any other agent check that was red or amber) vanished from the Overview, even though nothing had changed. These now stay listed, marked as from the last report outside the schedule, and the tile and group summary count them.

- **Backup alerts outside the schedule:** a failed or overdue Veeam job reported after a computer's window had closed was marked as seen without being sent, so it never alerted. Backup results are now sent whatever the schedule; only a manual pause holds them back.

## 1.61.0 - 2026-11-11

### Added
- **Limits for each UPS:** **Change** in a UPS's SNMP details sets its own runtime amber/red and load limits, so a large battery bank and a small cabinet UPS can have different ones. Blank uses the add-on's `ups_runtime_*` / `ups_load_warn` settings, 0 minutes turns a level off, and changes apply straight away without restarting the add-on.

### Fixed
- The docs listed the UPS "other makes' alarms" note under Printers.

## 1.60.0 - 2026-11-11

### Added
- **Signed-in users** (Windows agent 1.0.32, Linux agent 1.0.13). Details shows who is signed in. With more than one session, or a Remote Desktop or SSH session, a table lists each with its state (active or disconnected), idle time and sign-in time.
  - On Windows it comes from `quser` (console plus Remote Desktop sessions), falling back to the console user on Home editions. On Linux it comes from `who`.

- **Signed-in user** as a choice for the line under the name, e.g. "CONTOSO\jsmith" or "jsmith + 2 others".

- **Signed-in user** condition for custom tabs, to find which computer someone is on.

- Like security details, user names are only shown to Home Assistant admins.

## 1.59.0 - 2026-11-11

### Added
- **Network adapters** (Windows agent 1.0.31, Linux agent 1.0.12). A new **Network** tab in Details lists each adapter: status, link speed, addresses, MAC, traffic since the previous report, and error counts, with new errors highlighted.
  - Tick **Alert** for adapters that should always be connected, as with SNMP switch ports. A ticked adapter goes red if it disconnects or disappears (two reports in a row), and amber if it's disabled or its link drops below the speed it had when ticked.
  - Older Windows versions without `Get-NetAdapter` are read through WMI instead.

## 1.58.0 - 2026-11-11

### Added
- **Groups on the Overview** ([#4](https://github.com/shoey79/rollcall/issues/4), thanks to [The-Flude](https://github.com/The-Flude) for the request). "At a glance" is now split into sections, with a **group by** choice:
  - **Group:** each computer's new **Group** field in Edit (e.g. Servers, Network equipment, Home automation). Computers without one are grouped by their icon's type (Computers and servers, Network, Lighting, Smart home, Heating and climate, and so on), so it's organised without any setup.
  - **Your tabs:** one section per custom tab.
  - **Monitoring schedule:** one section per schedule.
  - **Nothing:** the previous single list.
  - Each section shows down / needs attention / paused / up counts and can be collapsed.

- **Group** condition for custom tabs, e.g. a "Home" tab for `Lighting, Smart home, Heating and climate`. The tab editor suggests existing groups.

### Changed
- On phones, Overview tiles are two to a row.

## 1.57.0 - 2026-11-11

### Added
- **About 50 more icons** (77 in all), grouped in the picker with a search box ([#3](https://github.com/shoey79/rollcall/issues/3), thanks to [The-Flude](https://github.com/The-Flude) for the request):
  - Lighting: bulb, ceiling light, spotlight, lamp, wall/porch light, floodlight, garden light, LED strip, light switch, remote.
  - Smart home: home automation server, temperature, leak, motion and door/window sensors, blinds, robot vacuum, sprinkler, weather station.
  - Heating and climate: thermostat, TRV, radiator, underfloor heating, boiler, fan, air conditioning, air purifier.
  - Security: video doorbell, smart lock, alarm panel, siren, smoke/CO alarm, garage door.
  - Also mesh Wi-Fi, modem, DNS/ad blocker, server rack, tablet, smart speaker and display, projector, games console, washing machine, fridge, kitchen appliance, 3D printer, car, battery, inverter, solar, EV charger and energy meter.

- **Automatic icons** for these from common names and models, e.g. "Landing light", "Tapo L530" and other Tapo/Kasa bulbs, strips and spots, Hue, "Hall thermostat", Nest, Hive, "Tapo KE100", "Tapo T100/T110/T300/T315", Sonos, Echo, Roborock, Zappi, Solis and Home Assistant. A "Lamp plug" stays a plug, and a "Nest Cam" stays a camera.

### Fixed
- Automatic icons for access points and NAS boxes stopped working in 1.54.1. They're back, and "NAS01" and "UPS01" now match too.

## 1.56.0 - 2026-11-10

### Added
- **Line under the name:** each computer's Edit form can choose what the list shows under its name: Automatic, Make and model, Operating system, Address or Nothing. The new `name_line` option sets the default for every computer.

### Changed
- **Custom-built PCs:** BIOS placeholders such as "System manufacturer", "System Product Name", "To Be Filled By O.E.M." and "Default string", and dummy serial numbers, are no longer shown. This applies straight away to reports from older agents too.
  - Windows agent 1.0.30 reports the motherboard's make and model instead (e.g. "ASUSTeK COMPUTER INC. PRIME B660M-A").
  - With no make or model at all, Automatic shows the operating system instead of a blank line.

- Drop-down lists in the Edit form now match the other fields.

## 1.55.0 - 2026-11-10

### Changed
- **SQL Server: Windows Internal Database** (WID, used by WSUS, AD FS, RD Connection Broker and IPAM) is handled properly (Windows agent 1.0.29).
  - The agent connects to it through its local pipe, so it no longer shows as "can't connect".
  - Only database state is checked (suspect red, offline amber). Backups, logs and jobs are left to the role that owns the data, and no permission changes are needed.
  - A WID that can't be reached doesn't alert. Its databases don't count towards "backed up".

- **SQL Server:** a whole instance can be ignored with the new **Ignore** button next to its name (`sqldb:<instance>\*`).

## 1.54.1 - 2026-11-10

### Changed
- **Automatic icons:** Tapo H100 and H200 smart hubs get the smart home hub icon, from a name or model such as "H200" or "Tapo H200". A server with an NVIDIA H100 isn't caught.

## 1.54.0 - 2026-11-10

### Added
- **Printers over SNMP**, using the standard Printer MIB that most network printers support. Tick SNMP on a printer to see, on its SNMP tab:
  - each toner or ink cartridge with its colour and a level bar, plus drums, fusers and waste toner boxes;
  - paper trays, page count, status and error flags, the front-panel display and the printer's own alerts.

- Alerts: amber when a supply is at `printer_supply_warn` (10%, a new option) or less, a waste box is nearly full, or the printer reports no paper, door open, offline or service needed; red for a paper jam.

- Printers found by **Discover devices** that answer SNMP have the SNMP check suggested, so adding one includes its supplies.

## 1.53.3 - 2026-11-10

### Changed
- **Automatic icons** recognise TP-Link model codes in the name or make and model ([#2](https://github.com/shoey79/rollcall/issues/2), thanks to [The-Flude](https://github.com/The-Flude) for the request):
  - Tapo plugs and strips (P100–P125, P300, P304M) and Kasa plugs (HS100–HS110, KP105–KP303, EP10, EP25) get the smart plug icon.
  - Tapo cameras (C100, C200, C310…) get the camera icon.

## 1.53.2 - 2026-11-10

### Added
- **Smart plug icon** ([#2](https://github.com/shoey79/rollcall/issues/2), thanks to [The-Flude](https://github.com/The-Flude) for the request). It's chosen automatically for names like "Kitchen plug", "Plug 3", "socket", or smart-plug makes (Shelly Plug, Sonoff, Tasmota, Kasa, Meross), and can be picked in the icon picker.

## 1.53.1 - 2026-11-10

### Changed
- **Automatic icons:** a computer with the *IP camera / NVR (RTSP)* preset, or any check on port 554, gets the CCTV camera icon. Names like `NVR01` or `CAM02`, and camera makes (Hikvision, Dahua, Reolink, Swann, Axis), do too ([#1](https://github.com/shoey79/rollcall/issues/1), thanks to [The-Flude](https://github.com/The-Flude) for the request).

- In the Add and Edit form, *Automatic* now follows the checks you tick, so the icon updates as you choose them.

## 1.53.0 - 2026-11-10

### Added
- **Discover devices** (Manage menu, admins and editors): scan the network for devices that aren't in Rollcall yet.
  - Scans the ranges you give, e.g. `192.168.1.0/24`. Home Assistant's own network and the ones your computers are on are suggested. Private addresses only, up to 1,024 per range.
  - Per address: ping, about 40 common ports (also for addresses that block ping), DNS name, NetBIOS name, domain and MAC, SNMP name and description, SIP, and the web page title.
  - Each device gets a guess at what it is (domain controller, SQL Server, Exchange, Windows, Linux, NAS, printer, UPS, switch, VoIP phone or ATA, camera, Pi-hole, Proxmox, ESXi and more) and the checks that would suit it.
  - **Add** fills in the Add form with the name, address, model and those checks. **Hide** takes a device off the list.
  - Devices that block ping are flagged, as they'd show as down until ping is allowed or an agent is installed.
  - The last scan is kept, and each scan is logged with who started it.

## 1.52.0 - 2026-11-10

### Added
- **Domain security check** (Windows agent 1.0.28). It runs on the domain controller holding the PDC emulator role, hourly, and is on that DC's Security tab (admins and editors only).
  - **Privileged groups** (Domain, Enterprise and Schema Admins, Administrators, the Operators groups, DnsAdmins, Group Policy Creator Owners): members are listed, and additions and removals are tracked with the time. Amber for 24 hours after someone is added.
  - **KRBTGT:** amber when its password is over 180 days old.
  - **Accounts that don't require a password:** amber; each can be ignored (`aduser:<name>`).
  - **For review, without alerting:** accounts whose password never expires, and users and computers with no logon for 90 days.

## 1.51.0 - 2026-11-10

### Added
- **Exchange check** (Windows agent 1.0.27) on Exchange servers. It's on the Roles tab.
  - **Mail queues** from transport's performance counters. Amber at 250+ waiting for delivery (`agent_exchange_queue_warn`, a new option), 10+ unreachable, or anything in the poison queue.
  - **Back pressure** from transport's events. Red at High, because mail has stopped being accepted; amber at Medium.
  - **Maintenance mode and component state** from Exchange's registry entries. Amber when the server is in maintenance mode or a component is inactive.
  - **Database copies** every 15 minutes. Red when a copy has failed or is dismounted; amber when one is suspended or behind, or its search index has failed. If Exchange doesn't let the computer's account read them, Details says so.

## 1.50.0 - 2026-11-10

### Added
- **Group Policy check** (Windows agent 1.0.26) on domain-joined computers, from Group Policy's results in the System log.
  - Amber when it's failing and hasn't applied for 3 hours, so a failure at start-up that the next refresh fixes doesn't alert.
  - Failures are explained in plain words, e.g. can't read SYSVOL or can't find a domain controller.

- **SYSVOL replication check** on domain controllers, from DFS-R's state and events.
  - Red when replication has stopped: after an unclean shutdown (2213), offline too long (4012), or in error.
  - Amber when a partner can't be reached for over an hour, during initial sync or recovery, or when SYSVOL still uses FRS.

- Both are on the Roles tab, and can be ignored per computer (`gpo:gpo`, `sysvol:sysvol`).

## 1.49.0 - 2026-11-10

### Added
- **SQL Server check** (Windows agent 1.0.25), for each running instance. It's on the Roles tab.
  - **Databases:** red when suspect or recovery pending; amber when offline.
  - **Backups:** amber when a database has had no full or differential backup for `agent_sql_backup_hours` (36, a new option). Veeam's application-aware backups count. System databases, Veeam's and WSUS's databases, and availability group databases backed up on another replica aren't checked.
  - **Logs:** amber when a database in full recovery is waiting on a log backup that hasn't happened for a day, so its log keeps growing. Log size and use are shown.
  - **SQL Agent jobs:** amber when an enabled job's last run failed, with SQL Server's message.
  - The agent connects as SYSTEM with read-only queries. Where it lacks permission it says so, and Details gives the script that grants read-only access.
  - A database (`sqldb:<name>`), a job (`sqljob:<name>`) or the whole check (`sqldb:sql`) can be ignored.

## 1.48.0 - 2026-11-10

### Added
- **Scheduled tasks check** (Windows agent 1.0.24). Lists tasks outside Task Scheduler's Microsoft folder, with the account each runs as, its last run and result, and its next run.
  - Amber when a task's last run failed, or a timed task missed its run. Common result codes are explained, e.g. a wrong password or no "log on as a batch job" right.
  - Disabled tasks, running tasks and other vendors' updaters (Edge, Google, OneDrive, Adobe and similar) are listed but don't alert.
  - Alerts on servers only; Windows 10/11 PCs just list their tasks.
  - On the Services tab. One task (`task:<name>`) or the whole check (`task:tasks`) can be ignored.

## 1.47.0 - 2026-11-10

### Added
- **Certificates check** (Windows agent 1.0.23). It covers certificates with a private key in the computer's Personal, Remote Desktop and Web Hosting stores, including ones used by LDAPS, SQL Server and RD Connection Broker that the network check can't see.
  - Amber within `cert_warn_days` (30) of expiry, red within `cert_crit_days` (7) or once expired.
  - A certificate replaced by a newer one with the same name doesn't alert. Nor does one that expired over 30 days ago and isn't bound to anything.
  - Shows what each certificate is bound to: HTTPS bindings (IIS, RD Gateway, WinRM, ADFS) and Remote Desktop.
  - On the Security tab. One certificate (`cert:<thumbprint>`) or the whole check (`cert:certs`) can be ignored.

### Changed
- **Details:** sections are separated by a line, so tabs with several sections, such as Security, are easier to read.

## 1.46.2 - 2026-11-10

### Changed
- Clicking a computer's name in the list opens its Details, the same as the **Details** button (which is still there). It works from the keyboard too.

## 1.46.1 - 2026-11-10

### Changed
- **BitLocker** (Windows agent 1.0.22):
  - Virtual machines aren't checked any more. Their drives are still listed on the Security tab.
  - A computer that doesn't use BitLocker is only flagged if it has a TPM. The agent now reports the TPM (version, maker, turned on or off), and the Security tab shows it.
  - Physical computers that use BitLocker are checked as before, with or without a TPM.
  - The Security tab says why a computer isn't checked: a virtual machine, no TPM, or not required by `agent_bitlocker_require`.

## 1.46.0 - 2026-11-10

### Added
- **BitLocker check** (Windows agent 1.0.21). For each fixed drive: encrypted or not, protection on or suspended, the encryption method and what unlocks it. Keys and recovery passwords are never read.
  - Amber when a drive isn't encrypted, protection is suspended, encryption is paused, a drive is being decrypted or is locked, or the Windows drive has no recovery password. Never red.
  - Computers that use BitLocker are always checked. Ones that don't are only expected to use it per the new `agent_bitlocker_require` option: `workstations` (Windows 10/11, the default), `all` or `off`.
  - When protection is suspended and a restart is pending (as Windows Update does), the alert says so.
  - Shown on the Security tab. A single drive (`bitlocker:D:`) or the whole check (`bitlocker:bitlocker`) can be ignored.
  - Agents update themselves to 1.0.21.

## 1.45.2 - 2026-11-10

### Fixed
- **Syslog from unknown devices** kept listing a device after it had been added (or after Syslog was ticked for it), until the add-on restarted. The entry now goes as soon as the sender is matched to a computer.

- Messages that arrived before the sender was matched are no longer lost. Up to 200 per sender from the last hour are held, and filed in the computer's log once it's matched, e.g. when you add the device or when its name is first looked up.

## 1.45.1 - 2026-11-10

### Documentation
- Screenshots in the documentation: the Overview, Details, adding a computer, SIP, SNMP (a UPS), readings from syslog, a linked Home Assistant device, setting up agents and security filters. They show made-up computers.

## 1.45.0 - 2026-11-10

### Added
- **Security filters**, for security events that are expected and low-risk. **Filter…** next to an event on the Security tab makes a filter from it.
  - A filter matches on the event type, the account, the group and who made the change. `*` is a wildcard, e.g. `*\LAPSAdmin` or `SYSTEM*`.
  - It applies to one server or to all of them, and can carry a note saying why the event is expected.
  - Matching events no longer notify or turn the Security check amber. They stay in the list, greyed out with the note.
  - A new filter applies straight away, including to events from the last 24 hours.
  - The form shows how many listed events a filter would match, and warns when it would hide a whole event type.
  - **Security filters** on the Security tab lists them, with who added each and when, and lets you widen or remove them.
  - Admins and editors only. Every change is logged.

## 1.44.4 - 2026-11-10

### Changed
- **Documentation reorganised** by task, not by when each feature arrived. It now has:
  - a contents list and a quick start;
  - Using the dashboard, Checks, Watching devices (SNMP, syslog, linked Home Assistant devices), Windows and Linux agents, Agent addresses and updates, Alerts and quiet times, and Administration;
  - a Reference section with a table of every option, its default and what it does, plus ports, sensors, events and files;
  - a Troubleshooting section.

  Nothing was removed; long paragraphs are now shorter steps and lists.

## 1.44.3 - 2026-11-09

### Changed
- Documentation and changelog examples now use generic names and addresses only.

## 1.44.2 - 2026-11-09

### Added
- **Failed logons say why (Windows agent 1.0.20).** Each group now shows:
  - Windows' reason, e.g. "user name doesn't exist", "wrong password", "account locked out", "clocks out of sync with the domain controller";
  - the logon type (network, remote desktop, service…);
  - the method (NTLM, Kerberos) and process;
  - the computer name the client gave.
  - The same account and source are grouped separately for each reason.

### Changed
- A user name that already includes a domain (e.g. `contoso\svc_backup` sent together with domain `CONTOSO`) now reads `contoso\svc_backup (with domain CONTOSO)` instead of `CONTOSO\contoso\svc_backup`. This makes it clear the client sent it that way.

## 1.44.1 - 2026-11-09

### Fixed
- **Security events (Windows agent 1.0.19).** "Added to/removed from group" events (4728, 4732, 4756 and their removals) showed "-" for the member when it was a local account. Windows leaves that name blank for local accounts and records only the SID.
  - The agent now looks up the SID, so the member shows as e.g. `PC01\LAPSAdmin`.
  - Domain members show their name rather than their full directory path.
  - Changes made by the computer's own account (LAPS, Group Policy, other Windows services) are labelled `SYSTEM (CONTOSO\PC01$)`.

## 1.44.0 - 2026-11-09

### Added
- **Name and alert on readings from syslog.** **Name / alert** on a reading in the Logs tab lets you give it a name (e.g. `temp0` → "CPU") and set amber and red limits. Temperatures alert above their limits; fan speed and free memory alert below.
  - A reading over its limit shows on the device's Syslog check, its Overview tile and Needs attention. Red notifies.

### Fixed
- The Logs tab offered "Acknowledge" for problems that aren't log messages (a SIP registration, or a reading over its limit), which acknowledging can't clear. It now counts log messages only.

## 1.43.0 - 2026-11-09

### Added
- **Acknowledge an SNMP device's restart.** The amber "Restarted N min ago" now has an **Acknowledge** button in the SNMP tab and the Overview. It clears the warning for that restart only, so a later restart is still flagged.

## 1.42.0 - 2026-11-09

### Added
- **Controls for a linked Home Assistant device:** its buttons and switches now have their own list, e.g. Pi-hole's Run gravity, Restart pihole-FTL, Flush logs, and the blocking and group switches.
  - Admins and editors can press a button or turn a switch on or off from Rollcall, after confirming. Each use is logged.
  - Only that device's own controls can be used.
  - Buttons show when they were last pressed, instead of "unknown".

## 1.41.0 - 2026-11-09

### Added
- **SIP line registration from syslog** (Cisco / Linksys SPA ATAs, with voice debug on). Each line shows as registered, failed or lapsed, with its provider, in the Logs tab and Overview.
  - The **Syslog** check goes red, with a notification, when a registration fails for more than a minute.
  - It also goes red when a line stops re-registering while the adapter is still logging.
  - It recovers when the line registers again.

- The SPA's `System started:` line counts as a restart in the readings.

## 1.40.4 - 2026-11-09

### Added
- **More readings from syslog:**
  - Free memory, shown against the total, from devices that log `MemFree:` / `MemTotal:` lines (e.g. Cisco SPA ATAs).
  - When a device last started, from its kernel boot banner.

## 1.40.3 - 2026-11-09

### Changed
- **SIP check wording:** a reply such as 404 Not Found or 401 Unauthorized now reads "SIP answering (404 Not Found, normal for this probe)". These replies still mean the device's SIP service is up; the probe isn't addressed to a real number.

## 1.40.2 - 2026-11-09

### Changed
- **SIP check, port refused:** when a device refuses the SIP port, Rollcall now tries the other common SIP ports. It then says where SIP actually answers (e.g. "change this check to sip:5062"), or that the line may use TCP/TLS or have no account. A port with no reply at all now mentions that the device may only accept SIP from its provider.

## 1.40.1 - 2026-11-09

### Fixed
- **Pi-hole V6 from HACS** (`pi_hole_v6`) is now recognised as Pi-hole.
  - Pi-hole tiles show for it, with CPU and memory added.
  - Its blocking switch is told apart from its per-group switches.
  - Its "Status" sensor is read as blocking on or off.
  - Pi-hole's diagnostic message count is noted.

- A linked Home Assistant device's readings only showed on the device Overview, which computers with an agent don't have. Every linked device now gets a **Home Assistant** tab in Details.

## 1.40.0 - 2026-11-09

### Added
- **Link a Home Assistant device** to a computer (Edit → Home Assistant device). Rollcall reads all of that integration's entities through Home Assistant, with no extra passwords. They show in the device's Overview, and problems alert as a **Home Assistant** check.

- **Pi-hole**, through its Home Assistant integration:
  - Tiles for ad blocking, DNS queries, blocked today and the percentage blocked, clients, and domains on blocklists.
  - Amber when ad blocking is turned off.
  - Pi-hole updates are noted.

- **Any other linked device** goes red if all its entities are unavailable, and amber for a "problem" sensor that's on.

## 1.39.0 - 2026-11-09

### Added
- **LAPS check** (Windows agent 1.0.18). Confirms the managed local admin password is rotating on the schedule the LAPS policy sets. Works for Windows LAPS (Group Policy, Intune or local configuration; AD or Entra ID) and legacy Microsoft LAPS.
  - **Due date:** taken from the password's expiry on the computer's AD object. Otherwise it's the last rotation (password-last-set time and Windows LAPS events) plus the policy's password age.
  - **Amber** once rotation is more than a day overdue. Also amber when the last LAPS run failed, the managed account is missing, nothing has been backed up to AD yet, or LAPS is set but not working.
  - **Red** once rotation is `agent_laps_overdue_days` (3) overdue.
  - On domain controllers it checks the DSRM password.
  - **Details → Security** shows the policy, the managed account, last set, expiry, last backup and last LAPS run. The password itself is never read.

## 1.38.0 - 2026-11-09

### Added
- **Device Overview** in Details, for every device without an agent. It's the first tab, with SNMP and Logs beside it. It shows:
  - tiles for status, uptime with its history, and ping;
  - UPS power, battery, runtime and load; NAS disks and arrays; switch ports and PoE;
  - temperatures and fans from the device's logs, and log alerts waiting;
  - a **Needs attention** list that links to the SNMP or Logs tab with the detail;
  - every check with its uptime, recent warnings and errors, and the device's model, serial and firmware.

- **Details** is now on every row, so a device with only ping and port checks also gets an Overview.

## 1.37.0 - 2026-11-09

### Added
- **Readings from syslog** at the top of the **Logs** tab. Buffalo TeraStation and LinkStation units show:
  - each temperature sensor and the fan speed and mode, with the latest value, the 24-hour range and a small graph;
  - whether the last time sync (NTP) worked;
  - the last firmware check that found the firmware up to date.

  The readings are worked out from the stored messages, so nothing extra is kept.

## 1.36.0 - 2026-11-09

### Added
- **VoIP: SIP checks.** New presets **VoIP phone, ATA or PBX** (SIP on UDP 5060) and **Two-line ATA, e.g. Cisco SPA112/122** (Line 1 on 5060, Line 2 on 5061).
  - Rollcall sends a SIP OPTIONS request; any SIP reply means the device's SIP service is running.
  - The chip shows the reply and the device's software (e.g. `SIP 200 OK · Cisco/SPA112-1.4.1(SR5)`).
  - Custom forms: `sip`, `sip:PORT` and `sip:HOST:PORT`.

- A **VoIP phone / ATA** device icon. It's picked automatically for SPA, Yealink, Snom, Polycom, Grandstream and similar names, and for devices with SIP checks.

## 1.35.1 - 2026-11-09

### Added
- **Edit** button in the Details dialog (admins and editors). The edit form opens on top of Details; after you save or cancel, Details refreshes to show the changes, and closes if you deleted the device.

### Changed
- The SNMP service's description now mentions UPSs (e.g. APC).

## 1.35.0 - 2026-11-09

### Added
- **UPS monitoring over SNMP.** APC Network Management Cards are detected automatically. Other makes' network cards work through the standard UPS-MIB (Eaton, CyberPower, Riello, Socomec, Vertiv, Tripp Lite and others).
  - **Details → SNMP** shows: output status, charge, runtime, load, input and output voltage, battery temperature, battery replaced date (with its age), last self-test and calibration, serial and firmware.
  - **Red alerts:** on battery (with the runtime left), output off, a low or faulty battery, a battery that needs replacing, a failed self-test, or under 5 minutes of runtime.
  - **Amber:** under 15 minutes of runtime, load at 80% or more, or the UPS on bypass.
  - The new options `ups_runtime_warn_minutes`, `ups_runtime_crit_minutes` and `ups_load_warn` set those limits.

- **SNMP v1**, for older kit that ignores v2c requests, such as first-generation APC cards (AP9617 and similar). Choose **v1** as the SNMP version when editing the device. When a v2c device doesn't answer, the error now suggests trying v1.

## 1.34.0 - 2026-11-09

### Added
- **Administrators group** in each computer's Details → Security tab (admins only). It lists every member of the built-in Administrators group: users and groups, with whether each is local, domain, Azure AD or built-in. The built-in Administrator, disabled accounts and SIDs Windows can't name (deleted accounts) are marked. Groups such as Domain Admins aren't expanded.
  - Rollcall remembers the list. Members added later show the date they appeared and are highlighted for 30 days; additions and removals are listed under **Changes**.
  - Linux agents list who can act as root: members of the sudo, wheel and admin groups, other accounts with uid 0, and sudoers rules.
  - Needs Windows agent 1.0.17 or Linux agent 1.0.11. Agents set to update automatically pick it up by themselves.

## 1.33.2 - 2026-11-08

### Fixed
- SNMP: slow switches (e.g. Netgear smart switches) still timed out and sometimes didn't answer at all. Each poll walked every interface, including VLANs and LAGs, column by column: hundreds of requests.
  - Rollcall now finds the physical ports, their names and descriptions, and the PoE ports every 6 hours.
  - Each check fetches only those ports' live values (up/down, speed, errors, PoE state and power), ten per request. A 16-port PoE switch now needs about 15 requests per check instead of about 450.
  - A request a device rejects is retried value by value.

## 1.33.1 - 2026-11-08

### Fixed
- SNMP: PoE information went missing on Netgear switches, and polls took over a minute.
  - Rollcall walked the whole PoE table; it now reads the list of PoE ports, then only the columns it uses, in small batches.
  - After the switch stalled once, the request size stayed at 1 row for good, so every poll took hundreds of requests. It now doubles again after each poll without timeouts, up to the largest size the device has coped with, and tries larger sizes again after 6 hours.

## 1.33.0 - 2026-11-08

### Added
- **Check now**, **Pause** and **Resume** in the Details dialog's footer, so a device opened from the Overview can be paused or resumed straight away. It shows when a pause ends. Pause and Resume are hidden for view-only users.

## 1.32.1 - 2026-11-08

### Fixed
- SNMP: switches could go up and down with "no SNMP reply" (seen on Netgear smart switches). Since 1.20.2, every poll also asked for the device's own uptime (HOST-RESOURCES-MIB). Switches without that MIB can stall their SNMP service when asked for it, so the next poll got no answer. Rollcall now asks once per device, with a short timeout and no retry. A device that doesn't answer isn't asked again, and its SNMP-service uptime is shown instead, as before 1.20.2.

## 1.32.0 - 2026-11-08

### Added
- **Which address each agent uses**:
  - Agents' logs now say where each report went ("Report sent to https://…: …").
  - Rollcall stores the address each agent last reported to and the IP the report came from. For reports through a reverse proxy, such as the firewall's WAF, that's the original IP from `X-Forwarded-For` and the proxy's own IP.
  - Shown under Last report in the Agents list, and in Details → Agent. The add-on log notes when an agent switches address.

- Windows agent 1.0.16 and Linux agent 1.0.10.

## 1.31.0 - 2026-11-08

### Changed
- **Tell it's up by** now defaults to **Automatic**: a computer with an agent counts as up if it answers ping or its agent has reported in the last 10 minutes, so laptops reporting over the internet no longer show as down. Without an agent, it's checked by ping as before.
  - **Ping only** is still available, for the fastest down alerts on always-on servers.
  - **Agent only** is too.
  - Computers that are up only through their agent show **Up (agent)**.

## 1.30.0 - 2026-11-08

### Added
- **Tell it's up by: Its agent reporting in.** For computers that report over the internet and can't be pinged, such as laptops away from the office.
  - Up while reports arrive, amber when a report is late, down with a notification after `agent_stale_minutes`, and up again as soon as it reports.
  - The list shows when it last reported instead of a ping time.

## 1.29.0 - 2026-11-08

### Added
- **Windows installer (.msi)**: **Download installer (.msi)** on the Agents dialog's Windows card builds an MSI with the agent, the addresses and the enrolment key built in.
  - Double-click, accept the administrator prompt, done. It's listed in Installed apps as "Rollcall agent" and uninstalls from there.
  - Upgrades keep the computer's approval, failures roll back, and it supports `msiexec /i ... /qn`.
  - Built in the add-on with msitools, which the add-on image now includes. It isn't code-signed.

## 1.28.0 - 2026-11-08

### Added
- **Agent addresses are saved in the add-on** and sent to every agent with its next report. Change the inside or outside address under Agents and installed agents switch over without a new download. Each agent also keeps the address it was installed with as a last resort.
  - Needs Windows agent 1.0.15 or Linux agent 1.0.9; auto-update installs them.
  - Updates downloaded by agents also carry the saved addresses.

### Fixed
- Windows agent: the address that last worked wasn't read back on the next run, so agents always tried the inside address first. Laptops away from the office therefore waited on it every time.

## 1.27.0 - 2026-11-08

### Added
- **Inside and outside addresses for agents**: set an inside address and, optionally, an outside (internet) one under Agents. Downloads have both built in.
  - Agents try the addresses in order and remember which one worked, so laptops away from the office report through the outside address without waiting.
  - An address that can't be reached is skipped after 3 seconds.
  - The dialog warns if the outside address isn't HTTPS.

- Windows agent 1.0.14 and Linux agent 1.0.8. Agents updating themselves keep their list of addresses.

## 1.26.2 - 2026-11-08

### Changed
- List tabs now wrap onto extra lines, so every tab is visible without scrolling sideways. The selected tab is shown as a box.

## 1.26.1 - 2026-11-08

### Changed
- **Reset all uptime** now shows a random 4-digit number, different each time, which you type to confirm, instead of typing RESET. Anything else, or cancelling, resets nothing.

## 1.26.0 - 2026-11-08

### Changed
- **One Details button**: each device has a single **Details**, with tabs for whatever it has: the agent's tabs, **SNMP** and **Logs**. Before, a NAS had separate Details and Logs buttons.

- **Manage menu**: Add computer, Agents, Export / import and Reset all uptime are now in a **Manage** menu, instead of being separate buttons. Reset all uptime also asks you to type RESET. The menu shows a badge when agents are waiting for approval.

- **At a glance** can be sorted by status, name, uptime, latency, most recently changed or IP address. Your choice is remembered.

- New Rollcall logo at the top of the page and as the browser tab icon. The sidebar icon is now `mdi:list-status`, to match.

### Fixed
- **Needs attention** was empty for alerts on computers that were up but had a check in amber or red, such as a stopped service or a syslog error. It now includes the same computers the Overview lists as alerts, so clicking the **Need attention** tile shows them.

## 1.25.0 - 2026-11-08

### Added
- **Certificate expiry checks**: tick **Certificate expiry on HTTPS (443)**, or add `cert:PORT` or `cert:HOST:PORT`.
  - Any TLS port works, including self-signed and internal certificates. Mail ports (25, 587, 110, 143, 21) use STARTTLS, which covers Exchange SMTP.
  - Amber within `cert_warn_days` (30) of expiry, red with a notification within `cert_crit_days` (7) or once expired.
  - Each check shows the expiry date, days left, the certificate's name and its issuer.

## 1.24.2 - 2026-11-08

### Fixed
- Opening Rollcall briefly showed the list's empty column headings before switching to the Overview. It now starts on the Overview, with placeholder tiles until the data arrives.

## 1.24.1 - 2026-11-08

### Fixed
- A long name or hardware line (e.g. a laptop's full model and serial number) widened the list, pushing the buttons off-screen behind a sideways scroll bar at the bottom of the list. The name column now wraps onto more lines. On narrower screens the buttons wrap too, and the Since, Last check and Latency columns are hidden in turn so the list fits without scrolling sideways.

## 1.24.0 - 2026-11-07

### Added
- **Physical or virtual**: agents now report the manufacturer, model, serial number (e.g. a Dell service tag) and whether the machine is a VM (Hyper-V, VMware, KVM/QEMU/Proxmox, VirtualBox, Xen, cloud) or, on Linux, a container. Computers without an agent count as Hyper-V VMs when a Hyper-V host's VM list includes them.
  - The list shows the hardware under the name, e.g. "Hyper-V VM on HV01".
  - The new tab condition **Physical or virtual**, and the templates Physical machines, Virtual machines and Hyper-V VMs, split the list.
  - VMs get the virtual machine icon automatically.

- Windows agent 1.0.13, Linux agent 1.0.7. Agents set to update automatically pick these up at their next report.

## 1.23.0 - 2026-11-07

### Added
- **Other addresses**: a device can have extra addresses, such as a firewall's WAN and internal IPs. Each one is given a name, pinged while the main address answers, and optionally has ports checked on it. If one stops replying, the device goes degraded. Syslog from any of the addresses is matched to the device. The new checks `ping:HOST` and `tcp:HOST:PORT` also work as custom checks.

## 1.22.1 - 2026-11-07

### Fixed
- The add-on could stop with `RuntimeError: dictionary changed size during iteration`. Its once-a-minute republishing of sensors to Home Assistant broke if a computer was added or deleted while that was running. Loops over the computer list now work on a copy. The monitoring loop also logs any unexpected error and carries on, instead of stopping the add-on.

## 1.22.0 - 2026-11-07

### Added
- **Device icons**: every computer shows an icon in the list and on the Overview. It's picked automatically from its name, agent or checks, or you choose one of 23 device types under **Icon** in Edit (rack/storage/tower server, NAS, switch, router, firewall, access point, cameras, printer, UPS and more). **Upload image** adds your own (PNG, JPEG, WebP or SVG, up to 300 KB), such as a manufacturer's logo or a photo of the hardware. Uploads are included in exports.

- **Make and model** (optional), shown under the computer's name.

## 1.21.1 - 2026-11-07

### Added
- Syslog alerts on the Overview now have their own **Acknowledge** button.

### Fixed
- Syslog: **Acknowledge** in Logs was missing on busy devices. It only counted alerts among the newest 500 messages shown, so an alert followed by many ordinary messages left the check amber or red with no button. Alerts are now counted over the whole 24 hours.

## 1.21.0 - 2026-11-07

### Added
- **SNMP v3**: choose v2c or v3 for each SNMP device. v3 takes a user name plus authentication (MD5, SHA, SHA-224, SHA-256, SHA-384 or SHA-512) and privacy (none, DES, AES-128, AES-192 or AES-256). Requests are signed, replies are checked, and with privacy everything is encrypted. Wrong user names, passwords and protocols are reported in plain words. Passwords aren't shown on the dashboard, and leaving them blank when editing keeps the saved ones.

- The add-on image now includes `py3-cryptography`, which SNMP v3 encryption needs.

## 1.20.2 - 2026-11-07

### Fixed
- SNMP: **Up for** showed how long the device's SNMP service had been running, not the device itself. On Linux-based kit such as a TeraStation, that service restarts whenever the network link drops, for example when a switch reboots. Rollcall now reads the device's own uptime (HOST-RESOURCES-MIB `hrSystemUptime`) when the device provides it, which also stops false **Restarted** warnings. When a device only reports the SNMP service's uptime, Details says so.

## 1.20.1 - 2026-11-06

### Fixed
- SNMP: switches that can't answer large requests in time, such as some Netgear smart switches, lost their PoE information and took around 20 seconds to poll. Rollcall now asks for fewer rows at a time when a request goes unanswered, and remembers that for the device's next poll.

- SNMP Details now says when part of the information didn't arrive, instead of leaving it out silently, and shows how long each part took.

## 1.20.0 - 2026-11-06

### Added
- **Syslog**: the add-on now receives syslog on UDP port 514 (mapped under Configuration → Network). Tick **Syslog** on a device and point the device's syslog at Home Assistant. **Logs** shows its messages with search and a severity filter, kept for `history_days`.
  - Alerts follow the device's setting (critical, errors or warnings and worse, or only chosen words), plus **Always alert** and **Never alert** words. Critical messages and the chosen words go red and notify; the rest go amber.
  - Alerts clear after 24 hours or when you **Acknowledge** them.
  - Messages from devices that aren't set up are listed on the Overview, with a button to add the device.
  - Messages are limited to 100 a second per device.

## 1.19.3 - 2026-11-06

### Changed
- Buffalo TeraStation: an array that reports no space used (e.g. one presented as iSCSI, where the server manages the space) now says the space used isn't reported, instead of showing 0%.

## 1.19.2 - 2026-11-06

### Fixed
- Buffalo TeraStation: SMART showed as a number. It now shows as **OK** (1), and any other number shows as a warning with its code.

- Buffalo TeraStation: polls took around 20 seconds waiting for the NAS's system-information table. It's no longer read, because the model and firmware are already in the device description.

## 1.19.1 - 2026-11-06

### Fixed
- Buffalo TeraStation: a constant amber **NAS: no SNMP reply** even though disks and arrays were coming in. The NAS builds its error list and system information on request and can be slow to send them. They now get longer to answer, the system information is read every 6 hours instead of every check, and if they still don't arrive it's noted in Details rather than raised as an alert. Disk and RAID problems still alert as before.

## 1.19.0 - 2026-11-06

### Added
- **SNMP checks** for switches, NAS units and other network kit: tick **SNMP** when adding or editing a device and enter its community (SNMP v2c, read-only). **Details** shows:
  - every physical port, with its description, speed and errors. Tick **Alert** on the ones that should always be up (uplinks, servers, access points);
  - PoE power against the budget, plus PoE faults, overloads and short circuits, on switches that support the standard PoE MIB, such as the Netgear GS516TP;
  - for a Buffalo TeraStation, disk status, SMART health, RAID arrays and fullness, and the NAS's own errors. A degraded or removed disk goes red;
  - restarts, shown amber for an hour.

  The SNMP client is built in, with no extra dependencies.

### Fixed
- Details tables on phones are now shown as tables that scroll sideways, rather than one value per line.

## 1.18.0 - 2026-11-06

### Added
- Computers outside their monitoring schedule that are switched on now show a half-green, half-grey dot and **On · off schedule**, instead of the same grey as one that's off. They're still not alerted. This shows in the list and in the Overview's At a glance.

## 1.17.1 - 2026-11-06

### Fixed
- Windows agent 1.0.12: reading the Security log could take minutes on computers with a large Security log. The agent asked Windows for "these event IDs since the last run", and because the event log has no index, Windows read the whole log to answer, twice per run. The agent now reads each log (Security, System and Application) backwards from the newest record and stops at the last record it saw, in one pass, so a run only reads what's new. Event descriptions are now only fetched for the events shown, not every match.

## 1.17.0 - 2026-11-06

### Added
- **Pause a whole tab**: in any tab other than All and Overview, **Pause all N in this tab** pauses every computer it shows in one go, with the same time limit and automatic resume as pausing one, e.g. for a site's patch night. With a search typed, it pauses just the computers shown (this also works on All). **Resume N paused** resumes them all early.

## 1.16.0 - 2026-11-06

### Added
- **Overview**: Rollcall now opens on an Overview tab instead of the list. It shows:
  - tiles for computers, up, needing attention, down, paused or off, and agents reporting;
  - an **Alerts** list of everything that isn't green, worst and newest first;
  - an **At a glance** grid of every computer.

  Clicking an agent alert opens that server's Details on the right tab, for example a stopped service on Services, low disk space on Storage, or a failed backup on Backups. Ping and service-check alerts open the list filtered to that computer. Clicking a tile opens the matching list tab. The Overview tab's badge shows how many alerts there are.

### Fixed
- The Agents button showed a red "0" badge when no servers were waiting for approval.

## 1.15.1 - 2026-11-06

### Fixed
- Windows agent 1.0.11: Veeam Backup for Microsoft 365 jobs were missing from Backups most of the time on Windows PowerShell 5.1. They were shown for one report, then lost for the next 30 minutes while the agent reused its cached copy.

- Windows agent: a problem reading Microsoft 365 jobs (module not found, or `Get-VBOJob` failing) now shows as an agent error in Details instead of the jobs silently not appearing, and no longer affects Backup & Replication jobs. If the module isn't found by name, the agent also looks for it under `Program Files\Veeam`.

## 1.15.0 - 2026-11-06

### Added
- **Automatic agent updates** (Windows agent 1.0.10, Linux agent 1.0.6). Turn on **Update Windows/Linux agents automatically** under Agents, or use **Update** next to one server. At its next report an older agent downloads the add-on's copy, checks it is signed with its own token, is the version offered and newer, and parses, then replaces itself, keeping the old copy as `.old`. Off by default; agents never downgrade.

### Changed
- `-Install` / `--install` no longer replaces an installed agent with an older copy (e.g. a Group Policy startup script pointing at an old file on a share).

## 1.14.1 - 2026-11-06

### Changed
- Microsoft Defender's status moved from the Roles tab to the Security tab in Details, alongside Defender detections, failed logons and security events. The Defender check card on the Overview now jumps there.

## 1.14.0 - 2026-11-06

### Added
- **Veeam backups** (Windows agent 1.0.9). A **Backups** check and Details tab for Veeam Backup & Replication (every job's result from the Veeam Backup event log) and Veeam Backup for Microsoft 365 (job status from its PowerShell module, every 30 minutes). A failed job is red with one notification per failed run; warnings and retried failures are amber; a job that hasn't succeeded for well over its usual interval is amber with one "backup overdue" notification; a Microsoft 365 job past its scheduled run is amber. Jobs can be ignored individually.

### Fixed
- Windows agent: dates kept in its state file could be read back in the wrong format under PowerShell 7 (AMD RAID "since" times).

## 1.13.0 - 2026-11-05

### Added
- **"Whenever it's switched on"** monitoring mode, for computers that are usually off (cold storage, monthly backups). Off is normal: shown as **Off**, never alerted, and not counted against uptime. While it's on, it and its checks and agent are monitored as usual.

- **Never alert for this computer**: no notifications of any kind for it, while the dashboard, entities and events still show its real status. Marked 🔕 on the dashboard. Works with any schedule.

## 1.12.0 - 2026-11-05

### Added
- **Immich update alerts** (Linux agent 1.0.5). When a newer Immich release is out, the Immich check turns amber and you get one notification per release with a link to its release notes. The newest version comes from Immich's own version check (API key with `systemMetadata.read`), or from GitHub every 6 hours. Details shows "vX available" next to the running version; Ignore there stops flagging Immich updates (`update:immich`).

Update the Linux agent to get this: download it again from **Agents** and run `--install` again.

## 1.11.0 - 2026-11-04

### Added
- **Acknowledge** for the Events and Security checks' 24-hour amber. It turns them green without ignoring anything: acknowledged items stay listed (greyed), and anything new afterwards turns the check amber again. Available on the check's card in Details → Overview and at the top of the Events and Security tabs, with who acknowledged it and when, and Undo. Admins only.

## 1.10.3 - 2026-11-04

### Fixed
- On phones, scrolling past the end of a window (Details, Edit, Agents and the others) carried on scrolling the server list behind it. The page behind a window now stays still while it's open.

## 1.10.2 - 2026-11-04

### Fixed
- In server Details, scrolled content showed above the tab bar. The tabs now sit outside the scrolling area, under the server's name, and the Details window keeps one size so it doesn't jump when you switch tabs.

## 1.10.1 - 2026-11-04

### Changed
- **Server Details has tabs**: Overview (checks, system, roles), Storage (disks, storage health, hardware), Services (services, IIS, containers), Roles (AD, DHCP, Hyper-V, printers, RDS, Defender, Immich; "Apps" on Linux), Events ("Journal" on Linux), Security and Agent (ignored items, run timings, warnings). Tabs only appear when they have something in them, and show a badge for checks needing attention. The open tab is kept when you refresh.

- The check cards on the Overview are clickable: each opens its tab and scrolls to its section.

- The Hardware Log row in Details no longer looks like a fault, and RAID controllers are labelled as such.

## 1.10.0 - 2026-11-04

### Added
- **Dell PERC and server hardware via OpenManage** (Windows agent 1.0.8). Where OMSA's `omreport` is installed, the Storage check covers every PERC controller, virtual disk and physical disk (degraded or failed is red; rebuilding or predicted failure is amber), and a new **Hardware** check covers OMSA's chassis health: power supplies, fans, temperatures, voltages, memory, batteries and intrusion. Both show in Details.

- **AMD RAIDXpert2 arrays** (Windows agent 1.0.8), worked out from its "AMD RAID API" events in the System log: critical is red, rebuilding amber with progress, and recent disk drop-outs, timeouts and bad-sector remaps amber. The array state is kept between runs.

Update the Windows agent to get these.

## 1.9.3 - 2026-11-02

### Fixed
- An agent could attach to the wrong dashboard entry when the server also holds another monitored address, such as an Exchange DAG or failover-cluster IP on whichever node owns it: the agent's checks showed on the DAG entry and not on the server. Agents are now matched by name before IP (and, by IP, their primary address first). An agent already attached by IP to an entry that isn't its server moves to the entry with its name at the next start or report, and the leftover agent sensors on the other entry are removed.

- Log messages say "agent" rather than "Windows agent", since they cover Linux agents too.

## 1.9.2 - 2026-11-02

### Changed
- **Security rating 8 (second attempt).** Adds an AppArmor profile based on Home Assistant's example for add-ons that start with s6-overlay, so start-up is allowed this time. It keeps Rollcall within its container: no mounting, no tracing other processes, no extra capabilities beyond ordinary file ownership. If the add-on doesn't start after this update, install 1.9.1 again (it has no profile).

## 1.9.1 - 2026-11-02

### Fixed
- 1.9.0 wouldn't start: its new AppArmor profile blocked the container's start-up program (s6-overlay, `/run/s6/basedir/bin/init: Permission denied`). The profile is removed for now; the security rating is 7 instead of 8. Dropping the `NET_RAW` privilege (the other part of 1.9.0's change) stays.

## 1.9.0 - 2026-11-02

### Changed
- **Agents page** reorganised: the address agents report to, then side-by-side Windows and Linux sections with the same layout (requirements, download, install, options, update, remove, troubleshoot).

- **Security rating up from 6 to 8.** The add-on no longer asks for the `NET_RAW` privilege (ping uses unprivileged ICMP sockets) and now has its own AppArmor profile, which limits what it can run and where it can write.

### Added
- If a system doesn't allow unprivileged ping, Rollcall logs it, says so on the dashboard, and checks hosts over TCP instead (up if any common port, or one of the host's service-check ports, answers or refuses).

## 1.8.1 - 2026-11-02

### Fixed
- For a moment after the page loaded, view-only users could see and click admin buttons (Agents, Export / import, Add computer, Reset all uptime) until their permissions arrived. The page now starts view-only and only shows admin controls once the add-on confirms the user can make changes; if that check fails, it stays view-only. Any admin dialog that's open is closed if the user turns out to be view-only. The add-on already refused those actions for view-only users (HTTP 403), so no data or settings were exposed.

## 1.8.0 - 2026-11-02

### Added
- **Storage health check** (Windows agent 1.0.7, Linux agent 1.0.4). Red when a disk in a software RAID fails: Windows mirrored or RAID-5 volumes on dynamic disks with failed redundancy, missing dynamic disks, degraded Storage Spaces, unhealthy physical disks; Linux mdadm arrays that are degraded or have a failed member, and ZFS pools that aren't ONLINE. Amber for a disk predicting failure (SMART) or an array that's rebuilding. Details has a **Storage health** section, and items can be ignored (`storage:E:`).

### Fixed
- Opening a server's Details briefly showed the previous server's name and agent version until the new details loaded.

Update the agents to get the Storage check: download them again from **Agents** (Windows: replace the script on the share or run it again with MECM; Linux: run `--install` again).

## 1.7.0 - 2026-11-02

### Added
- **Monitoring schedules.** A computer can be monitored only at set times (Edit → Monitoring schedule): one or more windows of days and times, which can run past midnight. Outside them it shows as **Off schedule** and nothing alerts; it's still pinged, and the time doesn't count against uptime. When a window opens it shows **Starting up** for an allowance you choose (15 minutes by default) before a down alert. Times follow Home Assistant's time zone and daylight saving.

- Off-schedule computers have their own count at the top and a tab condition (Status is Off schedule). The entity gains `off_schedule` and `schedule` attributes.

## 1.6.2 - 2026-11-02

### Fixed
- Importing an export failed with "Import failed (413)" when the file was more than a few MB. Home Assistant's ingress proxy rejects large uploads, so the dashboard now uploads the file in 1 MB pieces, showing progress, and imports it once it's all there. Existing export files work as they are.

## 1.6.1 - 2026-11-02

### Fixed
- 1.6.0's add-on description contained a colon that made `config.yaml` invalid, so Home Assistant couldn't read the add-on. Fixed.

- Documentation examples use `example.local` instead of a real domain. Install instructions are now for the GitHub repository.

## 1.6.0 - 2026-11-02

### Changed
- **Renamed to Rollcall.** The sidebar, dashboard, notifications and agent messages now say Rollcall. Internal names are unchanged: the add-on ID (`ping_monitor`), entity IDs (`sensor.ping_monitor_*`), agent file names, folders, scheduled task, systemd timer and port 8100, so existing automations and installed agents keep working without changes.

- Phone notifications use a "Rollcall" notification channel; on Android, set its sound or importance again if you'd customised the old "Ping Monitor" channel.

- Exports are named `rollcall-export-<date>.zip`. Exports from Ping Monitor import as before.

- Windows agent 1.0.6 and Linux agent 1.0.3: wording only. No need to redeploy.

## 1.5.0 - 2026-11-02

### Added
- **Export / import** (admins), to move everything to another install of the add-on, e.g. one installed from GitHub. The export is one zip with computers and checks, tabs, pauses, agent approvals and enrolment key, ignores and disk thresholds, last agent reports, uptime history and (optionally restored) the Configuration-tab settings. Import checks the file, replaces the data on that install, keeps what it replaced in `before_import_<date>/`, and restarts the add-on. Agents carry on reporting without being reinstalled.

## 1.4.0 - 2026-11-01

### Added
- **Home Assistant sensor checks.** Any HA sensor can be a check on a computer, e.g. a UniFi access point's CPU and memory from the UniFi Network integration: `CPU=ha:sensor.office_ap_cpu_utilization>90`. The condition describes the problem (`>` `>=` `<` `<=` `=` `!=`); without one, the sensor only needs to be available. The chip shows the current value.

- The Edit dialog can search Home Assistant's sensors and add one with a click, with sensible defaults (CPU and memory above 90%, temperature above 80).

## 1.3.1 - 2026-11-01

### Fixed
- A small vertical scrollbar appeared beside the tabs in Chrome even when they all fit. The tab bar now only scrolls sideways, and only when there are more tabs than fit.

## 1.3.0 - 2026-11-01

### Added
- **Tabs** on the dashboard. Built in: All, Needs attention, and Windows / Linux / No agent when you have a mix. Admins can add their own with **+ New tab**, built from conditions on name (begins with, contains, ends with, is, pattern…), hostname or IP, IP range (CIDR, ranges or wildcards), operating system, status, agent role, service check and 24-hour uptime, matching all or any. A live preview shows what matches.

- Each tab shows how many computers it holds and how many need attention. Tabs are shared by everyone and saved in `views.json`; each browser remembers its last tab.

## 1.2.4 - 2026-10-31

### Fixed
- Linux agent 1.0.2 ignores read errors from virtual floppy and CD drives (`fd0`, `sr0`), which VMs log when the drive is empty. They were being alerted as critical disk I/O errors. Errors on real disks are still alerted.

## 1.2.3 - 2026-10-31

### Added
- **UniFi OS Server** preset (`unifi-os-server`) for the self-hosted UniFi OS Server that replaces the old UniFi Network controller: web interface on https:11443 and device inform on 8080.

### Changed
- The two existing UniFi presets are renamed to make clear which is which: "UniFi Network, old controller (8443)" and "UniFi OS console, e.g. Cloud Key or UDM (443)".

## 1.2.2 - 2026-10-28

### Changed
- Linux agent 1.0.1 re-checks updates as soon as packages are installed or `apt update` runs, instead of waiting up to 6 hours, so the dashboard reflects an upgrade on the next report.

## 1.2.1 - 2026-10-28

### Fixed
- A newly approved Linux server showed "Windows: waiting for first report" until its first report arrived. It now shows "Linux: waiting for first report".

- The Immich API key instructions now list the permissions needed (`server.statistics`, `server.storage` and `job.read` or `queue.read`, on a key made by an admin) instead of "all permissions".

## 1.2.0 - 2026-10-28

### Added
- **Linux agent** (`pingmonitor-agent.py`, 1.0.0) for Ubuntu and other systemd Linux servers, built with Immich in mind. Download it from **Agents**, then `sudo python3 pingmonitor-agent.py --install`. It reports:
  - disk space per mount point, CPU, memory and load
  - Docker containers (stopped, unhealthy or restarting), key systemd services and failed units
  - Immich: API answering and version; with an API key, job queues (failed or paused) and library statistics
  - journal errors, with out-of-memory kills and disk/filesystem errors alerted straight away
  - failed SSH and sudo logins, users created or deleted, users added to groups
  - pending and security updates, last apt run, reboot required

- Details shows Docker containers, an Immich section and journal errors for Linux servers; the dashboard chip reads **Linux ✓**.

- Disk thresholds and Ignore work with Linux mount points (`disk:/srv/photos`).

### Changed
- The **Windows agents** button is now **Agents**, covering both, and the approved list shows each agent's OS.

## 1.1.4 - 2026-10-21

### Added
- Windows agent 1.0.5 times each part of its run and reports the total, CPU time and peak memory. Its log line now reads e.g. "run took 48 s; slowest: update history 41 s".

- Details has an **Agent run** section breaking down where the time went.

- The Agent check shows the run time and turns amber if a run takes longer than `agent_slow_seconds` (default 120; 0 turns this off).

### Changed
- The last-update date (Windows Update history and the installed-updates list, which can be slow, especially on Windows 10/11) is now worked out every 6 hours or after a restart, instead of every run, and reads the latest 100 history entries instead of 300.

- The agent doesn't ask workstations for Windows Server roles.

## 1.1.3 - 2026-10-21

### Fixed
- Pausing a server for maintenance didn't stop the Windows agent's "no report" check. During a reboot longer than `agent_stale_minutes` the Agent check went red, and the server showed as Degraded when the pause ended. The check is now skipped while paused, and after a pause ends (automatically or with Resume) the agent gets a full `agent_stale_minutes` to report again before it's flagged.

## 1.1.2 - 2026-10-20

### Fixed
- Reports from servers with a single disk were rejected (HTTP 500 in the agent log). PowerShell sends a one-item list as a bare object, and the add-on expected a list. The add-on now accepts either shape for every list in a report, so existing agents work without being redeployed.

- Windows agent 1.0.4 sends the disk list as a list even with one disk.

- If a report still can't be processed, the add-on logs the reason and keeps a copy (`agent_reports/failed-<id>.json`) for diagnosis.

## 1.1.1 - 2026-10-20

### Fixed
- IIS FTP sites showed as "Unknown". IIS's site list reports through the web service, which doesn't run FTP sites. Windows agent 1.0.3 reads an FTP-only site's real state from IIS's FTP settings, falling back to whether the FTP service is running.

- A site state of "Unknown" is no longer treated as a fault, so older agents don't raise false alerts.

- Details labels FTP sites as such.

## 1.1.0 - 2026-10-20

### Added
- **Ignore from the dashboard.** In a server's Details, admins can ignore stopped services, stopped IIS app pools and sites, printers, VMs, busy DHCP scopes, event IDs and whole disks, on that server or on all servers. Changes take effect immediately on the latest report and clear any related alert.

- **Per-disk thresholds.** Each disk can have its own amber and red % free levels; 0 turns a level off.

- An **Ignored on this server** list in Details, with **Apply to all servers** and **Stop ignoring**. Ignores from the Configuration tab are listed too.

- Settings are saved in `agent_settings.json` and removed when a server is deleted from the dashboard.

### Changed
- Disk status is worked out per volume against that volume's own thresholds.

- Events that are ignored after they arrive no longer keep the Events chip amber.

- After **Stop ignoring**, something that's still wrong goes red straight away instead of waiting for two more reports.

## 1.0.3 - 2026-10-20

### Fixed
- Windows agent 1.0.2: "last update installed" could be years out on UK-locale servers. The installed-updates list (`Get-HotFix`) stores dates in US format, and they were misread or dropped. The agent now takes the newest of Windows Update history (includes MECM/WSUS installs, excludes Defender definition updates), the Setup event log's servicing entries, and the installed-updates list with its dates parsed correctly.

### Added
- The agent reports the OS build including the update revision (e.g. 10.0.20348.2762), shown in Details and in the Updates check when no date is available.

- Details shows where the last-update date came from.

- `agent_patch_days: 0` turns off the "not updated for N days" warning; a pending reboot is still flagged.

## 1.0.2 - 2026-10-20

### Added
- Windows agent 1.0.1: new `-Action` parameter (`Install`, `Uninstall`, `Report`) for tools that can't pass switch parameters, such as MECM Run Scripts.

- MECM deployment steps in the Windows agents dialog and the README.

### Fixed
- `-Install` now works when the script is run without a file on disk (e.g. as a script block), by writing the script out itself.

## 1.0.1 - 2026-10-20

### Fixed
- After an update, browsers could keep showing the previous version of the dashboard (e.g. no Windows agents button) until a hard refresh. The page and API responses are now marked not to be cached.

## 1.0.0 - 2026-10-20

### Added
- **Windows agent.** One PowerShell script for every server (`PingMonitorAgent.ps1`, downloaded from the dashboard with the address and enrolment key built in). It runs every 5 minutes as a SYSTEM scheduled task, installs itself with `-Install`, and can be deployed by GPO.
  - **Role discovery** on each run: DC, DNS, DHCP, file, DFS, print, IIS, RDS roles, Hyper-V, WSUS, AD CS, AD FS, NPS, SQL Server, Exchange, SharePoint and Veeam. Each role's automatic services are watched.
  - **Checks:** disk space, role services, other stopped automatic services, updates and pending reboot, IIS app pools and sites, AD replication and SYSVOL/NETLOGON, DHCP scope usage, Hyper-V VM state, shared printers, Microsoft Defender, failed-logon bursts, and a stale-agent alarm.
  - **Instant alerts** for account lockouts, account creation and deletion, security group additions, audit policy changes, Security log cleared, unexpected shutdowns and crashes, disk/NTFS errors, Critical events, and Defender detections.
  - **Details** view per server: system info, roles, disks, services, role health, 24 h of errors and (admins only) security events.
  - **Sensors** for every agent check, plus CPU, memory and per-disk free space for HA graphs.

- **Windows agents** admin dialog: download the script, approve or reject servers, revoke, rotate the enrolment key, see the last report and agent version.

- Approved servers are added to the dashboard automatically, or matched to an existing entry by name or IP.

- Agent API on port 8100, with optional HTTPS using Home Assistant's certificates.

- New options: `agent_stale_minutes`, `agent_disk_warn`, `agent_disk_crit`, `agent_failed_logons`, `agent_patch_days`, `agent_event_alerts`, `agent_security_alerts`, `agent_event_watch`, `agent_security_alert_ids`, `agent_watch_services`, `agent_ignore`, `agent_auto_add`, `agent_ssl`, `agent_certfile`, `agent_keyfile`.

### Changed
- Dashboard rows show one "Windows ✓" chip for an agent's healthy checks and list only the ones that need attention.

- The Degraded note lists agent check names; the full reasons are in Details.

- Deleting a computer also revokes its Windows agent.

## 0.9.0 - 2026-10-19

### Added
- The Ping Monitor sidebar panel is now visible to all Home Assistant users, not only admins (`panel_admin: false`).

- **View-only mode for non-admins.** They see status, services and uptime, and can use "Check now", but can't add, edit, delete, pause, resume or reset. The add-on enforces this itself, not just by hiding buttons, because HA doesn't stop non-admins opening an add-on's page by URL.

- Admins are identified from Home Assistant's user list, matched to the signed-in user that HA's ingress passes to the add-on.

- New option `editors`: HA usernames or display names of non-admins who may also make changes.

- New option `admin_only_changes` (default on). Turn it off to let anyone who can open the panel make changes.

- Blocked change attempts are logged with the user's name.

## 0.8.0 - 2026-10-18

### Added
- 59 more service presets, bringing the total to 79, in 11 groups:
  - **Windows & Microsoft:** LDAPS, AD FS, Certificate Services, ConfigMgr/SCCM, KMS, WinRM, Veeam.
  - **Databases:** MySQL/MariaDB, PostgreSQL, MongoDB, Redis, Oracle, Elasticsearch, InfluxDB.
  - **Mail & files:** SMTP, IMAPS, POP3S, FTP, Nextcloud.
  - **Remote access:** VNC, Telnet (SSH moved here).
  - **Virtualisation & storage:** Proxmox VE and Backup Server, ESXi, vCenter, Synology, QNAP, TrueNAS, Unraid, Portainer.
  - **Network & infrastructure:** Pi-hole, AdGuard Home, Nginx Proxy Manager, Squid, network printers, IP cameras/NVRs (RTSP).
  - **Home & automation:** Home Assistant, Node-RED, MQTT, Frigate, Vaultwarden, Paperless-ngx, Uptime Kuma.
  - **Media:** Emby, Audiobookshelf, Navidrome, Tautulli, Overseerr/Jellyseerr.
  - **Downloads:** Sonarr, Radarr, Lidarr, Prowlarr, SABnzbd, qBittorrent, Transmission.
  - **Monitoring & development:** Grafana, Prometheus, Gitea/Forgejo, Jenkins.
  - Apps with a health or status endpoint are checked through it; the rest by their default port.

- Search box in the Add/Edit form to find a preset by name or common alias (e.g. "sccm", "mariadb", "pve").

- A "Selected:" line in the form listing what's ticked, including anything hidden by the search.

### Changed
- Preset descriptions in the form are shorter (e.g. "TCP 1433" rather than "SQL 1433").

## 0.7.1 - 2026-10-18

### Fixed
- HTTPS checks against older devices (e.g. Dell iDRAC 6) showed Degraded even though the web page worked. HTTPS checks now accept TLS 1.0, old ciphers, small (1024-bit) keys and legacy renegotiation.

- The Plex preset failed when Plex is set to require secure connections. `http:PORT` and `https:PORT` checks now try the other protocol when the port answers but not with the expected one, and remember which works ("via https" on the chip).

- Web checks no longer fail on devices that send malformed HTTP headers. Only the status line is read.

### Added
- `idrac` preset (also `ilo`, `bmc`): HTTPS on 443, listed as "Dell iDRAC / server BMC" in the Add/Edit form.

- The Degraded note on the dashboard now shows why each service failed (e.g. "OWA: HTTP 503").

## 0.7.0 - 2026-10-18

### Added
- **Add computer** button and an **Edit** button on each row, opening a form with:
  - name and IP/hostname fields
  - a checkbox for every service preset, grouped and showing the ports each one checks
  - custom check fields, with format hints and a clear error if one isn't valid
  - Delete and Reset uptime for that computer

- Changes take effect immediately, without restarting the add-on.

- Deleting a computer also removes its history, bell notifications and HA sensors.

### Changed
- The computer list is now stored in the add-on's data folder (`hosts.json`) and managed on the dashboard.

- Hosts in the Configuration tab are imported on start (matched by name), then that option is cleared. Hosts already imported are never re-applied, so they can't undo dashboard edits.

- The per-row "Reset" button has moved into the Edit form, making room for "Edit".

## 0.6.0 - 2026-10-18

### Added
- **Service checks.** Each host can have a `checks:` list of presets or custom checks.
  - Presets: `dc`, `dns`, `ldap`, `sql`, `iis`, `iis-https`, `sharepoint`, `exchange`, `wsus`, `fileserver`/`smb`, `rds`/`rdp`, `immich`, `jellyfin`, `plex`, `unifi`, `unifi-os`, `ssh`.
  - Custom: `tcp:PORT`, `http:PORT/path`, `https:PORT/path`, a full URL, and an optional `Label=` prefix.
  - Web checks pass on any response below 500, so a 401 (Windows auth) or a redirect to a login page counts as up. Certificates aren't verified.

- **Degraded** status (orange): the computer pings but a service has failed twice in a row.

- Per-service alerts ("🟠 SQL01: SQL is down" / "🟢 … is back up") and bell notifications, each with its own phone tag.

- Service chips on each dashboard row. Hover for target, error detail, latency and 24h uptime. The filter box also matches service names.

- `sensor.ping_monitor_<host>_<service>` for every service, plus a `services` attribute on each computer sensor.

- `ping_monitor_service_changed` event.

- New option `service_timeout` (default 5 seconds).

### Changed
- When a whole computer goes down you get a single "down" alert. Its services reset and re-check once it's back, instead of each sending its own alert.

- Pausing a computer also pauses its service checks.

- Resetting a computer's uptime also clears its services' history.

## 0.5.0 - 2026-10-18

### Added
- Tapping a phone notification now opens the Ping Monitor dashboard instead of the default HA page. The add-on finds its own sidebar path automatically.

- New option `notification_url` to send taps somewhere else (for example `/lovelace/servers`). Leave it blank for the automatic path.

- Phone notifications are tagged per computer, so a "back up" message replaces that computer's "down" alert instead of stacking.

- Phone notifications are grouped and use their own "Ping Monitor" notification channel on Android, so the sound and priority can be set separately in the phone's notification settings.

### Changed
- Recovery messages show seconds for outages under a minute (previously "after 0m").

- The add-on now requests Supervisor API access (`hassio_api`) to look up its own slug.

### Notes
- Companion app extras are only added for `mobile_app_*` services; other notify services get plain title and message as before.

## 0.4.0 - 2026-10-18

### Added
- **Pause** button on each row (maintenance mode), for reboots and planned work.
  - The host keeps being pinged but shows blue "Paused" and sends no alerts.
  - Monitoring resumes automatically once the host has stopped replying and then replies again, with a "back online" message if `notify_recovery` is on.
  - If it isn't back within the time limit, it goes straight to red and alerts. If it never went down (a quick reboot between checks), it resumes quietly.
  - **Resume** button to end a pause early. The amber/red count starts fresh.
  - Pauses survive an add-on restart.

- New option `maintenance_minutes` (default 30): the default time limit offered when pausing.

- Pause time is left out of the uptime % and shows blue in the 24h strip.

- Sensors report state `maintenance` and a `maintenance_until` attribute.

## 0.3.0 - 2026-10-18

### Added
- "Reset all uptime" button on the dashboard, which clears the check history for every host.

- "Reset" button on each row, which clears history for that host only.

- Both ask for confirmation. Current status is kept; uptime % and the 24h strip start again from the next check, and the HA sensors are updated straight away.

## 0.2.1 - 2026-10-18

### Fixed
- Dashboard header showed the check interval rounded to whole minutes (30 seconds displayed as "1 min"). It now shows the exact interval, plus the retry interval when that differs.

## 0.2.0 - 2026-10-18

### Added
- Sortable columns on the dashboard. Click a header to sort ascending, click again for descending.
  - Names sort naturally (PC2 before PC10) and ignore case.
  - IP addresses sort numerically.
  - Hosts with no value yet (for example, no uptime) always sort last.

- The chosen sort order is remembered between visits.

- A "Sort" dropdown on narrow screens, where column headers are hidden.

## 0.1.0 - 2026-10-18

### Added
- Initial release.

- Pings a configurable list of hosts (IP or hostname) on a schedule. The default is every 5 minutes.

- Status per host: green (up), amber (one missed check), red (two or more missed checks in a row).

- Separate retry interval for the re-check after a miss.

- Ingress dashboard in the HA sidebar showing status, name, IP, 24h uptime %, latency, last check, time since last change, a 24-hour history strip and a "Check now" button.

- `sensor.ping_monitor_<name>` per host, with IP, uptime, latency and timestamps as attributes. Republished every 60 seconds so sensors return quickly after an HA restart.

- Notifications through any `notify` services when a host goes red, and optionally when it recovers.

- Persistent notification in HA while a host is red, cleared on recovery.

- `ping_monitor_status_changed` event on every status change, for use in automations.

- Check history stored in SQLite, kept for a configurable number of days. Last known status is restored on restart without re-sending alerts.
