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

## Commits

- Commit as `shoey79 <55582766+shoey79@users.noreply.github.com>`, signed with the owner's Rollcall GPG key
  (now 45990661D0DBBB8A9EF54516602390EE2F292CA1, made 20 Dec; the key before it was lost when a workspace was rebuilt
  on 18 Dec, so 33 commits from 18-20 Dec went out as "Claude", signed with the workspace's own key).
- The key lives only in the workspace. Before the first commit of a session, check `git config user.name`
  and that the key is there. If it isn't, ask the owner before committing: he can attach his copy, or a new key is made
  and he adds it to GitHub. Never fall back to the workspace's default identity without telling him.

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

- Media apps read through the agent go amber "waiting for the agent to read it (at its next report)" after every
  Rollcall restart/update, clearing in a few minutes (owner, 25 Dec, screenshot: Sonarr, Radarr, Lidarr, SABnzbd, Ombi).
  Likely Host.ma_agent (the agents' last answers) is memory only: keep it across restarts, or treat "no answer yet since
  start" as unknown (grey, no alert) for MEDIA_STALE after start rather than amber.

## Requested features (not started)

Owner, 26 Dec ("I quite like them all"), from Claude's list (1-3 and 6 built, see below). Still to do:
4. Scheduled actions: recurring actions on a tab/group at a time (browsers, WordPress, winget apps, restart in window).
5. Monthly report: uptime, patching, backups, certificates, vulnerabilities, changes; emailed PDF on the 1st.
7. Outbound webhooks (Teams, ntfy, Slack, generic) as another alert channel, for when Home Assistant itself is down.
8. Read-only status page for staff (Email, RD servers, site links), with Self Service's access model.

## Built, waiting for release

Built and tested on a branch, in CHANGELOG.md under "Unreleased". Show the owner the test results before
releasing; remove each line once it's released. Built changes waiting for release are kept on the `pending` branch;
main stays the released version.

**The owner runs `pending` himself** (since 11 Dec): his Home Assistant installs the add-on from
`https://github.com/shoey79/rollcall#pending`, so every push to pending reaches his Rollcall and, through it, his
agents (staged rollout as usual). So:
- **CI's real-Mac job** (owner, 26 Dec: slow) runs only when the Mac agent or its tests changed since pending (or a push
  touches them), and for pull requests and the weekly run. `gh workflow run tests.yml --ref <branch> -f mac=yes` forces it.
- **Never force-push or rewrite `pending`.** Home Assistant's copy of the repository may stop updating. Everything
  reaches main through pending, so main only ever fast-forwards to it: no rebase needed.
- **Only push code to pending once the full local suite and GitHub CI (`gh workflow run tests.yml --ref pending`, on
  a work branch first if needed) have passed.** Notes-only commits (CLAUDE.md) are fine any time.
- **Test builds get their own version** so Home Assistant offers them: `config.yaml` version
  `<next release>-test.N` (e.g. `1.130.0-test.1`, then `-test.2`), bumped with each push that changes the add-on or an
  agent. Home Assistant (AwesomeVersion, semver) orders 1.129.0 < 1.130.0-test.1 < -test.2 < -test.10 < 1.130.0.
  Agent versions go up as normal with each change. Tell the owner the test number when one goes out.
- **At release:** the release commit on pending renames "Unreleased" to "X.Y.0 - date", sets the version to `X.Y.0`
  and clears this list. No full suite or CI wait for it (owner, 12 Dec): the code is what was tested before each
  test build and then run by the owner from pending. Instead a quick local check: `git diff` of the release commit
  touches only config.yaml's version, CHANGELOG.md and CLAUDE.md; config.yaml parses with version `X.Y.0` (no
  `-test`); CHANGELOG.md has "## X.Y.0 - date" and no "## Unreleased". If anything else is in the commit, run the full
  suite and CI as for a test build. Then push pending and push pending:main (a fast-forward).

- 1.144.0-test.1 (owner, 26 Dec): Overview email/firewall rows carry "logs"
  (mail/attack) and "q" (sender/address); ovGenRow data-ovlogs/data-ovq; ovJump opens openLogs with logView/logQ.
  Get more from Rollcall (checklist.py): _os() (macos/openwrt/freebsd for shell agents), mac in service/autoupdate,
  rows selfservice (open "selfservice" -> ssBtn), appupdates, compromise, samepc (open "samepc" -> Home's Same PC? panel);
  NEW_IN for them.
  WordPress updates (owner, 26 Dec: "go with recommended way"; Windows agent 2.1.13): wpupdate.py (zip_url: plugin/theme
  downloads.wordpress.org, core release/wordpress-V-no-content.zip; verify against plugin-checksums sha256 / core
  checksums md5, themes none; resolve caches a day; target() from the agent's list), action wp_update (now; WP_FIELDS
  dir/kind/slug/name/from/to/url/sha256 signed; dedupe by dir+kind+slug); agent Get-WpKnownSites (state.json, actions run
  in their own process), Get-WpItemVersion, Get-WpSiteUrl (IIS binding, 127.0.0.1 + Host), Test-WpSite, Invoke-ActWpUpdate
  (stage .rollcall-new-*, .maintenance, swap via .rollcall-old-* sibling, rollback if it loaded before and not after,
  keep a copy in DataPath\wp-backup a day, wp-rescan flag). Page: wpBtn/Update all, wpUpdateAsk, appAsk sendMany.
  tests/test_wp_update.py (also in the Windows CI job).
  Software changes check (owner, 26 Dec: AppLocker-blocked uninstall only on the Software list): Monitor.software_change_check
  (SOFTWARE_ONLY actions failed in SOFT_FAIL_DAYS 7, newest per target, cleared by a later done; ids for the ack), key
  "softchanges", JUMP software.
  1.144.0-test.2: wpupdate.resolve and starlink read the whole answer (iter_chunked; content.read(n) only gives what's
  arrived), zip checked for "PK".
  Not yet tested (owner: hold testing until he says): Actions dialog actRefresh button + actWhen, actPoll every 10 s while
  sent/waiting/running and open (quiet: only #actHist redrawn when actPick set), actHistHtml split out.
  Per day lists newest first (fw.per_day and elog v.per_day .slice().reverse() in the page; API stays oldest first).
  Classic look retired (owner, 26 Dec): body always has ui-new; cl-only/nl-only, the uiseg switch, "Try the new look",
  newLook() branches, the classic tiles and dbTile removed; uiprefs.get(uid) always style "new" (an old page's style
  checked then not kept); ui_style gone from config.yaml, en.yaml, settingslib, main.DEFAULTS, DOCS ("The layout") and
  README. test_new_look updated (test_classic_is_gone, test_the_dashboard_in_a_browser). Other browser tests that
  expected classic (#tabs .tab, tiles) may need updating when the suite runs.
  Shared blips + Ignore single missed checks (owner, 26 Dec, Smart IR receivers): blips.py (note_miss of single misses,
  links = LINK_MIN 3 co-misses within blip_window (interval+30, max 900) in a week, groups, mark_blip; blips.json);
  Monitor.check: prev_fails/prev_since; first miss held (h.miss_held) when ignore_one or in a group: status kept, retry,
  no services; fails shifted by one (amber at 2, red at 3); ignore_one stores MAINT_OK (set_ok back to 0 if still down);
  shared_blip() at recovery marks this and partners' misses MAINT_OK (Store.set_ok, pending or saved). blip_view
  (details "blips"), blips_overview (snap "blips"), page blipsHtml/blipBox, Edit fIgnoreOne. tests/test_shared_blips.py.
  Found by screenshots: renderSide's logo came from the classic h1 (now LOGO_SVG); fIgnoreOne sits above fNoAlerts;
  blipBox also on plain devices' pages (renderOverview).
  Top three (owner, 26 Dec: "Build the top three now"; UniFi login "Both"):
  UniFi: unifi.py (read: API key via /proxy/network/integration/v1 sites/devices/clients/statistics, and/or local account
  /api/auth/login (or /api/login, stand-alone) + stat/device, stat/sta, stat/event; "both" adds events and client details;
  changes() restarts/offline/back/channel between readings; merge_history a day; evaluate red with a device offline;
  find_client, explain for blips). Preset unifi-api ("unifi:device", kind unifi); Host un_url/un_site/un_key/un_user/
  un_pass/un_data/un_hist; key and password cleared when the address changes (jellyfin same_server); unifi_check,
  wifi_of(h) ("wifi" in the view), unifi_unknown, blip_reason (blip_note, blips_overview/blip_view "why"). Page: unifiBox
  in Edit, UniFi tab (openUnifi: devices, last 24 h, clients not monitored with Add), wifiBox on device pages.
  Acknowledge/escalate: escalate.py Alerts (escalate.json: open red tags, acked, escalated); notify() records red/ok and
  adds data.actions [{action "RC_ACK|<tag>", title Acknowledge}] for mobile_app; escalate_due every 30 s (closes tags no
  longer red via tag_red; sends once to escalate_services after escalate_minutes); ack_alerts replaces phones'
  notification (same tag) with "Acknowledged by"; phone_actions_loop subscribes to mobile_app_notification_action over
  the HA websocket (user from context.user_id). POST /api/hosts/{key}/alert-ack; snap alerts_open; page openAlertsOf,
  data-alertseen button and "acknowledged by"/"escalated" on alert rows. Settings escalate_minutes, escalate_services.
  GPO changes (Windows agent 2.1.14): Get-GpoChanges on DCs (5136 versionNumber/displayName/flags add, gPLink add, 5137,
  5141; one line per GPO+kind+minute; auditpol GUID 0CCE923C daily) -> checks.gpo_changes {audit, items}; agents.py
  normalize + gpo_changes_state (WARN 24 h unless acked or agent_gpo_alert off); main._track_gpo keeps 30 days in
  agent_settings hosts[key].gpo_changes (_rx), _host_settings gpo_changes/gpo_ack, TIME_ACK "gpochanges"; page: Domain
  tab section "Group Policy changes", JUMP gpochanges. tests/test_unifi_escalate_gpo.py (pwsh test of Get-GpoChanges).
  #6 Privileged access (owner, 26 Dec: "Can you also do #6"): agents.privileged_state (admin_changes "added" + priv_events,
  24 h after priv_ack, one line per account when the event and the group list agree, ignore admin:ACCOUNT; CRIT on
  servers if agent_priv_alert red, WARN on workstations or amber, OK off), check "privileged"; PRIV_GROUPS, priv_group,
  PRIV_EVENT_IDS 4728/4732/4756; main._track_priv_events (security items for privileged groups, sec filters applied, by
  SYSTEM skipped) -> hs.priv_events 30 days; domain_state priv_level follows the setting (CRIT for privileged groups when
  red). Setting agent_priv_alert red|amber|off; TIME_ACK "privileged"; page: Security tab "Privileged access" with
  ackBar, JUMP privileged, Ignore kind "admin". tests/test_privileged.py.
  After test.3 (not yet tested): Settings app_update_allow tick boxes: Monitor.winget_found (Windows agents' apps with
  one clear winget match, machine-wide only: id, name, devices, behind, latest; cached by software hashes) in settings
  meta winget_found + app_update_default; page appPickField/appPickValue (empty list shows the defaults ticked).
  appupdate: VCRedist x64 and x86 in CATALOG (installed_as now "|" alternatives with * : old "2015-...(x64)" and new
  "v14 Redistributable (x64)" names) and DEFAULT_ALLOW.
  Search anything (owner, 26 Dec): search.py fields(h, agent, report, hw, sw, wifi) -> (where, text); match (every word
  somewhere, up to 3 "where"); Monitor.search_all (cached per host by report/hw/sw hashes), GET /api/search?q=; page
  textMatch also agent hw_vendor/hw_model/serial/os/users, deepSearch from askSearch (350 ms after typing), searchWhy line
  "🔎 where: text" in the Name cell, row sig includes the hit. tests/test_search_all.py.
  Edit: haRemoveBtn beside added HA sensors/readings (haSearch and rdLoad), data-harm removes #customList rows with
  ha:/reading:<id> (exact id).
  appupdate.choose(text, arch, package_id): package id ending .x64/.x86 sets the kind; a 64-bit copy may use a lone x86
  installer (VSTOR's bootstrapper); a lone x64 installer never for a 32-bit copy (VLC).
  Phone patches (owner, 26 Dec, "put 2&2 together"): firmware.py (samsung: doc.samsungmobile.com/<model>/<CSC>/doc.html ->
  <model>/<id>/eng.html, samsung_releases parses Build Number / Android version / Release Date / Security patch level;
  CSC from Host.fw_region (Edit, fFwRegion in haDevBox) or DEFAULT_CSCS BTU, EUX, DBT, XEU, XAA; android: asb-overview
  newest YYYY-MM-05 not after this month; Lookups cache 12 h, errors 1 h). hadev_check: phones (a Security patch tile)
  get phone.updates (tile "Update available"/"Newest for it", item warn after UPDATE_GRACE_DAYS 7 for Samsung or >35
  days behind the bulletin). Page haTileLink for tile url. tests/test_phone_patches.py.
