"""The add-on's settings (the Configuration tab's options) as the dashboard's Settings dialog shows them.

Each field mirrors its entry in config.yaml's `schema:` (types and ranges) and its name and
description in translations/en.yaml; tests/test_settings.py checks they stay in step. `hosts` is
left out on purpose: devices are managed on the dashboard.
"""
from __future__ import annotations

import re

import eventlogs
import iprange

# The dialog's tabs, then the titled sections within each, in order: (key, tab, title, a line on what it's for).
GROUPS = [
    ("checks", "Checking"),
    ("alerts", "Alerts"),
    ("agents", "Agents"),
    ("vulns", "Vulnerabilities and software"),
    ("limits", "Device limits"),
    ("hints", "AI hints"),
    ("access", "Dashboard and access"),
]
SECTIONS = [
    ("timing", "checks", "How often", "How often devices and services are checked, and how long a check waits for an answer."),
    ("history", "checks", "History and graphs", "How long check results and readings are kept."),
    ("maint", "checks", "Maintenance", "How long Pause lasts unless you choose otherwise."),
    ("internet", "checks", "Internet access", "For a network without the internet: nothing is downloaded, and nothing warns that it can't be."),
    ("phone", "alerts", "Phone and Home Assistant", "Notifications to your phone through the Home Assistant app, and in Home Assistant itself."),
    ("voice", "alerts", "Voice announcements", "Short spoken alerts on speakers (Alexa, Google, Sonos, Home Assistant Voice), for the devices you choose, at the times you choose."),
    ("email", "alerts", "Email", "Alerts by email, through your own mail server or Microsoft 365."),
    ("joining", "agents", "Joining and reporting", "New agents, and when one that's gone quiet or slow counts as a problem."),
    ("service", "agents", "Agent service and relays", "A connection each chosen device keeps open to Rollcall, for faster alerts, Restarting rather than down, and Check now. A device running it can also be a relay: choose it under Checked from in the Edit of each device on its network that Home Assistant can't reach."),
    ("wireguard", "agents", "Remote PCs over WireGuard", "For computers away from your network (family, friends): each gets its own WireGuard key and reports through WireGuard (Home Assistant's add-on, or your own WireGuard server), so the agent port stays closed to the internet. Make each PC's installer under Manage, Agents."),
    ("port", "agents", "Agent port", "How agents reach Rollcall: plain HTTP, Rollcall's own HTTPS (Manage, Agents), or your own certificate here."),
    ("resources", "agents", "Disks, memory and CPU", "When disks, memory or CPU go amber or red. Each device can have its own disk limits in its details."),
    ("services", "agents", "Services", "Services to watch on every device, and things never to alert on."),
    ("roles", "agents", "Updates and server roles", "Windows updates, SQL Server backups, Exchange queues and time sync."),
    ("action1", "agents", "Action1", "Patch status from Action1 (action1.com), with an API key: critical updates waiting, endpoints Action1 hasn't heard from, and devices it doesn't know."),
    ("events", "agents", "Event and security logs", "Which event log entries and security events alert."),
    ("protect", "agents", "LAPS, BitLocker and key ages", "How each device is protected, and how old the domain's and websites' keys may get."),
    ("sfc", "agents", "System file check (Windows)", "Whether Windows' own files are intact: a weekly read-only check, taking turns so devices don't all load their disks at once."),
    ("tls", "agents", "Old TLS and weak ciphers", "Old protocols and weak algorithms each computer still allows. Certificate checks also say what a service accepts (Device limits, Certificates)."),
    ("secrets", "agents", "Passwords left in files", "Which devices look for passwords saved in plain text, and folders whose findings never count."),
    ("messages", "agents", "Messages to users' screens", "Short messages from admins to the screens of agent devices."),
    ("compromise", "agents", "Compromise check", "Tripwires: anything new since each Windows device's normal that an intruder would use to stay in, or protections switched off."),
    ("actions", "agents", "Actions from Rollcall", "Asking a Windows agent device to install its updates, restart, update its browsers or Defender, from its page."),
    ("vulnalerts", "vulns", "Vulnerability alerts", "Known vulnerabilities in Windows and Linux, and when they alert."),
    ("eol", "vulns", "End-of-life systems", "Operating systems kept on purpose though out of support: their vulnerabilities are listed but don't alert (and their programs' too, if ticked)."),
    ("programs", "vulns", "Other programs", "Programs Windows itself doesn't update: newer versions and known vulnerabilities."),
    ("wordpress", "vulns", "WordPress", "WordPress sites found on IIS servers: updates, closed plugins and, with a key, known vulnerabilities."),
    ("certs", "limits", "Certificates", "When certificates near expiry go amber and red, and whether old TLS and weak ciphers a service accepts count too."),
    ("ups", "limits", "UPS", "Runtime and load limits for UPSs read over SNMP."),
    ("printers", "limits", "Printers", "When toner, ink and other supplies count as low."),
    ("hints", "hints", "Hints from AI", "Optional suggestions for errors the built-in hints don't cover."),
    ("overview", "access", "Overview: Keep an eye on", "The cards on the Overview, for everyone. Anyone can still hide a card for themselves with its ×. A card with nothing to show stays hidden."),
    ("display", "access", "Display", "What the dashboard shows under each device's name, and which address ranges are yours."),
    ("logging", "access", "Rollcall's own log and troubleshooting", "How much Rollcall writes to its log, and a test of how it looks names up."),
    ("access", "access", "Who can make changes", "Who can change things in the dashboard, beyond Home Assistant's administrators."),
    ("api", "access", "API", "For other programs to read Rollcall's devices, checks, alerts, software and vulnerabilities, with an API key. A read and pause key can also pause and resume devices; nothing else can be changed through it."),
]
_TAB = {key: tab for key, tab, _t, _i in SECTIONS}


# key: (section, type, extra): the section (SECTIONS) puts it on a tab, under a heading. Types: int (lo, hi), bool, choice (options), str (max length),
# file (a file name in /ssl), strs (list of text), ints (list of whole numbers, lo, hi).
_SPEC: dict[str, tuple] = {
    "interval": ("timing", "int", (30, 3600)),
    "retry_interval": ("timing", "int", (10, 3600)),
    "ping_count": ("timing", "int", (1, 10)),
    "ping_timeout": ("timing", "int", (1, 10)),
    "service_timeout": ("timing", "int", (1, 30)),
    "service_concurrency": ("timing", "int", (8, 512)),
    "history_days": ("history", "int", (1, 90)),
    "metrics_days": ("history", "int", (7, 1825)),
    "maintenance_minutes": ("maint", "int", (1, 1440)),
    "notify_services": ("phone", "strs", None),
    "persistent_notification": ("phone", "bool", None),
    "notify_recovery": ("phone", "bool", None),
    "escalate_minutes": ("phone", "int", (0, 1440)),
    "escalate_services": ("phone", "strs", None),
    "notification_url": ("phone", "str", 500),
    "voice_targets": ("voice", "strs", None),
    "voice_tts": ("voice", "str", 200),
    "voice_from": ("voice", "str", 5),
    "voice_to": ("voice", "str", 5),
    "voice_recovery": ("voice", "bool", None),
    "email_send": ("email", "choice", ("off", "smtp", "microsoft365")),
    "email_to": ("email", "strs", None),
    "email_from": ("email", "str", 200),
    "email_red": ("email", "bool", None),
    "email_recovery": ("email", "bool", None),
    "email_warnings": ("email", "bool", None),
    "email_digest": ("email", "bool", None),
    "email_digest_time": ("email", "str", 5),
    "email_about_devices": ("email", "bool", None),
    "email_about_services": ("email", "bool", None),
    "email_about_network": ("email", "bool", None),
    "email_about_agents": ("email", "bool", None),
    "email_about_backups": ("email", "bool", None),
    "email_about_security": ("email", "bool", None),
    "email_about_updates": ("email", "bool", None),
    "smtp_host": ("email", "str", 200),
    "smtp_port": ("email", "int", (1, 65535)),
    "smtp_security": ("email", "choice", ("starttls", "ssl", "none")),
    "smtp_check_certificate": ("email", "bool", None),
    "smtp_username": ("email", "str", 200),
    "smtp_password": ("email", "password", 200),
    "m365_tenant_id": ("email", "str", 100),
    "m365_client_id": ("email", "str", 100),
    "m365_client_secret": ("email", "password", 200),
    "cert_warn_days": ("certs", "int", (1, 365)),
    "cert_crit_days": ("certs", "int", (0, 365)),
    "cert_weak_tls": ("certs", "bool", None),
    "ups_runtime_warn_minutes": ("ups", "int", (0, 600)),
    "ups_runtime_crit_minutes": ("ups", "int", (0, 600)),
    "ups_load_warn": ("ups", "int", (1, 100)),
    "printer_supply_warn": ("printers", "int", (1, 50)),
    "agent_auto_add": ("joining", "bool", None),
    "agent_stale_minutes": ("joining", "int", (5, 1440)),
    "agent_service": ("service", "choice", ("off", "servers", "workstations", "all")),
    "agent_slow_seconds": ("joining", "int", (0, 3600)),
    "agent_disk_warn": ("resources", "int", (1, 90)),
    "agent_disk_crit": ("resources", "int", (1, 90)),
    "agent_memory_warn": ("resources", "int", (0, 100)),
    "agent_memory_crit": ("resources", "int", (0, 100)),
    "agent_cpu_warn": ("resources", "int", (0, 100)),
    "agent_cpu_reports": ("resources", "int", (1, 12)),
    "messages": ("messages", "bool", None),
    "agent_actions": ("actions", "bool", None),
    "remote_control": ("actions", "bool", None),
    "compromise_check": ("compromise", "bool", None),
    "threatfox_api_key": ("compromise", "password", 300),
    "agent_sql_backup_hours": ("roles", "int", (1, 8760)),
    "agent_exchange_queue_warn": ("roles", "int", (1, 1000000)),
    "agent_time_warn_seconds": ("roles", "int", (5, 3600)),
    "agent_time_crit_seconds": ("roles", "int", (10, 3600)),
    "agent_patch_days": ("roles", "int", (0, 3650)),
    "agent_laps_overdue_days": ("protect", "int", (1, 60)),
    "agent_krbtgt_days": ("protect", "int", (1, 3650)),
    "agent_gpo_alert": ("protect", "bool", None),
    "agent_priv_alert": ("protect", "choice", ("red", "amber", "off")),
    "agent_sso_key_days": ("protect", "int", (1, 3650)),
    "agent_machine_key_days": ("protect", "int", (0, 3650)),
    "agent_bitlocker_require": ("protect", "choice", ("off", "workstations", "all")),
    "agent_secret_scan": ("secrets", "choice", ("off", "servers", "workstations", "all")),
    "agent_weak_tls": ("tls", "choice", ("warn", "show", "off")),
    "secret_ignore_folders": ("secrets", "strs", None),
    "agent_sfc": ("sfc", "choice", ("off", "servers", "workstations", "all")),
    "agent_sfc_day": ("sfc", "choice", ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")),
    "agent_sfc_hour": ("sfc", "int", (0, 23)),
    "agent_sfc_spread": ("sfc", "int", (0, 720)),
    "agent_sfc_dism": ("sfc", "bool", None),
    "agent_sfc_ignore": ("sfc", "strs", None),
    "offline": ("internet", "bool", None),
    "software_updates": ("programs", "bool", None),
    "vuln_checks": ("vulnalerts", "bool", None),
    "vuln_min_score": ("vulnalerts", "int", (1, 10)),
    "vuln_linux_source": ("vulnalerts", "choice", ("local", "online", "off")),
    "vuln_skip_os": ("eol", "strs", None),
    "vuln_skip_os_programs": ("eol", "strs", None),
    "vuln_third_party": ("programs", "bool", None),
    "vuln_software_extra": ("programs", "strs", None),
    "wordpress_checks": ("wordpress", "bool", None),
    "wordfence_api_key": ("wordpress", "password", 300),
    "action1_region": ("action1", "choice", ("off", "na", "na2", "eu", "uk", "au")),
    "action1_client_id": ("action1", "str", 200),
    "action1_client_secret": ("action1", "password", 300),
    "action1_org": ("action1", "str", 80),
    "agent_watch_services": ("services", "strs", None),
    "agent_ignore": ("services", "strs", None),
    "agent_event_alerts": ("events", "bool", None),
    "agent_event_watch": ("events", "strs", None),
    "agent_event_logs": ("events", "strs", None),
    "agent_security_alerts": ("events", "bool", None),
    "agent_security_alert_ids": ("events", "ints", (1, 65535)),
    "agent_failed_logons": ("events", "int", (1, 100000)),
    "name_line": ("display", "choice", ("auto", "model", "os", "address", "user", "none")),
    "ip_ranges": ("display", "strs", None),
    "rdp_links": ("display", "bool", None),
    "multiboot_offer": ("display", "bool", None),
    "rdp_gateway": ("display", "str", 253),
    "log_level": ("logging", "choice", ("debug", "info", "warning", "error")),
    "agent_ssl": ("port", "bool", None),
    "agent_certfile": ("port", "file", None),
    "agent_keyfile": ("port", "file", None),
    "claude_hints": ("hints", "bool", None),
    # Two columns: the provider beside the daily limit, then each provider's model beside its own key
    "ai_provider": ("hints", "choice", ("anthropic", "openai", "gemini")),
    "claude_hints_per_day": ("hints", "int", (1, 500)),
    "claude_model": ("hints", "str", 100),
    "claude_api_key": ("hints", "password", 300),
    "openai_model": ("hints", "str", 100),
    "openai_api_key": ("hints", "password", 300),
    "gemini_model": ("hints", "str", 100),
    "gemini_api_key": ("hints", "password", 300),
    "admin_only_changes": ("access", "bool", None),
    "wg_endpoint": ("wireguard", "str", 260),
    "wg_server_public_key": ("wireguard", "str", 60),
    "wg_subnet": ("wireguard", "str", 50),
    "wg_rollcall_addr": ("wireguard", "str", 50),
    "app_updates": ("programs", "bool", None),
    "app_update_allow": ("programs", "strs", None),
    "api_enabled": ("api", "bool", None),
    "bad_login_block": ("api", "choice", ("off", "15 minutes", "1 hour", "24 hours")),
    "overview_cards": ("overview", "strs", None),
    "editors": ("access", "strs", None),
}

# Names and descriptions, as in translations/en.yaml (the Configuration tab).
LABELS: dict[str, tuple[str, str]] = {
    "interval": ("Check interval (seconds)", "How often each device and service is checked, from 30 to 3600 seconds."),
    "retry_interval": ("Re-check after a miss (seconds)", "How soon something that didn't answer is checked again before it goes red. Lower it (e.g. 60) to find out sooner."),
    "ping_count": ("Ping packets per check", "How many pings to send each check. Any reply counts as up."),
    "ping_timeout": ("Ping timeout (seconds)", "How long to wait for each ping reply."),
    "service_timeout": ("Service check timeout (seconds)", "How long to wait for a port, web page, SIP or certificate check to answer."),
    "service_concurrency": ("Service checks at once", "How many port, web page, SIP and other service checks can run at the same time, across all devices (8 to 512). The rest wait their turn, so many devices due together don't open hundreds of connections at once."),
    "history_days": ("Keep history for (days)", "How long check results and syslog messages are kept, from 1 to 90 days."),
    "metrics_days": ("Keep graphs for (days)", "How long disk, network, CPU and memory history from agents is kept for graphs, from 7 to 1825 days (5 years). After two days it's kept as hourly figures, and after a month as daily ones."),
    "notify_services": ("Phone or other notifications", "Home Assistant notify services to alert, without the \"notify.\" part, e.g. mobile_app_my_phone."),
    "escalate_minutes": ("Escalate after (minutes)", "A red alert nobody has acknowledged (from the phone notification's Acknowledge button, or on the dashboard) is sent to the people below after this long. 0: never."),
    "escalate_services": ("Escalate to", "Home Assistant notify services for the second person, without the \"notify.\" part, e.g. mobile_app_second_phone."),
    "persistent_notification": ("Home Assistant bell notification", "Show a notification in Home Assistant's sidebar while something is down."),
    "notify_recovery": ("Notify when things come back", "Also send a notification when something that was down is working again."),
    "email_send": ("Send email with", "\"smtp\": any mail server, such as an internal relay (e.g. an Exchange receive connector that allows Home Assistant's address) or one that needs a user name and password. \"microsoft365\": Microsoft 365 through Microsoft Graph, with an app registration. \"off\": no email."),
    "email_to": ("Send email to", "Addresses that get email alerts and the daily summary."),
    "email_from": ("Send email from", "The sender address. For Microsoft 365, the mailbox the app sends as."),
    "email_red": ("Red alerts", "Problems as they happen: a device down, a check gone red, a failed backup."),
    "email_recovery": ("When things come back", "When something that was red is working again."),
    "email_warnings": ("Amber warnings and events", "As they happen: late backups, log and security events, threats Defender removed. Untick to get them in the daily summary instead."),
    "email_digest": ("Daily summary", "Once a day: everything that's amber or red, plus warnings and events not already emailed."),
    "email_digest_time": ("Daily summary at", "HH:MM in Home Assistant's time zone, e.g. 08:00."),
    "voice_targets": ("Speakers", "What to announce on: an Alexa (notify.alexa_media_kitchen, from the Alexa Media Player integration), a media player (media_player.lounge_speaker, spoken with the text-to-speech below) or a Home Assistant Voice device (assist_satellite.office). Only devices with \"Announce on speakers\" ticked are announced, and only when they go down or a check goes red."),
    "voice_tts": ("Text-to-speech for media players", "The text-to-speech entity media players speak with, e.g. tts.google_translate_en_com or tts.piper. Not needed for Alexa or Home Assistant Voice."),
    "voice_from": ("Announce from", "HH:MM: no announcements before this (phone and email alerts carry on). Blank, with \"until\" blank, is any time."),
    "voice_to": ("Announce until", "HH:MM: no announcements after this, e.g. 22:00. A window past midnight works too (22:00 to 07:00)."),
    "voice_recovery": ("Announce when things come back", "Also say when a device or check that was announced as down is working again."),
    "email_about_devices": ("Devices not responding", "A device that stops replying, and when it's back."),
    "email_about_services": ("Service checks", "Ports, websites, certificates, SIP and Home Assistant sensors."),
    "email_about_network": ("SNMP and syslog", "Firewalls, VPNs, switches, iDRACs and syslog alerts."),
    "email_about_agents": ("Agent checks and log events", "Disks, services, Windows updates and the other agent checks, Windows or Linux log events, and new agents waiting for approval."),
    "email_about_backups": ("Backups", "Backup jobs that failed, were missed or are overdue."),
    "email_about_security": ("Security", "Security events, Defender, passwords found in files, privileged group changes and agent file changes."),
    "email_about_updates": ("Updates", "A new app version, or an agent update rollout that stopped."),
    "smtp_host": ("SMTP server", "The mail server's name or address, e.g. mail.example.local."),
    "smtp_port": ("SMTP port", "Usually 25 for an internal relay, 587 with STARTTLS, or 465 with SSL."),
    "smtp_security": ("SMTP security", "\"starttls\" (port 587, or 25 if the relay offers it), \"ssl\" (port 465), or \"none\" for a relay on your own network that doesn't offer encryption."),
    "smtp_check_certificate": ("Check the server's certificate", "Turn off for an internal mail server whose certificate Home Assistant doesn't trust, such as Exchange's own self-signed one. The connection is still encrypted."),
    "smtp_username": ("SMTP user name", "Leave blank for a relay that doesn't need signing in."),
    "smtp_password": ("SMTP password", "Only needed with a user name. Stored with the add-on's settings and never shown again."),
    "m365_tenant_id": ("Microsoft 365 tenant ID", "Your directory (tenant) ID, from Microsoft Entra ID."),
    "m365_client_id": ("Microsoft 365 application (client) ID", "From the app registration that has the Mail.Send application permission (with admin consent)."),
    "m365_client_secret": ("Microsoft 365 client secret", "The app registration's client secret. Stored with the add-on's settings and never shown again."),
    "log_level": ("Log level", "How much the add-on writes to its Log tab. \"info\" is right for everyday use; \"debug\" helps when troubleshooting."),
    "maintenance_minutes": ("Default pause length (minutes)", "The time limit offered when you pause a device for a reboot or maintenance."),
    "notification_url": ("Notification link", "Where tapping a notification goes. Leave blank to open the Rollcall dashboard."),
    "admin_only_changes": ("Only admins can make changes", "Only Home Assistant administrators (and the people listed under Editors) can add, change, pause or delete things. Everyone else can look."),
    "editors": ("Editors", "Home Assistant usernames of people who aren't administrators but may make changes."),
    "cert_warn_days": ("Certificate warning (days before expiry)", "Certificate checks go amber this many days before the certificate expires."),
    "cert_crit_days": ("Certificate alert (days before expiry)", "Certificate checks go red, with a notification, this many days before expiry or once expired."),
    "cert_weak_tls": ("Flag old TLS and weak ciphers", "Certificate checks also go amber when the service still accepts SSL 3, TLS 1.0 or 1.1, or RC4, 3DES, DES, NULL, EXPORT or anonymous cipher suites, and say which, so you know what to turn off. Asked once a day per service, with a few short connections that never complete a handshake."),
    "ups_runtime_warn_minutes": ("UPS runtime warning (minutes)", "A UPS goes amber when its battery would last less than this. 0 turns it off. Each UPS can have its own limits in its details."),
    "ups_runtime_crit_minutes": ("UPS runtime alert (minutes)", "A UPS goes red when its battery would last less than this. 0 turns it off."),
    "ups_load_warn": ("UPS load warning (%)", "A UPS goes amber at this load or more. 95% or more is always red."),
    "agent_stale_minutes": ("Agent not reporting after (minutes)", "An agent goes red when it hasn't reported for this long."),
    "agent_service": ("Agent service (Windows, Linux and macOS)", "Which Windows, Linux and macOS devices' agents also run the agent service, which keeps a connection open to Rollcall. Rollcall then knows within a minute or two when a device has gone, even one that doesn't answer ping, shows a restart the computer announced as Restarting rather than down, and Check now runs the agent's checks straight away. The checks still run every 5 minutes as before. The service comes from inside the agent itself (built on Windows, a systemd unit or launchd job running the same script on Linux and macOS), so nothing is downloaded. Linux devices count as servers, Macs as workstations. Each device can be turned on or off in its details (Agent tab)."),
    "agent_slow_seconds": ("Slow agent run (seconds)", "An agent goes amber when one run takes longer than this. 0 turns it off."),
    "agent_disk_warn": ("Disk space warning (% free)", "Disks go amber at or below this much free space. Each disk can have its own limits in the device's details."),
    "agent_disk_crit": ("Disk space alert (% free)", "Disks go red at or below this much free space."),
    "agent_memory_warn": ("Memory warning (% used)", "The Resources check goes amber at or above this much memory in use. Each device can have its own limits in its details. 0 turns it off."),
    "agent_memory_crit": ("Memory alert (% used)", "The Resources check goes red, and alerts, at or above this much memory in use (two reports in a row). 0 turns it off."),
    "agent_cpu_warn": ("CPU warning (% busy)", "The Resources check goes amber when the CPU is at or above this in several reports in a row (below). Amber only: busy isn't broken. 0 turns it off."),
    "messages": ("Messages to users' screens", "Lets admins send a short message to the screens of agent devices they include (Manage → Messages). Off by default."),
    "threatfox_api_key": ("abuse.ch Auth-Key (ThreatFox)", "Optional. The compromise check matches devices' connections and firewall logs with abuse.ch's Feodo Tracker list of botnet controllers (free, no key). With a free abuse.ch Auth-Key, ThreatFox's addresses from the last week are added. Stored with the add-on's settings and never shown again."),
    "compromise_check": ("Compromise check", "Windows agents list the ways an intruder stays in (services, scheduled tasks, Run keys, startup folders, WMI subscriptions, debugger entries) and the protections one switches off; anything new since each device's normal is listed until marked Expected. Read only."),
    "remote_control": ("Remote control", "Lets admins open a command line, or see the screen and use the mouse and keyboard, on a Windows, Linux or Mac agent device from its page, through the agent's own connection to Rollcall (nothing is opened on the device's network), only when that connection is over Rollcall's HTTPS. For the screen, whoever is signed in is told when it starts and sees a banner while it's on; a command line isn't shown to them. Each session is signed for that one device, and who connected, when and for how long is kept. Off by default."),
    "agent_actions": ("Actions from Rollcall", "Lets admins ask a Windows agent device to do one of a fixed list of things from its page: check for or install updates, restart, update Chrome or Edge, update Defender or run a quick scan. Each is signed and for that one device only. Off by default."),
    "agent_cpu_reports": ("CPU warning after (reports in a row)", "How many reports in a row the CPU must be that busy. Agents report every 5 minutes, and each reading is a moment, so one spike doesn't count."),
    "agent_failed_logons": ("Failed logons that count as an attack", "This many failed logons in one agent report turns the Security check red. With the agent service on, this many in 5 minutes also starts the agent's run straight away."),
    "agent_laps_overdue_days": ("LAPS overdue (days)", "The LAPS check goes red once a password rotation is this many days overdue."),
    "agent_priv_alert": ("Additions to privileged groups", "Someone added to Domain Admins, Enterprise Admins, Schema Admins, a computer's Administrators group (sudo or root on Linux) or another privileged group: \"red\" alerts on servers (amber on workstations), \"amber\" only goes amber, \"off\" lists them without alerting. Until acknowledged, for 24 hours."),
    "agent_gpo_alert": ("Alert on Group Policy changes", "A domain controller's Group Policy changes check goes amber for 24 hours when a GPO is created, edited, deleted or linked, until it's acknowledged. Off: the changes are still listed, without the amber. Needs Audit Directory Service Changes (Success) on the domain controllers."),
    "agent_krbtgt_days": ("KRBTGT password age (days)", "Domain security goes amber once the KRBTGT password is older than this. Checked on the domain controller holding the PDC emulator role."),
    "agent_sso_key_days": ("Seamless SSO key age (days)", "Domain security goes amber once the Entra Seamless SSO key (the AZUREADSSOACC computer account) hasn't been rolled over for this long. Microsoft recommends at least every 30 days. Only where Seamless SSO is set up."),
    "agent_machine_key_days": ("ASP.NET machine key age (days)", "On IIS servers, a site with a fixed ASP.NET machine key goes amber once the file holding it hasn't changed for this long. 0 turns the age check off; a fixed key is still reported."),
    "agent_bitlocker_require": ("Require BitLocker on", "Which physical devices with a TPM must use BitLocker. \"workstations\" means Windows 10 and 11. Devices that already use BitLocker are always checked, virtual machines included; virtual machines that don't are never expected to."),
    "agent_sql_backup_hours": ("SQL Server backup age (hours)", "A database goes amber when it has had no full or differential backup for this long."),
    "printer_supply_warn": ("Printer supplies warning (%)", "A printer goes amber when a toner, ink or other supply is at or below this level."),
    "offline": ("Offline (no internet)", "For a network without the internet. Rollcall downloads nothing (vulnerability lists, the winget catalogue, Jellyfin's latest version) and stops warning that it can't; it uses data imported under Manage, Offline data instead, and says how old it is."),
    "software_updates": ("Highlight newer software versions", "Mark installed programs that have a newer version. Windows uses the winget catalogue, downloaded once a day; Linux uses the package manager. Never alerts."),
    "vuln_checks": ('Vulnerability alerts', "Check Windows builds and Linux packages against public lists of known vulnerabilities (CVEs), downloaded daily: Microsoft's security updates, OSV.dev for Linux, and CISA's list of exploited vulnerabilities. Amber when one scores at or above the level below; red when one is known to be exploited."),
    "vuln_min_score": ('Vulnerability score to alert on (CVSS)', 'Vulnerabilities scoring this much or more out of 10 go amber. 9 means "critical"; 7 includes "high" too. Known-exploited ones always count.'),
    "vuln_skip_os": ("End-of-life operating systems (no vulnerability alerts)", "Devices running these operating systems are kept on purpose though out of support (e.g. Windows 10 without ESU): the operating system's own vulnerabilities are still listed in the device's Vulnerabilities tab, but never alert, known-exploited ones included. In Rollcall's Settings, tick the releases your agents report; others go one per line, matched as whole words against the OS the agent reports (\"Ubuntu 20.04\" matches \"Ubuntu 20.04.6 LTS\", \"Windows 10\" doesn't match Windows 11). LTSC, LTSB and IoT editions are supported for longer, so they're only taken in when named: \"Windows 10\" leaves Windows 10 LTSC alone. A single device can be excluded from its Vulnerabilities tab too."),
    "vuln_skip_os_programs": ("End-of-life systems: their programs too", "Releases from the list above whose programs don't alert either (browsers, archivers and the like), for when they can't be updated on an old system. Ticks as above, or one per line, matched the same way. Without this, only the operating system's own vulnerabilities are quietened; other programs and WordPress keep alerting. A single program can also be quietened on one device from its Vulnerabilities tab."),
    "wordpress_checks": ("WordPress sites", "On servers whose agent finds WordPress sites (Windows with IIS, or Linux with Apache or nginx), show each site's WordPress, plugin and theme versions on a WordPress tab, and go amber when updates are waiting or a plugin has been closed on wordpress.org. Read from the site's files only: wp-config.php and the database are never opened. Only plugin and theme names are sent to wordpress.org, never site names or addresses."),
    "action1_region": ("Action1 region", "\"off\", or the region your Action1 account is in: \"na\" North America (app.action1.com), \"na2\" North America 2, \"eu\" Europe, \"uk\" United Kingdom, \"au\" Australia. Rollcall reads your endpoints every 30 minutes and never changes anything in Action1. Needs internet access."),
    "action1_client_id": ("Action1 API client ID", "From Action1: Configuration, API Credentials, Add API Credentials (a read-only role is enough)."),
    "action1_client_secret": ("Action1 API client secret", "The secret shown once when the API credentials are made. Stored with the add-on's settings and never shown again."),
    "action1_org": ("Action1 organization ID (optional)", "Blank for every organization the key can see; or one organization's ID, from the address bar in Action1 (org=...)."),
    "wordfence_api_key": ("Wordfence API key (WordPress vulnerabilities)", "Optional. With a free key from wordfence.com (Wordfence Intelligence), the plugins, themes and WordPress versions your sites run are checked against Wordfence's list of known vulnerabilities, downloaded daily; findings show in each server's Vulnerabilities tab. Stored with the add-on's settings and never shown again."),
    "vuln_third_party": ("Vulnerabilities in other programs", "Also check common programs the agents find installed (browsers, 7-Zip, Notepad++, Adobe Reader, VLC, PuTTY, remote-access tools and more; Rollcall keeps the list) against the US National Vulnerability Database, which Microsoft's and the Linux distros' data don't cover. Only the names of the products in use are sent to the NVD, never device names or versions."),
    "vuln_software_extra": ("More programs to check for vulnerabilities", "Programs not on Rollcall's own list, one per line as: program name = vendor:product, where vendor:product is the product's name in the National Vulnerability Database (its CPE), e.g. \"Openfire = igniterealtime:openfire\". The program name is matched as whole words at the start of the name Windows shows."),
    "vuln_linux_source": ('Linux vulnerability data', '"local": download each distro\'s data from OSV.dev daily and match it here, so nothing about your devices is sent anywhere (larger downloads). "online": send OSV.dev one combined list of package names and versions and let it match (small downloads; no device names or addresses). "off": don\'t check Linux.'),
    "agent_weak_tls": ("Old TLS and weak ciphers (agents)", "What Windows and Linux agents do about old protocols and weak algorithms the computer still allows: SSL 3, TLS 1.0 and 1.1, RC4, 3DES, DES, NULL, EXPORT and anonymous cipher suites (Windows), and weak SSH ciphers, MACs and key exchanges, or OpenSSL set to allow TLS below 1.2 (Linux). warn: a Weak TLS check that goes amber, saying what to turn off; show: the same check, never amber; off: not checked. Windows Server 2019 and older still have TLS 1.0 and 1.1 on by default, so expect those to show."),
    "agent_secret_scan": ("Scan for passwords left in files", "Which devices' agents look for passwords saved in plain text (scripts, notes, setup files). Only where each one is reaches Rollcall, never the password. Each device can be turned on or off in its details."),
    "secret_ignore_folders": ("Folders whose password findings don't count", "One per line. Anything the password scan finds in these folders, and the folders below them, is listed but never alerts, on every device (for example a folder of daily log files). * stands for any part of a folder's name, and a line starting *\\ can be at any depth: \"*\\Logs\" is every folder called Logs. A single folder can also be ignored on one device with Ignore folder in its details."),
    "agent_sfc": ("System file check (Windows)", "Which Windows devices' agents run a weekly read-only system file check (sfc /verifyonly), which never repairs anything. It takes 10 to 30 minutes of CPU and disk, in the background. Each device can be turned on or off, or run now, in its details, where Repair appears if it finds a problem."),
    "agent_sfc_day": ("System file check day", "The day of the week the system file check runs, in Rollcall's time (with agents before 1.0.74, each device's own)."),
    "agent_sfc_hour": ("System file check hour", "The hour it starts (0 to 23), in Rollcall's time. VMs on the same Hyper-V host, and the host itself, take turns: one at a time, each starting as soon as the last one has finished, so they don't all load the host's disks at once. A device that's off then runs it when it's next on."),
    "agent_sfc_spread": ("System file check spread (minutes)", "Devices that aren't VMs on a Hyper-V host Rollcall sees start at the hour plus their own steady offset within this many minutes, so they don't all start together either (0: all at the hour). Needs Windows agent 1.0.74 or later; older agents start at the hour."),
    "agent_sfc_ignore": ("System files that don't count", "One file name per line. If the system file check flags one of these, it's still listed, marked ignored, but doesn't turn the device amber or offer Repair. * stands for any part of a name. For files Windows flags that never repair, such as LServer_PKConfig.xml and tls_branding_config.xml on Windows Server. A file can also be ignored on just one device from its details."),
    "agent_sfc_dism": ("Also check the component store (DISM)", "After the system file check, run DISM /ScanHealth (also read only), which checks the store Windows repairs system files from. Takes a few more minutes."),
    "ip_ranges": ("Named IP ranges", "Names for parts of your network, shown next to each device's address, e.g. Servers=10.0.1.0/24 or IoT=192.168.20.10-200. A range can be a subnet, a span (10.0.1.10-50) or end in a wildcard (10.0.1.*); separate several with commas. Where ranges overlap, the smallest one wins."),
    "wg_endpoint": ("WireGuard's address from the internet", "Where remote PCs reach your WireGuard server (Home Assistant's add-on or your own, e.g. on a firewall), e.g. home.example.com:51820."),
    "wg_server_public_key": ("WireGuard server's public key", "The server's public key (for the add-on: from its log or /ssl/wireguard). Rollcall never needs its private key."),
    "wg_subnet": ("Tunnel network", "The network the WireGuard server hands out, e.g. 10.10.10.0/24 (for the add-on: as in its server.addresses)."),
    "wg_rollcall_addr": ("Rollcall's address through the tunnel", "Where remote agents report to. WireGuard on Home Assistant: its address in the tunnel, e.g. 10.10.10.1. WireGuard elsewhere (a firewall, say): Home Assistant's address on your network, e.g. 192.168.1.20, and let the tunnel reach it."),
    "app_updates": ("Update apps from Rollcall", "An Update button for out-of-date apps on the list below: the agent fetches the newest installer named in Microsoft's winget catalogue, checks its SHA-256 and installs it silently. Needs Actions from Rollcall on. Admins only."),
    "app_update_allow": ("Apps that may be updated", "Tick the apps found on your devices that the winget catalogue knows, or add winget IDs (e.g. VideoLAN.VLC). Empty: VLC, 7-Zip, Notepad++, Firefox, Zoom, Adobe Reader, Java, WinSCP, PuTTY, WinRAR and the Visual C++ runtimes (x64 and x86)."),
    "overview_cards": ("Overview cards", "The Keep an eye on cards on the Overview, for everyone: disks, backups, outages, restarts, replication, agents, signins, vulns, email, firewall, defender, certs, software, patches, support, power, printers, dhcp, vpn. Tick them in Rollcall's Settings. Anyone can still hide a card for themselves with its ×, and a card with nothing to show stays hidden."),
    "bad_login_block": ("Refuse an address after repeated bad logins", "When one address sends 10 or more wrong agent tokens, enrolment keys or API keys in 10 minutes, Rollcall alerts (on the Home Assistant device's Logins to Rollcall check) and refuses everything from that address for this long, the API included. An approved agent behind that address (an office's shared address, say) still gets in with its own token. Off: it still alerts, but refuses nothing."),
    "api_enabled": ("API", "Turns on the API on Rollcall's HTTPS agent port (not plain HTTP), at /api/v1 (its page: /api/v1/docs). Each program needs a key from API keys below: read only, or read and pause. Off: every API request is refused."),
    "multiboot_offer": ('Offer "Same PC as another device?"', "On: devices' pages offer combining them with another device, for a PC that starts more than one operating system. Turning it on again also brings it back on devices where Not needed here was pressed."),
    "rdp_links": ("Remote Desktop buttons", "A Remote Desktop button on Windows devices that have it turned on. It downloads a small .rdp file with only the device's name in it: no user name, no password."),
    "rdp_gateway": ("Remote Desktop Gateway", "Your RD Gateway's name, e.g. rdgw.example.local, added to the .rdp file so connections go through it. Leave empty to connect directly."),
    "name_line": ("Line under each name", "What the dashboard shows under each device's name, unless the device has its own choice. \"auto\" shows the make and model, or else the operating system."),
    "agent_time_warn_seconds": ("Clock out by (amber, seconds)", "A domain device's Time check goes amber when its clock is this far from its domain controller's."),
    "agent_time_crit_seconds": ("Clock out by (red, seconds)", "The Time check goes red at this. Kerberos sign-ins fail at 300 seconds (5 minutes)."),
    "agent_exchange_queue_warn": ("Exchange queue warning (messages)", "The Exchange check goes amber when this many messages are waiting to be delivered."),
    "agent_patch_days": ("Windows updates overdue (days)", "The Updates check goes amber when nothing has been installed for this long. 0 turns it off."),
    "agent_event_alerts": ("Alert on System log events", "Alert when one of the watched System log events below appears (unexpected shutdowns, crashes, disk errors and so on)."),
    "agent_security_alerts": ("Alert on Security log events", "Alert when one of the watched Security log events below appears (lockouts, new accounts, group changes, cleared logs)."),
    "agent_event_logs": ("Other event logs to bring in", "Other Windows event logs the agents read, e.g. AppLocker, shown on each device's Events tab, with an alert for any event IDs you choose. Tick them in Rollcall's Settings, from the logs your computers have; written out, one per line: \"Log name|problems, all or ids|IDs|IDs that alert\"."),
    "agent_event_watch": ("Watched System log events", "System log events that alert, written as \"Source:ID\" or just an ID, e.g. Kernel-Power:41."),
    "agent_security_alert_ids": ("Watched Security log event IDs", "Security log event IDs that alert, e.g. 4740 for an account lockout."),
    "agent_watch_services": ("Extra services to watch", "Windows or Linux services to watch on every server, as well as the ones Rollcall picks automatically. Tick them from the services the agents have reported, or type a service's name. To watch one on a single server, use its details (Services, All services)."),
    "agent_ignore": ("Ignore everywhere", "Things to ignore on every server, e.g. a service, event or disk. Most ignores are easier to add with the Ignore buttons in the dashboard."),
    "agent_auto_add": ("Add approved servers automatically", "When you approve an agent, add its device to the dashboard straight away."),
    "agent_ssl": ("Use your own certificate on the agent port", "Serve the agent port over HTTPS with your own certificate from Home Assistant's /ssl folder, instead of Rollcall's own HTTPS (Manage → Agents)."),
    "agent_certfile": ("Agent HTTPS certificate", "The certificate file in Home Assistant's /ssl folder."),
    "agent_keyfile": ("Agent HTTPS private key", "The certificate's private key file in Home Assistant's /ssl folder."),
    "claude_hints": ("Hints from AI", "Adds an Ask button to amber and red checks, for a few sentences from the AI you choose below on what the error usually means. Off by default. Only the check and its error are sent, with computer, account and domain names and addresses replaced; security events, account lists and password-scan results are never sent. Uses your own API key, so you pay for what's asked (a fraction of a penny each)."),
    "ai_provider": ("AI provider", "Who writes the hints: anthropic (Claude), openai (ChatGPT) or gemini (Google). Each uses its own API key and model below."),
    "claude_api_key": ("Anthropic API key", "For Claude, from console.anthropic.com. Stored with the add-on's settings, never shown again, and only ever sent to Anthropic's API."),
    "claude_model": ("Claude model", "The Claude model that writes the hints. A small, fast one keeps each hint cheap."),
    "openai_api_key": ("OpenAI API key", "For ChatGPT, from platform.openai.com. Stored with the add-on's settings, never shown again, and only ever sent to OpenAI's API."),
    "openai_model": ("OpenAI model", "The OpenAI model that writes the hints. A small, fast one keeps each hint cheap."),
    "gemini_api_key": ("Gemini API key", "For Gemini, from aistudio.google.com. Stored with the add-on's settings, never shown again, and only ever sent to Google's Gemini API."),
    "gemini_model": ("Gemini model", "The Gemini model that writes the hints. A small, fast one keeps each hint cheap."),
    "claude_hints_per_day": ("AI hints per day", "At most this many questions to the AI a day. The same error is only asked about once (answers are kept for 30 days)."),
}

AI_KEYS = ("claude_hints", "ai_provider", "claude_api_key", "claude_model", "openai_api_key", "openai_model", "gemini_api_key",
           "gemini_model", "claude_hints_per_day")
ACCESS_KEYS = ("admin_only_changes", "editors", "messages", "agent_actions", "remote_control", "overview_cards") + AI_KEYS  # only real Home Assistant admins may change these
AGENT_PORT_KEYS = ("agent_ssl", "agent_certfile", "agent_keyfile")
MAX_ITEMS, MAX_ITEM_LEN = 500, 200
EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")
_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,199}(/[A-Za-z0-9][A-Za-z0-9._ -]{0,199}){0,3}$")


def sections() -> list[dict]:
    return [{"key": k, "tab": t, "title": title, "intro": intro} for k, t, title, intro in SECTIONS]


def fields() -> list[dict]:
    """What the dialog needs to draw each field, in order: tab by tab, section by section."""
    out = []
    order = {key: n for n, (key, *_rest) in enumerate(SECTIONS)}
    for key, (section, kind, extra) in sorted(_SPEC.items(), key=lambda kv: order[kv[1][0]]):
        name, desc = LABELS[key]
        f = {"key": key, "group": _TAB[section], "section": section, "type": kind, "label": name, "help": desc}
        if kind in ("int", "ints"):
            f["min"], f["max"] = extra
        elif kind == "choice":
            f["options"] = list(extra)
        elif kind in ("str", "password"):
            f["max_length"] = extra
        out.append(f)
    return out


MASK = "••••••••"  # a saved password, as the dialog shows it; sent back unchanged, it's kept


def values(opts: dict) -> dict:
    """The current values, for the dialog. Passwords are never sent: a saved one shows as MASK."""
    return {k: (MASK if opts.get(k) else "") if _SPEC[k][1] == "password" else opts.get(k) for k in _SPEC}


def _whole(v, lo: int, hi: int) -> int:
    if isinstance(v, bool):
        raise ValueError
    if isinstance(v, str):
        v = v.strip()
        if not re.fullmatch(r"-?\d+", v):
            raise ValueError
    n = int(v)
    if isinstance(v, float) and v != n:
        raise ValueError
    if not lo <= n <= hi:
        raise ValueError
    return n


# Set only in Home Assistant's Configuration tab, never from Rollcall's own Settings: turning it off from inside the
# dashboard would defeat it (it's what stops anything but Home Assistant from opening the dashboard).
HA_ONLY = {"ingress_only"}


def clean(changes: dict) -> tuple[dict, dict]:
    """Check the dialog's changes against the schema. Returns (clean values, {key: problem})."""
    out, errors = {}, {}
    for key, v in changes.items():
        if key not in _SPEC:
            errors[key] = "Not a setting"
            continue
        _group, kind, extra = _SPEC[key]
        try:
            if kind == "int":
                lo, hi = extra
                try:
                    out[key] = _whole(v, lo, hi)
                except (TypeError, ValueError):
                    raise ValueError(f"Must be a whole number from {lo} to {hi}") from None
            elif kind == "bool":
                if not isinstance(v, bool):
                    raise ValueError("Must be on or off")
                out[key] = v
            elif kind == "choice":
                if v not in extra:
                    raise ValueError("Must be one of " + ", ".join(extra))
                out[key] = v
            elif kind == "password":
                if v == MASK:
                    continue  # unchanged
                v = "" if v is None else v
                if not isinstance(v, str) or len(v) > extra or not v.isprintable():
                    raise ValueError(f"Must be up to {extra} ordinary characters")
                out[key] = v
            elif kind == "str":
                v = "" if v is None else v
                if not isinstance(v, str) or len(v) > extra or not v.isprintable():
                    raise ValueError(f"Must be up to {extra} ordinary characters")
                v = v.strip()
                if key in ("voice_from", "voice_to") and v and not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", v):
                    raise ValueError(f"{key}: a time like 07:00")
                if key == "email_digest_time" and v and not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", v):
                    raise ValueError("Must be a time like 08:00, or blank for none")
                if key == "email_from" and v and not EMAIL_RE.match(v):
                    raise ValueError("Must be an email address")
                out[key] = v
            elif kind == "file":
                v = v.strip() if isinstance(v, str) else ""
                if not _FILE_RE.match(v) or ".." in v:
                    raise ValueError("Must be a file name in the /ssl folder, e.g. fullchain.pem")
                out[key] = v
            elif kind in ("strs", "ints"):
                if not isinstance(v, list):
                    raise ValueError("Must be a list")
                if len(v) > MAX_ITEMS:
                    raise ValueError(f"Can have up to {MAX_ITEMS} entries")
                items, seen = [], set()
                for item in v:
                    if kind == "ints":
                        lo, hi = extra
                        try:
                            item = _whole(item, lo, hi)
                        except (TypeError, ValueError):
                            raise ValueError(f"Entries must be whole numbers from {lo} to {hi}") from None
                    else:
                        if not isinstance(item, str):
                            raise ValueError("Entries must be text")
                        item = item.strip()
                        if key in ("notify_services", "escalate_services") and item.lower().startswith("notify."):
                            item = item[7:]
                        if not item:
                            continue
                        most = 450 if key == "agent_event_logs" else MAX_ITEM_LEN  # a long log name and 30 event IDs twice
                        if len(item) > most or not item.isprintable():
                            raise ValueError(f"Entries must be up to {most} ordinary characters")
                        if key == "email_to" and not EMAIL_RE.match(item):
                            raise ValueError(f"{item[:60]} isn't an email address")
                        if key == "ip_ranges":
                            name, _spans = iprange.parse_entry(item)  # raises with what's wrong
                            item = f"{name}={item.partition('=')[2].strip()}"
                    if item not in seen:
                        seen.add(item)
                        items.append(item)
                if key == "agent_event_logs":
                    items = eventlogs.clean(items)  # raises with what's wrong
                out[key] = items
        except ValueError as err:
            errors[key] = str(err)
    return out, errors
