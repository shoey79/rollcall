#!/usr/bin/env python3
"""Rollcall (formerly Ping Monitor) - Home Assistant add-on.

Pings a list of hosts on a schedule and tracks status:
  green     last ping succeeded (and all service checks passing)
  amber     one consecutive ping failure
  red       two or more consecutive ping failures (notifies)
  degraded  pings fine, but a service check (TCP port / HTTP) is failing (notifies)

Optional per-host service checks use presets (dc, sql, iis, exchange...) or
custom tcp:/http: checks, each with its own amber -> red count.

Results go to SQLite (/data) for uptime history, are pushed to Home Assistant
as sensor.ping_monitor_<name> (and sensor.ping_monitor_<name>_<service>), and
are shown on an ingress web dashboard.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import signal
import re
import secrets
import base64
import hashlib
import hmac
import io
import shutil
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import socket
import sqlite3
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote, urlparse, urlsplit

from aiohttp import ClientError, ClientSession, ClientTimeout, WSMsgType, web

import agents as agentlib
import overview as ovlib
import dchealth as dchlib
import updatesign
import messages as msglib
import actions as actlib
import deploy as deploylib
import compromise as ioclib
import badlist as badlib
import knownbad
import apiv1
import appupdate
import multiboot
import selfservice as sslib
import blips as bliplib
import wpupdate
import webproxy
import patchfix
import wgremote
import agenttls
import exportcrypt
import routersign
import wingetidx
import browserver
import snmp as snmplib
import syslogrx as sysloglib
import eventlogs
import logsearch
import sophoslog
import metrics as metricslib
import emailer as emaillib
from html import escape as html_escape
import certcheck
import sipcheck
import syslogreadings
import watchdog as watchdoglib
import addonlog
import discovery
import tools as toolslib
import rcio
import hadevice
import ilo as ilolib
import iprange
import jellyfin as jflib
import mediaapps as malib
import vmware as vmlib
import opnsense as opnlib
import oslife
import privfile
import cyberpanel as cplib
import rdweb as rdweblib
import wordpress as wplib
import action1 as a1lib
import voice as voicelib
import backupwin as bwlib
import agentlive
import sfcqueue
import thirdparty as tplib
import plex as pxlib
import starlink as sllib
import unifi as unlib
import escalate as esclib
import search as searchlib
import firmware as fwlib
import phone
import firetv as ftlib
import dbhealth as dblib
import hints as hintlib
import readings as readlib
import vulns as vulnlib
import msi as msilib
import settingslib
import whatsnew as wnlib
import checklist as cklib
import uiprefs as uilib
import offline as offlib
from agents import AgentStore, clean_enrol_info, evaluate

OPTIONS_PATH = Path(os.environ.get("PM_OPTIONS", "/data/options.json"))


NOTES_MAX = 4000


def clean_notes(text) -> str:
    """A device's notes: plain text, at most NOTES_MAX characters, control characters (but not line breaks) removed."""
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(c for c in text if c in "\n\t" or c.isprintable())
    return text.strip()[:NOTES_MAX]


def write_options_file(options: dict) -> None:
    """Keep /data/options.json in step with the Supervisor. The Supervisor only writes it when the add-on starts:
    options saved through its API (the dashboard's Settings, the Configuration tab) don't reach it until a restart,
    so reading it after a save gave the old values (a setting changed back to how it was at start-up "saved" but
    didn't change, and exports carried old settings)."""
    privfile.write(OPTIONS_PATH, json.dumps(options, indent=2))
DB_PATH = Path(os.environ.get("PM_DB", "/data/ping_monitor.db"))
WEB_DIR = Path(__file__).parent / "web"
PORT = int(os.environ.get("PM_PORT", "8099"))
SUPERVISOR_TOKEN = os.environ.get("SUPERVISOR_TOKEN")
LOG_BUFFER = addonlog.Buffer()
HA_API = os.environ.get("PM_HA_API", "http://supervisor/core/api")
SUPERVISOR_API = os.environ.get("PM_SUPERVISOR_API", "http://supervisor")
HA_WS = os.environ.get("PM_HA_WS", "ws://supervisor/core/websocket")

GREEN, AMBER, RED, UNKNOWN, MAINT, DEGRADED = (
    "green", "amber", "red", "unknown", "maintenance", "degraded")
ICONS = {
    GREEN: "mdi:lan-connect",
    AMBER: "mdi:lan-pending",
    RED: "mdi:lan-disconnect",
    UNKNOWN: "mdi:help-network",
    MAINT: "mdi:wrench-clock",
    DEGRADED: "mdi:alert-circle-outline",
}
SVC_ICONS = {
    GREEN: "mdi:check-network",
    AMBER: "mdi:help-network",
    RED: "mdi:close-network",
    UNKNOWN: "mdi:minus-network",
}
MAINT_OK = 2  # value stored in checks.ok for checks made during maintenance
_UPTIME_LOCK = threading.Lock()  # the Overview's uptime line, worked out one at a time (Monitor.uptime_range)
MAINT_PATH = Path(os.environ.get("PM_MAINT", str(DB_PATH.parent / "maintenance.json")))
BOOT_PATH = Path(os.environ.get("PM_MULTIBOOT", str(DB_PATH.parent / "multiboot.json")))   # one PC, several OSes (#29)
PAUSES_PATH = Path(os.environ.get("PM_PAUSES", str(DB_PATH.parent / "pauses.json")))   # each device's last pauses (#26)
PAUSES_KEEP = 20
HOSTS_PATH = Path(os.environ.get("PM_HOSTS", str(DB_PATH.parent / "hosts.json")))
WHATS_NEW_PATH = Path(os.environ.get("PM_WHATS_NEW", str(DB_PATH.parent / "whats_new.json")))
# The changelog: copied into the image beside the app; in a checkout, the one in the add-on folder
CHANGELOG_PATH = next((p for p in (Path(__file__).with_name("CHANGELOG.md"), Path(__file__).parent.parent / "CHANGELOG.md") if p.exists()),
                      Path(__file__).with_name("CHANGELOG.md"))
IMPORT_MARK = HOSTS_PATH.with_name("imported_options.json")
AGENTS_PATH = Path(os.environ.get("PM_AGENTS", str(DB_PATH.parent / "agents.json")))
AGENT_REPORTS = Path(os.environ.get("PM_AGENT_REPORTS", str(DB_PATH.parent / "agent_reports")))
DISCOVERY_PATH = Path(os.environ.get("PM_DISCOVERY", str(DB_PATH.parent / "discovery.json")))  # the last network scan
ICONS_DIR = Path(os.environ.get("PM_ICONS", str(DB_PATH.parent / "icons")))  # uploaded device pictures
ICON_TYPES = {"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp", "svg": "image/svg+xml"}
ICON_FILE = re.compile(r"^[a-z0-9]{12}\.(png|jpg|webp|svg)\Z")
ICON_REF = re.compile(r"^(b:[a-z0-9-]{1,24}|u:[a-z0-9]{12}\.(png|jpg|webp|svg))\Z")
AGENT_PORT = int(os.environ.get("PM_AGENT_PORT", "8100"))
AGENT_HTTPS_PORT = int(os.environ.get("PM_AGENT_HTTPS_PORT", "8101"))  # built-in HTTPS for agents (agenttls.py)
AGENT_FRESH = int(os.environ.get("PM_AGENT_FRESH", "600"))  # a report this recent counts as "up" (two agent runs)
SYSLOG_PORT = int(os.environ.get("PM_SYSLOG_PORT", "5140"))  # inside the container; the host maps 514/udp to it
SYSLOG_HELD = 200  # messages kept per sender that isn't matched to a device yet
AGENT_SCRIPT = Path(__file__).parent / "agent" / "RollcallAgent.ps1"
LINUX_AGENT_SCRIPT = Path(__file__).parent / "agent" / "rollcall-agent.py"
SH_AGENT_SCRIPT = Path(__file__).parent / "agent" / "rollcall-agent.sh"  # OpenWrt / BusyBox: no Python needed
BSD_AGENT_SCRIPT = Path(__file__).parent / "agent" / "rollcall-agent-freebsd.sh"  # pfSense / OPNsense / FreeBSD
MAC_AGENT_SCRIPT = Path(__file__).parent / "agent" / "rollcall-agent-macos.sh"     # macOS (1.143)
# The shell agents, by what updates are set for. The firewall and Mac agents check Rollcall's signature with openssl;
# the router agent with usign.
SH_SCRIPTS = {"openwrt": None, "freebsd": BSD_AGENT_SCRIPT, "macos": MAC_AGENT_SCRIPT}
OPENSSL_SH = ("freebsd", "macos")
CP_FEED_PATH = Path(os.environ.get("PM_CP_FEED", str(DB_PATH.parent / "cyberpanel_version.json")))  # newest CyberPanel (1.141)
RDWEB_FEED_PATH = Path(os.environ.get("PM_RDWEB_FEED", str(DB_PATH.parent / "rdweb_versions.json")))  # newest RD web client (1.139)
BROWSER_FEED_PATH = Path(os.environ.get("PM_BROWSER_FEED", str(DB_PATH.parent / "browser_versions.json")))  # newest Chrome/Edge
WINGET_PATH = Path(os.environ.get("PM_WINGET", str(DB_PATH.parent / "winget-source2.msix")))  # the winget catalogue, refreshed daily
VULN_DIR = Path(os.environ.get("PM_VULNS", str(DB_PATH.parent / "vulns")))  # vulnerability data, refreshed daily
DASHBOARD_BODY_MAX = 4 * 1024 * 1024   # largest request body the dashboard reads whole
BW_PATH = DB_PATH.parent / "backup_windows.json"   # when each server was being backed up (backupwin.py)
BACKUP_HOLD = 20 * 60  # a device that stops answering while it's being backed up: amber, not down, for up to this long
OFFLINE_PATH = DB_PATH.parent / "offline.json"  # the last offline data bundle imported: when it was made and imported
SOFTWARE_DIR = Path(os.environ.get("PM_SOFTWARE", str(DB_PATH.parent / "software")))  # each agent's installed software
BADLIST_PATH = Path(os.environ.get("PM_BADLIST", str(DB_PATH.parent / "known_bad.json")))  # abuse.ch addresses
IOC_DIR = Path(os.environ.get("PM_IOC", str(DB_PATH.parent / "compromise")))  # each agent's normal, for the compromise check
SECRETS_DIR = Path(os.environ.get("PM_SECRETS", str(DB_PATH.parent / "secrets")))  # where each agent found passwords (never the passwords)
VIEWS_PATH = Path(os.environ.get("PM_VIEWS", str(DB_PATH.parent / "views.json")))
UI_PREFS_PATH = Path(os.environ.get("PM_UI_PREFS", str(DB_PATH.parent / "ui_prefs.json")))  # each person's dashboard choices
CLAUDE_HINTS_PATH = Path(os.environ.get("PM_CLAUDE_HINTS", str(DB_PATH.parent / "claude_hints.json")))  # hints from Claude: cache and today's count
DB_HEALTH_PATH = Path(os.environ.get("PM_DB_HEALTH", str(DB_PATH.parent / "db_health.json")))  # the last database check
MESSAGES_PATH = Path(os.environ.get("PM_MESSAGES", str(DB_PATH.parent / "messages.json")))  # messages to screens
DEPLOY_PATH = Path(os.environ.get("PM_DEPLOY", str(DB_PATH.parent / "deploy.json")))  # deployment groups (1.146)
DEPLOY_SECRETS = Path(os.environ.get("PM_DEPLOY_SECRETS", str(DB_PATH.parent / "deploy_secrets.json")))  # install options: not exported
PACKAGES_DIR = Path(os.environ.get("PM_PACKAGES", str(DB_PATH.parent / "packages")))   # your own installers: not exported
PACKAGE_MAX = 2 * 1024 ** 3          # an installer, at most
TRANSFORM_MAX = 20 * 1024 ** 2       # a transform
ACTIONS_PATH = Path(os.environ.get("PM_ACTIONS", str(DB_PATH.parent / "actions.json")))  # actions from Rollcall (1.130)
SS_PATH = Path(os.environ.get("PM_SELFSERVICE", str(DB_PATH.parent / "selfservice.json")))  # Self Service (1.141)
ESCALATE_PATH = Path(os.environ.get("PM_ESCALATE", str(DB_PATH.parent / "escalate.json")))  # open alerts, acknowledged or not (1.144)
MEDIA_AGENT_PATH = Path(os.environ.get("PM_MEDIA_AGENT", str(DB_PATH.parent / "media_agent.json")))  # agents' media answers (1.145)
BLIPS_PATH = Path(os.environ.get("PM_BLIPS", str(DB_PATH.parent / "blips.json")))  # shared blips (1.144, blips.py)
DCH_DIR = Path(os.environ.get("PM_DCH", str(DB_PATH.parent / "dchealth")))  # each DC's last health checks (1.138)
FIRETV_KEY = ftlib.Key(Path(os.environ.get("PM_FIRETV_KEY", str(DB_PATH.parent / "firetv" / "adbkey"))))  # Rollcall's ADB key
AGENT_TLS = agenttls.AgentTLS(Path(os.environ.get("PM_AGENT_TLS", str(DB_PATH.parent / "agent_tls"))))
AGENT_SETTINGS = Path(os.environ.get("PM_AGENT_SETTINGS", str(DB_PATH.parent / "agent_settings.json")))
# Rollcall's own key for signing agent updates and the addresses agents report to (private: never leaves it)
UPDATE_KEY_PATH = Path(os.environ.get("PM_UPDATE_KEY", str(DB_PATH.parent / "update_key.pem")))
SIGNER = updatesign.SigningKey(UPDATE_KEY_PATH)
# Rollcall's key for router agents, in usign's format, which OpenWrt checks itself (1.133)
ROUTER_KEY_PATH = Path(os.environ.get("PM_ROUTER_KEY", str(DB_PATH.parent / "router_key.json")))
ROUTER_KEY = routersign.RouterKey(ROUTER_KEY_PATH)
SSL_DIR = Path(os.environ.get("PM_SSL_DIR", "/ssl"))
DAY = 86400
SECURITY_HIDDEN = "Security details are visible to Home Assistant admins"
SECURITY_KEYS = ("agent_security", "agent_domain", "agent_secrets", "agent_integrity", "agent_vulns")
COMPRESS_MIN = 2048   # bytes: smaller responses aren't worth compressing
UPS_LIMIT_KEYS = {"runtime_warn": (0, 600), "runtime_crit": (0, 600), "load_warn": (1, 100),
                  "mem_warn": (0, 100), "cpu_warn": (0, 100)}   # a switch or router's own memory and CPU (1.141; 0: off)


def clean_ups_limits(raw, strict: bool = False) -> dict:
    """A UPS's own limits: whole minutes (0 turns that level off) and a load %. Bad values are
    dropped when loading, or refused when strict (from the dashboard)."""
    out = {}
    for k, v in (raw or {}).items() if isinstance(raw, dict) else []:
        if k not in UPS_LIMIT_KEYS:
            continue
        lo, hi = UPS_LIMIT_KEYS[k]
        try:
            if k in ("mem_warn", "cpu_warn"):   # a % of memory or CPU: to one decimal place
                n = round(float(v), 1)
                n = int(n) if n.is_integer() else n
                if not lo <= n <= hi:
                    raise ValueError
                out[k] = n
                continue
            n = int(float(v))
            if not lo <= n <= hi or float(v) != n:
                raise ValueError
        except (TypeError, ValueError):
            if strict:
                raise ValueError(f"{ {'load_warn': 'load', 'mem_warn': 'memory', 'cpu_warn': 'CPU'}.get(k, 'runtime')} must be a {'number' if k in ('mem_warn', 'cpu_warn') else 'whole number'} from {lo} to {hi}") from None
            continue
        out[k] = n
    return out


SUBTITLES = ("", "auto", "model", "os", "address", "user", "none")  # "" = the add-on's name_line default  # checks whose detail names accounts
BUCKETS = 48  # 24h strip on the dashboard, 30 min per bucket

log = logging.getLogger("ping_monitor")

DEFAULTS = {
    "interval": 300,
    "retry_interval": 300,
    "ping_count": 3,
    "ping_timeout": 2,
    "service_timeout": 5,
    "service_concurrency": 64,
    "history_days": 7,
    "metrics_days": 365,
    "notify_services": [],
    "escalate_minutes": 0,   # a red alert not acknowledged this long goes to escalate_services (1.144)
    "escalate_services": [],
    "persistent_notification": True,
    "notify_recovery": True,
    "voice_targets": [],
    "voice_tts": "",
    "voice_from": "07:00",
    "voice_to": "22:00",
    "voice_recovery": False,
    "log_level": "info",
    "ingress_only": True,
    "maintenance_minutes": 30,
    "notification_url": "",
    "email_send": "off",
    "email_to": [],
    "email_from": "",
    "email_red": True,
    "email_recovery": True,
    "email_warnings": False,
    "email_digest": True,
    "email_digest_time": "08:00",
    **{f"email_about_{c}": True for c in emaillib.CATEGORIES},
    "smtp_host": "",
    "smtp_port": 25,
    "smtp_security": "starttls",
    "smtp_check_certificate": True,
    "smtp_username": "",
    "smtp_password": "",
    "m365_tenant_id": "",
    "m365_client_id": "",
    "m365_client_secret": "",
    "admin_only_changes": True,
    "editors": [],
    "cert_warn_days": 30,
    "cert_crit_days": 7,
    "cert_weak_tls": True,
    "agent_weak_tls": "warn",
    "ups_runtime_warn_minutes": 15,
    "ups_runtime_crit_minutes": 5,
    "ups_load_warn": 80,
    "agent_stale_minutes": 15,
    "agent_slow_seconds": 120,
    "agent_disk_warn": 15,
    "agent_disk_crit": 5,
    "agent_memory_warn": 90,
    "agent_memory_crit": 95,
    "agent_cpu_warn": 90,
    "agent_cpu_reports": 3,
    "messages": False,
    "agent_actions": False,
    "compromise_check": True,
    "threatfox_api_key": "",
    "agent_failed_logons": 20,
    "agent_laps_overdue_days": 3,
    "agent_krbtgt_days": 180,
    "agent_gpo_alert": True,   # Group Policy changes on a DC go amber for 24 h (1.144)
    "agent_priv_alert": "red",  # someone added to a privileged group: red on servers, amber on workstations (1.144)
    "agent_sso_key_days": 30,
    "agent_machine_key_days": 180,
    "agent_bitlocker_require": "workstations",
    "agent_sql_backup_hours": 36,
    "printer_supply_warn": 10,
    "offline": False,
    "software_updates": True,
    "vuln_checks": True,
    "vuln_min_score": 9,
    "vuln_linux_source": "local",
    "vuln_skip_os": [],
    "vuln_third_party": True,
    "vuln_skip_os_programs": [],
    "secret_ignore_folders": [],
    "vuln_software_extra": [],
    "wordpress_checks": True,
    "wordfence_api_key": "",
    "action1_region": "off", "action1_client_id": "", "action1_client_secret": "", "action1_org": "",
    "agent_secret_scan": "off",
    "agent_sfc": "off", "agent_sfc_day": "sunday", "agent_sfc_hour": 3, "agent_sfc_dism": False, "agent_sfc_spread": 120,
    "agent_sfc_ignore": ["LServer_PKConfig.xml", "tls_branding_config.xml"],
    "agent_service": "off",
    "name_line": "auto",
    "ip_ranges": [],
    "rdp_links": True,
    "multiboot_offer": True,   # the "Same PC as another device?" box on devices' pages (1.143)
    "api_enabled": False,
    "overview_cards": ["disks", "backups", "certs", "signins"],   # the Overview's cards (1.139)
    "app_updates": False,
    "app_update_allow": [],
    "wg_endpoint": "",
    "wg_server_public_key": "",
    "wg_subnet": "",
    "wg_rollcall_addr": "",
    "rdp_gateway": "",
    "agent_exchange_queue_warn": 250,
    "agent_time_warn_seconds": 60,
    "agent_time_crit_seconds": 240,
    "agent_patch_days": 60,
    "agent_security_alerts": True,
    "agent_event_alerts": True,
    "agent_event_watch": list(agentlib.DEFAULT_EVENT_WATCH),
    "agent_event_logs": [],
    "agent_security_alert_ids": list(agentlib.DEFAULT_SECURITY_ALERT_IDS),
    "agent_watch_services": [],
    "agent_ignore": [],
    "agent_auto_add": True,
    "agent_ssl": False,
    "agent_certfile": "fullchain.pem",
    "agent_keyfile": "privkey.pem",
    "claude_hints": False,
    "claude_api_key": "",
    "claude_model": "claude-haiku-5-5",
    "claude_hints_per_day": 30,
    "ai_provider": "anthropic",
    "openai_api_key": "",
    "openai_model": "gpt-5.4-mini",
    "gemini_api_key": "",
    "gemini_model": "gemini-3.5-flash-lite",
    "hosts": [],
}

# --------------------------------------------------------------------------
# Service check presets
# --------------------------------------------------------------------------
# HTTP checks pass on any response below 500: a 401 from Windows auth or a 302
# to a login page still means the app is answering. 5xx (e.g. a stopped IIS
# app pool's 503), timeouts and refused connections fail.
# One row per preset: (name, title shown in the form, group, [(label, check)...]).
# Groups and rows appear in the Add/Edit form in this order. Where an app has
# its own health/status endpoint that's used; otherwise its default port.
# Ports are the defaults - use a custom check if yours differs.
_W, _DB, _MAIL, _REM, _VIRT, _NET, _HOME, _MEDIA, _DL, _MON, _OTHER = (
    "Windows & Microsoft", "Databases", "Mail & files", "Remote access",
    "Virtualisation & storage", "Network & infrastructure", "Home & automation",
    "Media", "Downloads", "Monitoring & development", "Other")
PRESET_TABLE: list[tuple[str, str, str, list[tuple[str, str]]]] = [
    # Windows & Microsoft
    ("dc", "Domain controller", _W, [("DNS", "tcp:53"), ("Kerberos", "tcp:88"), ("LDAP", "tcp:389"),
                                     ("SMB", "tcp:445"), ("GC", "tcp:3268")]),
    ("dns", "DNS server", _W, [("DNS", "tcp:53")]),
    ("ldap", "LDAP", _W, [("LDAP", "tcp:389")]),
    ("ldaps", "LDAPS (secure LDAP)", _W, [("LDAPS", "tcp:636")]),
    ("fileserver", "File server", _W, [("SMB", "tcp:445")]),
    ("rds", "Remote Desktop", _W, [("RDP", "tcp:3389")]),
    ("sql", "SQL Server", _W, [("SQL", "tcp:1433")]),
    ("iis", "IIS (HTTP)", _W, [("HTTP", "http:80/")]),
    ("iis-https", "IIS (HTTPS)", _W, [("HTTPS", "https:443/")]),
    ("sharepoint", "SharePoint", _W, [("SharePoint", "https:443/")]),
    ("exchange", "Exchange", _W, [("OWA", "https:443/owa"), ("SMTP", "tcp:25")]),
    ("wsus", "WSUS", _W, [("WSUS", "tcp:8530")]),
    ("adfs", "AD FS", _W, [("ADFS", "https:443/FederationMetadata/2007-06/FederationMetadata.xml")]),
    ("adcs", "Certificate Services", _W, [("CertSrv", "http:80/certsrv/")]),
    ("configmgr", "ConfigMgr management point", _W, [("MP", "http:80/sms_mp/.sms_aut?mplist")]),
    ("kms", "KMS", _W, [("KMS", "tcp:1688")]),
    ("winrm", "WinRM", _W, [("WinRM", "tcp:5985")]),
    ("veeam", "Veeam Backup & Replication", _W, [("Veeam", "tcp:9392")]),
    ("rdweb", "RD Web Access", _W, [("RD Web", "https:443/RDWeb/")]),
    ("rdgateway", "RD Gateway", _W, [("RD Gateway", "tcp:443")]),
    # Databases
    ("mysql", "MySQL / MariaDB", _DB, [("MySQL", "tcp:3306")]),
    ("postgres", "PostgreSQL", _DB, [("PostgreSQL", "tcp:5432")]),
    ("mongodb", "MongoDB", _DB, [("MongoDB", "tcp:27017")]),
    ("redis", "Redis", _DB, [("Redis", "tcp:6379")]),
    ("oracle", "Oracle", _DB, [("Oracle", "tcp:1521")]),
    ("elasticsearch", "Elasticsearch", _DB, [("Elasticsearch", "http:9200/")]),
    ("influxdb", "InfluxDB", _DB, [("InfluxDB", "http:8086/ping")]),
    # Mail & files
    ("smtp", "SMTP", _MAIL, [("SMTP", "tcp:25")]),
    ("imap", "IMAPS", _MAIL, [("IMAPS", "tcp:993")]),
    ("pop3", "POP3S", _MAIL, [("POP3S", "tcp:995")]),
    ("ftp", "FTP", _MAIL, [("FTP", "tcp:21")]),
    ("nextcloud", "Nextcloud", _MAIL, [("Nextcloud", "https:443/status.php")]),
    # Remote access
    ("ssh", "SSH / SFTP", _REM, [("SSH", "tcp:22")]),
    ("vnc", "VNC", _REM, [("VNC", "tcp:5900")]),
    ("telnet", "Telnet", _REM, [("Telnet", "tcp:23")]),
    # Virtualisation & storage
    ("proxmox", "Proxmox VE", _VIRT, [("Proxmox", "https:8006/")]),
    ("pbs", "Proxmox Backup Server", _VIRT, [("PBS", "https:8007/")]),
    ("esxi", "VMware ESXi", _VIRT, [("ESXi", "https:443/")]),
    ("vcenter", "VMware vCenter", _VIRT, [("vCenter", "https:443/ui/")]),
    ("vsphere-api", "VMware ESXi / vCenter health (read-only account)", _VIRT, [("vSphere", "vmware:vsphere")]),
    ("aria-ops", "VMware Aria Operations health", _VIRT, [("Aria Operations", "vmware:aria_ops")]),
    ("aria-auto", "VMware Aria Automation health", _VIRT, [("Aria Automation", "vmware:aria_auto")]),
    ("aria-logs", "VMware Aria Operations for Logs", _VIRT, [("Aria Logs", "vmware:aria_logs")]),
    ("synology", "Synology DSM", _VIRT, [("DSM", "https:5001/")]),
    ("qnap", "QNAP QTS", _VIRT, [("QTS", "http:8080/")]),
    ("truenas", "TrueNAS", _VIRT, [("TrueNAS", "https:443/")]),
    ("unraid", "Unraid", _VIRT, [("Unraid", "http:80/")]),
    ("portainer", "Portainer", _VIRT, [("Portainer", "https:9443/")]),
    # Network & infrastructure
    ("unifi", "UniFi controller (8443)", _NET, [("UniFi", "https:8443/"), ("Inform", "tcp:8080")]),
    ("unifi-os", "UniFi OS console", _NET, [("UniFi", "https:443/")]),
    ("unifi-os-server", "UniFi OS Server", _NET, [("UniFi", "https:11443/"), ("Inform", "tcp:8080")]),
    ("unifi-api", "UniFi (API)", _NET, [("UniFi devices", "unifi:device")]),
    ("idrac", "iDRAC / BMC", _NET, [("iDRAC", "https:443/")]),
    ("hpilo", "HPE iLO health", _NET, [("iLO", "ilo:device")]),
    ("pihole", "Pi-hole", _NET, [("DNS", "tcp:53"), ("Pi-hole", "http:80/admin/")]),
    ("adguard", "AdGuard Home", _NET, [("DNS", "tcp:53"), ("AdGuard", "http:80/")]),
    ("npm", "Nginx Proxy Manager", _NET, [("NPM", "http:81/")]),
    ("squid", "Web proxy", _NET, [("Proxy", "tcp:3128")]),
    ("printer", "Printer", _NET, [("Printer", "tcp:9100")]),
    ("omada", "TP-Link Omada controller", _NET, [("Omada", "https:8043/")]),
    ("mikrotik", "MikroTik (Winbox)", _NET, [("Winbox", "tcp:8291")]),
    ("opnsense-api", "OPNsense health (API key, no agent)", _NET, [("OPNsense", "opnsense:device")]),
    ("openfire", "Openfire / XMPP chat", _NET, [("XMPP", "tcp:5222"), ("Openfire admin", "http:9090/")]),
    ("snmp", "SNMP", _NET, [("SNMP", "snmp:device")]),
    ("cert", "Certificate expiry", _NET, [("Cert 443", "cert:443")]),
    ("syslog", "Syslog", _NET, [("Syslog", "syslog:device")]),
    ("camera", "Camera / NVR", _NET, [("RTSP", "tcp:554")]),
    ("onvif", "ONVIF camera", _NET, [("RTSP", "tcp:554"), ("ONVIF", "tcp:2020")]),
    ("voip", "VoIP / SIP", _NET, [("SIP", "sip:5060")]),
    ("ata2", "Two-line ATA", _NET, [("Line 1", "sip:5060"), ("Line 2", "sip:5061")]),
    ("starlink", "Starlink dish", _NET, [("Starlink", "starlink:device")]),
    # Home & automation
    ("homeassistant", "Home Assistant", _HOME, [("Home Assistant", "http:8123/")]),
    ("nodered", "Node-RED", _HOME, [("Node-RED", "http:1880/")]),
    ("mqtt", "MQTT broker", _HOME, [("MQTT", "tcp:1883")]),
    ("frigate", "Frigate NVR", _HOME, [("Frigate", "http:5000/api/version")]),
    ("zigbee2mqtt", "Zigbee2MQTT", _HOME, [("Zigbee2MQTT", "http:8080/")]),
    ("zwavejs", "Z-Wave JS UI", _HOME, [("Z-Wave JS", "http:8091/")]),
    ("esphome", "ESPHome dashboard", _HOME, [("ESPHome", "http:6052/")]),
    ("hue", "Philips Hue bridge", _HOME, [("Hue", "http:80/api/config")]),
    ("shelly", "Shelly device", _HOME, [("Shelly", "http:80/shelly")]),
    ("neohub", "Heatmiser neoHub", _HOME, [("neoHub API", "tcp:4243")]),
    ("vaultwarden", "Vaultwarden", _HOME, [("Vaultwarden", "http:80/alive")]),
    ("paperless", "Paperless-ngx", _HOME, [("Paperless", "http:8000/")]),
    ("uptimekuma", "Uptime Kuma", _HOME, [("Uptime Kuma", "http:3001/")]),
    # Media
    ("plex", "Plex", _MEDIA, [("Plex", "http:32400/identity")]),
    ("jellyfin", "Jellyfin", _MEDIA, [("Jellyfin", "http:8096/health")]),
    ("jellyfin-api", "Jellyfin health (API key)", _MEDIA, [("Jellyfin", "jellyfin:device")]),
    ("plex-api", "Plex (token)", _MEDIA, [("Plex", "plex:device")]),
    # Download and request apps, read with their API keys (1.143)
    *[(f"{a}-api", f"{malib.name(a)} (API key)", _MEDIA, [(malib.name(a), f"media:{a}")]) for a in malib.APPS],
    ("firetv", "Fire TV / Android TV", _MEDIA, [("Fire TV", "firetv:device")]),
    ("emby", "Emby", _MEDIA, [("Emby", "http:8096/emby/System/Info/Public")]),
    ("immich", "Immich", _MEDIA, [("Immich", "http:2283/api/server/ping")]),
    ("audiobookshelf", "Audiobookshelf", _MEDIA, [("Audiobookshelf", "http:13378/")]),
    ("navidrome", "Navidrome", _MEDIA, [("Navidrome", "http:4533/")]),
    ("tautulli", "Tautulli", _MEDIA, [("Tautulli", "http:8181/")]),
    ("overseerr", "Overseerr / Jellyseerr", _MEDIA, [("Overseerr", "http:5055/api/v1/status")]),
    ("ombi", "Ombi", _MEDIA, [("Ombi", "http:5000/")]),
    # Downloads
    ("sonarr", "Sonarr", _DL, [("Sonarr", "http:8989/ping")]),
    ("radarr", "Radarr", _DL, [("Radarr", "http:7878/ping")]),
    ("lidarr", "Lidarr", _DL, [("Lidarr", "http:8686/ping")]),
    ("prowlarr", "Prowlarr", _DL, [("Prowlarr", "http:9696/ping")]),
    ("sabnzbd", "SABnzbd", _DL, [("SABnzbd", "http:8080/")]),
    ("qbittorrent", "qBittorrent", _DL, [("qBittorrent", "http:8080/")]),
    ("transmission", "Transmission", _DL, [("Transmission", "http:9091/transmission/web/")]),
    # Monitoring & development
    ("grafana", "Grafana", _MON, [("Grafana", "http:3000/api/health")]),
    ("prometheus", "Prometheus", _MON, [("Prometheus", "http:9090/-/healthy")]),
    ("gitea", "Gitea / Forgejo", _MON, [("Gitea", "http:3000/api/healthz")]),
    ("jenkins", "Jenkins", _MON, [("Jenkins", "http:8080/login")]),
    # Other
    ("http", "Web server (HTTP)", _OTHER, [("HTTP", "http:80/")]),
    ("https", "Web server (HTTPS)", _OTHER, [("HTTPS", "https:443/")]),
]
PRESETS: dict[str, list[tuple[str, str]]] = {n: checks for n, _t, _g, checks in PRESET_TABLE}
PRESET_INFO = [(n, t, g) for n, t, g, _c in PRESET_TABLE]
# A line of explanation, shown when hovering over a service in the form (and found by its search)
PRESET_NOTES = {
    "ombi": "Ombi media request site",
    "dc": "DNS, Kerberos, LDAP, SMB and Global Catalog", "rds": "Remote Desktop / Terminal Server",
    "adcs": "Certificate Services web enrolment (/certsrv)", "configmgr": "ConfigMgr / SCCM management point",
    "kms": "KMS activation", "winrm": "WinRM / PowerShell remoting",
    "rdweb": "Remote Desktop Web Access page (/RDWeb)", "rdgateway": "Remote Desktop Gateway (HTTPS 443)",
    "smtp": "SMTP relay or mail server", "imap": "IMAP over TLS", "pop3": "POP3 over TLS",
    "telnet": "Telnet (switches, old kit)", "unifi": "UniFi Network, old self-hosted controller",
    "unifi-os": "UniFi OS console, e.g. Cloud Key or UDM", "unifi-os-server": "UniFi OS Server, self-hosted",
    "unifi-api": "UniFi Network, read with an API key or a local account: access points and switches offline or restarting, which access point each Wi-Fi device is on, and clients Rollcall doesn't monitor",
    "idrac": "Dell iDRAC or another server management controller", "squid": "Squid or another web proxy",
    "hpilo": "HPE iLO 3 or iLO 4: drives, fans, temperatures and power supplies (needs an iLO login)",
    "vsphere-api": "ESXi host or vCenter, read only: hardware sensors, hosts, maintenance mode, datastores, VMs, alarms, "
                   "clusters, and vCenter's appliance health, services, backup and updates (needs a read-only account)",
    "opnsense-api": "OPNsense without an agent, read with an API key: gateways, CARP, IPsec, OpenVPN, the state table, "
                    "memory, temperatures and updates (read only)",
    "aria-ops": "Aria Operations: node online, version and active critical alerts (needs a read-only account)",
    "aria-auto": "Aria Automation: its health page, version and that the account can log in",
    "aria-logs": "Aria Operations for Logs: version and that the account can log in",
    "jellyfin-api": "Version, pending restart, updates, failed scheduled tasks and active streams (needs a Jellyfin API key)",
    "plex-api": "Version, updates and what's playing, by whom (needs a Plex token)",
    **{f"{a}-api": d for a, d in {
        "sonarr": "Sonarr: version, its own health warnings, the download queue, free space and updates (needs its API key)",
        "radarr": "Radarr: version, its own health warnings, the download queue, free space and updates (needs its API key)",
        "lidarr": "Lidarr: version, its own health warnings, the download queue, free space and updates (needs its API key)",
        "readarr": "Readarr: version, its own health warnings, the download queue, free space and updates (needs its API key)",
        "prowlarr": "Prowlarr: version, indexer health warnings and updates (needs its API key)",
        "bazarr": "Bazarr: version and its own health issues (needs its API key)",
        "sabnzbd": "SABnzbd: paused or downloading, speed, the queue, free space, warnings and failed downloads (needs its API key)",
        "ombi": "Ombi: requests waiting for approval (needs its API key)",
        "overseerr": "Overseerr or Jellyseerr: version, requests waiting, updates and restarts needed (needs its API key)"}.items()},
    "firetv": "Fire TV stick or Android TV, over network ADB: Fire OS version, CPU, memory, storage, Wi-Fi, apps (read only)",
    "starlink": "Starlink dish: online, outages, obstructions, latency, drops, throughput and the dish's own alerts",
    "printer": "Network printer (raw printing on 9100)",
    "snmp": "Switch ports and PoE, NAS disks and RAID, UPS battery and power, printer supplies, Sophos firewall VPNs",
    "cert": "Warns before the HTTPS certificate on 443 expires",
    "syslog": "Keep this device's log messages and alert on errors",
    "camera": "IP camera or NVR (RTSP)", "onvif": "IP camera with RTSP and ONVIF, e.g. TP-Link Tapo",
    "voip": "VoIP phone, ATA or PBX (SIP on UDP 5060)", "ata2": "Two-line ATA, e.g. Cisco SPA112/122 (SIP lines 1 and 2)",
    "mqtt": "MQTT broker, e.g. Mosquitto", "fileserver": "File server (SMB)",
    "omada": "TP-Link Omada software controller", "mikrotik": "MikroTik router or switch (Winbox port)",
    "openfire": "Openfire or another XMPP chat server, and Openfire's admin console",
    "zigbee2mqtt": "Zigbee2MQTT web interface", "zwavejs": "Z-Wave JS UI web interface",
    "esphome": "ESPHome dashboard", "hue": "Philips Hue bridge", "shelly": "Shelly relay, plug or sensor",
    "neohub": "Heatmiser neoHub local API (secure WebSocket on 4243, always on)",
}
ALIASES = {
    "smb": "fileserver", "file": "fileserver", "rdp": "rds", "terminal": "rds",
    "domain": "dc", "mssql": "sql", "owa": "exchange",
    "tapo": "onvif", "heatmiser": "neohub", "neostat": "neohub", "zigbee": "zigbee2mqtt", "zwave": "zwavejs",
    "xmpp": "openfire", "jabber": "openfire", "winbox": "mikrotik", "rdgw": "rdgateway",
    "ilo": "idrac", "bmc": "idrac", "ipmi": "idrac",
    "jellyfin-health": "jellyfin-api", "jellyfinapi": "jellyfin-api", "plexapi": "plex-api", "plex-token": "plex-api",
    "esxi-api": "vsphere-api", "vcenter-api": "vsphere-api", "vmware-api": "vsphere-api", "vrops": "aria-ops",
    "aria-operations": "aria-ops", "vra": "aria-auto", "aria-automation": "aria-auto", "vrli": "aria-logs", "log-insight": "aria-logs",
    "ilo3": "hpilo", "ilo4": "hpilo", "hp-ilo": "hpilo", "hpe-ilo": "hpilo", "ilo-health": "hpilo",
    "mariadb": "mysql", "postgresql": "postgres", "pgsql": "postgres", "mongo": "mongodb",
    "elastic": "elasticsearch", "influx": "influxdb", "certsrv": "adcs", "sccm": "configmgr",
    "mecm": "configmgr", "sftp": "ssh", "pve": "proxmox", "vmware": "esxi", "dsm": "synology",
    "nvr": "camera", "rtsp": "camera", "ha": "homeassistant", "node-red": "nodered",
    "mosquitto": "mqtt", "bitwarden": "vaultwarden", "kuma": "uptimekuma",
    "jellyseerr": "overseerr", "forgejo": "gitea", "pi-hole": "pihole",
    "sip": "voip", "ata": "voip", "pbx": "voip", "phone": "voip", "asterisk": "voip", "freepbx": "voip", "3cx": "voip",
    "spa112": "ata2", "spa122": "ata2", "dishy": "starlink", "satellite": "starlink",
    "fire-tv": "firetv", "firestick": "firetv", "androidtv": "firetv", "android-tv": "firetv", "adb": "firetv",
}


def preset_summary(name: str) -> str:
    """Short description of what a preset checks, e.g. 'TCP 1433' or 'DNS 53 · LDAP 389'."""
    checks = PRESETS[name]

    def short(spec: str) -> str:
        kind, _, rest = spec.partition(":")
        if spec == "snmp:device":
            return "SNMP polling"
        if spec == "syslog:device":
            return "log messages"
        if spec == "ilo:device":
            return "health, with an iLO login"
        if spec == "jellyfin:device":
            return "health and tasks, with an API key"
        if kind == "vmware":
            return f"{vmlib.PRODUCTS.get(rest, 'VMware')}, read only"
        if spec == "opnsense:device":
            return "its API, read only"
        if spec == "plex:device":
            return "what's playing, with a Plex token"
        if kind == "media":
            return "status, with its API key"
        if spec == "starlink:device":
            return "status, outages and alerts"
        if spec == "unifi:device":
            return "devices, clients and events, read only"
        if spec == "firetv:device":
            return "over network ADB, read only"
        if kind == "tcp":
            return f"TCP {rest}"
        if kind == "cert":
            return f"certificate on {rest}"
        if kind == "sip":
            return f"SIP {rest}"
        if kind in ("http", "https"):
            port, _, path = rest.partition("/")
            first = path.split("/")[0].split("?")[0]
            return f"{kind.upper()} {port}" + (f" /{first}" + ("…" if len(first) < len(path.rstrip("/")) else "") if first else "")
        return spec
    if len(checks) == 1:
        return short(checks[0][1])
    return " · ".join(f"{label} {short(spec).removeprefix('TCP ')}" for label, spec in checks)


_LABELLED = re.compile(r"^([^=:/]+)=(.+)$")
_TCP = re.compile(r"^tcp:(\d{1,5})$", re.I)
_ADDR = r"(?:[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\])"
_PING = re.compile(rf"^ping:({_ADDR})$", re.I)             # another address of the same device
_CERT = re.compile(rf"^cert(?::({_ADDR}))?(?::(\d{{1,5}}))?$", re.I)  # certificate expiry: cert, cert:8443, cert:host:443
_SIP = re.compile(rf"^sip(?::({_ADDR}))?(?::(\d{{1,5}}))?$", re.I)  # SIP OPTIONS over UDP: sip, sip:5061, sip:host:5060
_TCP_AT = re.compile(rf"^tcp:({_ADDR}):(\d{{1,5}})$", re.I)  # a port on another address
_REL_HTTP = re.compile(r"^(https?):(\d{1,5})(/.*)?$", re.I)
# A Home Assistant entity, optionally with a condition: ha:sensor.office_ap_cpu_utilization>90
_HA = re.compile(r"^ha:([a-z_]+\.[a-z0-9_]+)\s*(?:(>=|<=|!=|>|<|=)\s*(\S.{0,60}))?$", re.I)
HA_OPS = {">": "above", ">=": "at or above", "<": "below", "<=": "at or below", "=": "is", "!=": "isn't"}


def ha_label(entity: str) -> str:
    """'sensor.office_ap_cpu_utilization' -> 'CPU'; falls back to the last words of the id."""
    e = entity.split(".", 1)[1]
    for word, label in (("cpu", "CPU"), ("memory", "Memory"), ("mem_", "Memory"), ("temperature", "Temp"),
                        ("uptime", "Uptime"), ("clients", "Clients"), ("state", "State"), ("load", "Load")):
        if word in e:
            return label
    return " ".join(e.split("_")[-2:]).capitalize()


def clean_reading_setting(v) -> dict:
    """One reading's name and alert limits, checked."""
    v = v if isinstance(v, dict) else {}
    out = {}
    name = str(v.get("name") or "").strip()
    if name:
        if len(name) > 40 or not name.isprintable():
            raise ValueError("Reading names are up to 40 ordinary characters")
        out["name"] = name
    for k in ("warn", "crit"):
        if v.get(k) not in (None, ""):
            try:
                out[k] = float(v[k]) if not float(v[k]).is_integer() else int(float(v[k]))
            except (TypeError, ValueError):
                raise ValueError("Alert limits must be numbers") from None
    return out


def clean_readings_cfg(raw) -> dict:
    out = {}
    for k, v in (raw.items() if isinstance(raw, dict) else []):
        if re.fullmatch(r"[a-z0-9_]{1,24}", str(k)):
            try:
                c = clean_reading_setting(v)
            except ValueError:
                continue
            if c:
                out[str(k)] = c
    return out


def parse_check(entry: str, label: str | None = None) -> list[dict]:
    """Turn one `checks:` entry into one or more service definitions.

    Accepts a preset (`sql`), `tcp:PORT`, `http:PORT/path`, `https:PORT/path`,
    a full URL, and an optional `Label=` prefix on any of the non-preset forms.
    """
    entry = str(entry).strip()
    low = entry.lower()
    m = _LABELLED.match(entry)
    if m and not low.startswith(("http://", "https://")):
        return parse_check(m.group(2), m.group(1).strip())
    name = ALIASES.get(low, low)
    if name in PRESETS:
        items = PRESETS[name]
        return [d for lab, spec in items
                for d in parse_check(spec, label if label and len(items) == 1 else lab)]
    if (m := _CERT.match(entry)) and not (m.group(1) and m.group(1).isdigit() and m.group(2)):
        addr, port = m.group(1), m.group(2)
        if addr and addr.isdigit() and not port:  # "cert:8443"
            addr, port = None, addr
        port = int(port or 443)
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range in '{entry}'")
        addr = addr.strip("[]") if addr else None
        return [{"label": label or (f"Cert {port}" + (f" {addr}" if addr else "")), "kind": "cert", "port": port, "url": None,
                 "desc": f"certificate on {addr}:{port}" if addr else f"certificate on port {port}", "target": addr}]
    if (m := _SIP.match(entry)) and not (m.group(1) and m.group(1).isdigit() and m.group(2)):
        addr, port = m.group(1), m.group(2)
        if addr and addr.isdigit() and not port:  # "sip:5061"
            addr, port = None, addr
        port = int(port or 5060)
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range in '{entry}'")
        addr = addr.strip("[]") if addr else None
        return [{"label": label or (f"SIP {port}" + (f" {addr}" if addr else "")), "kind": "sip", "port": port, "url": None,
                 "desc": f"SIP on {addr}:{port} (UDP)" if addr else f"SIP on UDP {port}", "target": addr}]
    if m := _PING.match(entry):
        addr = m.group(1).strip("[]")
        return [{"label": label or addr, "kind": "ping", "port": None, "url": None, "desc": f"ping {addr}", "target": addr}]
    if m := _TCP_AT.match(entry):
        addr, port = m.group(1).strip("[]"), int(m.group(2))
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range in '{entry}'")
        return [{"label": label or f"TCP {port} on {addr}", "kind": "tcp", "port": port, "url": None,
                 "desc": f"tcp/{port} on {addr}", "target": addr}]
    if m := _TCP.match(entry):
        port = int(m.group(1))
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range in '{entry}'")
        return [{"label": label or f"TCP {port}", "kind": "tcp", "port": port,
                 "url": None, "desc": f"tcp/{port}"}]
    if m := _REL_HTTP.match(entry):
        scheme, port, path = m.group(1).lower(), int(m.group(2)), m.group(3) or "/"
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range in '{entry}'")
        return [{"label": label or f"{scheme.upper()} {port}", "kind": "http", "port": port,
                 "url": f"{scheme}://{{host}}:{port}{path}", "desc": f"{scheme}:{port}{path}",
                 "fallback": True}]
    if low == "hadev:device":
        return [{"label": label or "Home Assistant", "kind": "hadev", "port": None, "url": None,
                 "desc": "the linked Home Assistant device"}]
    if low == "syslog:device":
        return [{"label": label or "Syslog", "kind": "syslog", "port": 514, "url": None, "desc": "syslog"}]
    if low == "snmp:device":
        return [{"label": label or "SNMP", "kind": "snmp", "port": 161, "url": None, "desc": "snmp"}]
    if low == "ilo:device":
        return [{"label": label or "iLO", "kind": "ilo", "port": 443, "url": None, "desc": "ilo"}]
    if low == "jellyfin:device":
        return [{"label": label or "Jellyfin", "kind": "jellyfin", "port": None, "url": None, "desc": "jellyfin api"}]
    if (m := re.match(r"^media:([a-z]+)$", low)) and m.group(1) in malib.APPS:   # Sonarr, SABnzbd, Ombi... (1.143)
        return [{"label": label or malib.name(m.group(1)), "kind": "media", "port": None, "url": None, "desc": f"media {m.group(1)}"}]
    if low == "opnsense:device":
        return [{"label": label or "OPNsense", "kind": "opnsense", "port": None, "url": None, "desc": "opnsense api"}]
    if m := re.match(r"^vmware:(vsphere|aria_ops|aria_auto|aria_logs)$", low):
        return [{"label": label or vmlib.PRODUCTS[m.group(1)], "kind": "vmware", "port": 443, "url": None,
                 "desc": "vmware " + m.group(1), "entity": m.group(1)}]
    if low == "plex:device":
        return [{"label": label or "Plex", "kind": "plex", "port": None, "url": None, "desc": "plex api"}]
    if low == "starlink:device":
        return [{"label": label or "Starlink", "kind": "starlink", "port": None, "url": None, "desc": "starlink"}]
    if low == "unifi:device":   # UniFi Network's API (unifi.py, 1.144)
        return [{"label": label or "UniFi devices", "kind": "unifi", "port": None, "url": None, "desc": "unifi"}]
    if m := re.match(r"^firetv:(device|\d{1,5})$", low):  # Fire TV over network ADB, port 5555 unless given
        port = ftlib.DEFAULT_PORT if m.group(1) == "device" else int(m.group(1))
        if not 0 < port < 65536:
            return None
        return [{"label": label or "Fire TV", "kind": "firetv", "port": port, "url": None, "desc": "firetv"}]
    if m := _HA.match(entry):
        entity, op, value = m.group(1).lower(), m.group(2), (m.group(3) or "").strip()
        if op in (">", ">=", "<", "<="):
            try:
                float(value)
            except ValueError:
                raise ValueError(f"'{entry}': {op} needs a number")
        cond = f" {op} {value}" if op else ""
        return [{"label": label or ha_label(entity), "kind": "ha", "port": None, "url": None,
                 "desc": f"ha:{entity}{cond}", "entity": entity, "op": op, "value": value or None}]
    if m := readlib.RE.match(entry):  # one of an integration's readings: reading:starlink.latency>80
        src, rid, op, value = m.group(1).lower(), m.group(2).lower(), m.group(3), (m.group(4) or "").strip()
        if src not in readlib.SOURCES:
            raise ValueError(f"'{entry}': unknown source (one of {', '.join(readlib.SOURCES)})")
        if op in (">", ">=", "<", "<="):
            try:
                float(value)
            except ValueError:
                raise ValueError(f"'{entry}': {op} needs a number")
        cond = f" {op} {value}" if op else ""
        return [{"label": label or rid.replace("_", " ").capitalize(), "kind": "reading", "port": None, "url": None,
                 "desc": f"{readlib.SOURCES[src]} {rid.replace('_', ' ')}{cond}", "entity": f"{src}.{rid}",
                 "op": op, "value": value or None}]
    if low.startswith(("http://", "https://")):
        u = urlparse(entry)
        if not u.netloc:
            raise ValueError(f"bad URL '{entry}'")
        return [{"label": label or u.netloc, "kind": "http", "port": u.port,
                 "url": entry, "desc": entry}]
    raise ValueError(f"unknown check '{entry}' (presets: {', '.join(sorted(PRESETS))})")


# --------------------------------------------------------------------------
# Monitoring schedules: some devices are only meant to be on at certain times
# --------------------------------------------------------------------------
DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
_HHMM = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$|^24:00$")
TZ = None  # Home Assistant's time zone, set at start-up


def _mins(hhmm: str) -> int:
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def clean_schedule(raw) -> dict | None:
    """None means monitored all the time. Otherwise {"windows": [...], "grace": minutes}."""
    if not raw:
        return None
    if not isinstance(raw, dict):
        raise ValueError("Invalid schedule")
    wins = raw.get("windows") or []
    if not isinstance(wins, list) or not 1 <= len(wins) <= 20:
        raise ValueError("A schedule needs between 1 and 20 time windows")
    out = []
    for w in wins:
        if not isinstance(w, dict):
            raise ValueError("Invalid time window")
        days = sorted({int(d) for d in (w.get("days") or []) if str(d).isdigit() and 0 <= int(d) <= 6})
        start, end = str(w.get("start") or "").strip(), str(w.get("end") or "").strip()
        if not days:
            raise ValueError("Pick at least one day for each time window")
        if not _HHMM.match(start) or not _HHMM.match(end) or start == "24:00":
            raise ValueError("Times must be HH:MM, e.g. 07:30")
        if _mins(start) == _mins(end) % 1440:
            raise ValueError(f"A window can't start and end at the same time ({start})")
        out.append({"days": days, "start": f"{_mins(start) // 60:02d}:{_mins(start) % 60:02d}", "end": end if end == "24:00" else f"{_mins(end) // 60:02d}:{_mins(end) % 60:02d}"})
    try:
        grace = int(raw.get("grace", 15))
    except (TypeError, ValueError):
        raise ValueError("The start-up allowance must be a number of minutes")
    if not 0 <= grace <= 240:
        raise ValueError("The start-up allowance must be between 0 and 240 minutes")
    return {"windows": out, "grace": grace}


def _grace_minutes(value, default: int = 15) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return v if 0 <= v <= 240 else default


def startup_until(h, now: float) -> float | None:
    """While a scheduled or "whenever it's on" device is starting up, the time its start-up
    allowance ends (services and agent checks don't alert until then); otherwise None."""
    if h.maint_until or h.off_schedule or not h.sched_started:
        return None
    minutes = h.startup_grace if h.expect_off else (h.schedule or {}).get("grace", 15) if h.schedule else 0
    end = h.sched_started + minutes * 60
    return end if now < end else None


def schedule_intervals(sched: dict, now: float) -> list[tuple[float, float]]:
    """The schedule's on-periods from yesterday to 8 days ahead, merged, as timestamps."""
    tz = TZ or datetime.now().astimezone().tzinfo
    today = datetime.fromtimestamp(now, tz).replace(hour=0, minute=0, second=0, microsecond=0)
    spans = []
    for offset in range(-1, 9):
        day = (today + timedelta(days=offset))
        midnight = datetime(day.year, day.month, day.day, tzinfo=tz)  # re-localise across DST changes
        for w in sched["windows"]:
            if midnight.weekday() not in w["days"]:
                continue
            a, b = _mins(w["start"]), _mins(w["end"])
            if b <= a:
                b += 1440  # runs past midnight
            st = midnight + timedelta(minutes=a)
            en = midnight + timedelta(minutes=b)
            spans.append((st.timestamp(), en.timestamp()))
    spans.sort()
    merged: list[list[float]] = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return [(a, b) for a, b in merged]


def schedule_state(sched: dict | None, now: float) -> tuple[bool, float | None, float | None]:
    """(on now?, when the current on-period started, when the state next changes)."""
    if not sched:
        return True, None, None
    for a, b in schedule_intervals(sched, now):
        if a <= now < b:
            return True, a, b
        if a > now:
            return False, None, a
    return False, None, None


def describe_schedule(sched: dict | None) -> str:
    if not sched:
        return "All the time"
    parts = []
    for w in sched["windows"]:
        d = w["days"]
        if d == list(range(7)):
            days = "Every day"
        elif d == [0, 1, 2, 3, 4]:
            days = "Mon–Fri"
        elif d == [5, 6]:
            days = "Sat–Sun"
        elif len(d) > 2 and d == list(range(d[0], d[-1] + 1)):
            days = f"{DAY_NAMES[d[0]]}–{DAY_NAMES[d[-1]]}"
        else:
            days = ", ".join(DAY_NAMES[i] for i in d)
        parts.append(f"{days} {w['start']}–{w['end']}")
    return "; ".join(parts)


def validate_entry(raw: dict) -> dict:
    """Check a host entry from the dashboard or the Configuration tab.

    Returns {"name", "host", "checks"} with preset names normalised, or raises
    ValueError with a message suitable to show the user.
    """
    if not isinstance(raw, dict):
        raise ValueError("Expected an object")
    name = str(raw.get("name") or "").strip()
    host = str(raw.get("host") or "").strip()
    if not name:
        raise ValueError("Name is required")
    if len(name) > 64:
        raise ValueError("Name must be 64 characters or fewer")
    if not host or len(host) > 253 or any(c.isspace() for c in host) or "/" in host:
        raise ValueError("Enter a valid IP address or hostname (no spaces, no http://)")
    checks = raw.get("checks") or []
    if isinstance(checks, str):
        checks = re.split(r"[,\s]+", checks)
    if not isinstance(checks, list):
        raise ValueError("Checks must be a list")
    out, seen, errors = [], set(), []
    for c in checks:
        c = str(c).strip()
        if not c:
            continue
        canonical = ALIASES.get(c.lower(), c.lower())
        if canonical in PRESETS:
            c = canonical
        try:
            parse_check(c)
        except ValueError as err:
            if "unknown check" in str(err):
                errors.append(f"'{c}' isn't a valid check. Use tcp:PORT, http:PORT/path, "
                              f"https:PORT/path, a full URL or ha:sensor.entity_id")
            else:
                errors.append(str(err))
            continue
        if c.lower() not in seen:
            seen.add(c.lower())
            out.append(c)
    if errors:
        raise ValueError("; ".join(errors))
    entry = {"name": name, "host": host, "checks": out}
    if raw.get("expect_off"):
        entry["expect_off"] = True  # monitored whenever it's on; a schedule doesn't apply
        try:
            grace = int(raw.get("grace", 15))
        except (TypeError, ValueError):
            raise ValueError("The start-up allowance must be a whole number of minutes") from None
        if not 0 <= grace <= 240:
            raise ValueError("The start-up allowance must be between 0 and 240 minutes")
        entry["grace"] = grace  # minutes after it comes on before its services alert
    else:
        sched = clean_schedule(raw.get("schedule"))
        if sched:
            entry["schedule"] = sched
    if raw.get("weak_tls_ok"):
        entry["weak_tls_ok"] = True   # old TLS and weak ciphers accepted on this device (1.122)
    if raw.get("any_addr"):
        entry["any_addr"] = True      # up while any of its addresses answers (#23, 1.131)
    if raw.get("ignore_one"):
        entry["ignore_one"] = True    # a single missed check isn't shown or counted (1.144, owner 26 Dec)
    if raw.get("no_rdp"):
        entry["no_rdp"] = True        # no Remote Desktop button for it (1.135)
    wp = webproxy.ports(raw.get("web_ports"))
    if wp:
        entry["web_ports"] = wp       # its web page can be opened through its relay, on these ports (1.135)
    if raw.get("no_alerts"):
        entry["no_alerts"] = True
    elif raw.get("critical"):
        entry["critical"] = True  # its "down" alerts get through a silenced phone
    if raw.get("voice") and not raw.get("no_alerts"):
        entry["voice"] = True  # its alerts are announced on speakers
    if "syslog_alert" in raw:
        try:
            lvl = int(raw.get("syslog_alert"))
        except (TypeError, ValueError):
            raise ValueError("Choose which syslog messages alert")
        if not -1 <= lvl <= 4:
            raise ValueError("Choose which syslog messages alert")
        entry["syslog_alert"] = lvl
    for k in ("syslog_keywords", "syslog_ignore"):
        if k in raw:
            v = raw.get(k) or []
            words = [w.strip() for w in (v.split(",") if isinstance(v, str) else v) if str(w).strip()]
            if len(words) > 30 or any(len(str(w)) > 80 for w in words):
                raise ValueError("Up to 30 syslog words, each up to 80 characters")
            entry[k] = [str(w) for w in words]
    if "snmp_version" in raw:
        ver = str(raw.get("snmp_version") or "2c")
        if ver not in ("1", "2c", "3"):
            raise ValueError("SNMP version must be 1, 2c or 3")
        entry["snmp_version"] = ver
        if ver == "3":
            v = raw.get("snmp_v3") or {}
            user = str(v.get("user") or "").strip()
            if not user or len(user) > 32 or not user.isprintable():
                raise ValueError("Enter the SNMP v3 user name (up to 32 characters)")
            auth = v.get("auth") or None
            priv = v.get("priv") or None
            if auth and auth not in snmplib.AUTH:
                raise ValueError("Unknown SNMP v3 authentication protocol")
            if priv and priv not in snmplib.PRIV:
                raise ValueError("Unknown SNMP v3 privacy protocol")
            if priv and not auth:
                raise ValueError("SNMP v3 privacy needs authentication too")
            clean = {"user": user, "auth": auth, "priv": priv}
            for k in ("auth_pass", "priv_pass"):
                pw = v.get(k)
                if pw not in (None, ""):
                    pw = str(pw)
                    if not 8 <= len(pw) <= 64:
                        raise ValueError("SNMP v3 passwords must be 8 to 64 characters")
                    clean[k] = pw
            entry["snmp_v3"] = clean
    if "check_by" in raw:
        cb = str(raw.get("check_by") or "auto")
        if cb not in ("auto", "ping", "agent", "ha"):
            raise ValueError("check_by must be auto, ping, agent or ha")
        entry["check_by"] = cb
    if "ha_quiet_hours" in raw:   # check_by "ha": amber after this long without a report (1.137, phones)
        try:
            qh = 24 if raw.get("ha_quiet_hours") in (None, "") else int(raw.get("ha_quiet_hours"))
        except (TypeError, ValueError):
            raise ValueError("ha_quiet_hours must be a number of hours") from None
        if not 1 <= qh <= 24 * 14:
            raise ValueError("ha_quiet_hours must be 1 to 336")
        entry["ha_quiet_hours"] = qh
    if entry.get("check_by") == "ha" and "ha_device" in raw and not str(raw.get("ha_device") or "").strip():
        raise ValueError("Home Assistant app needs a linked Home Assistant device (tick Link a Home Assistant device)")
    if "relay" in raw:  # checked from another device's agent service, on its network (relay.py)
        rl = str(raw.get("relay") or "").strip()
        if rl and (len(rl) > 64 or not re.fullmatch(r"[A-Za-z0-9_.:-]+", rl)):
            raise ValueError("relay must be a device's ID")
        entry["relay"] = rl
    if "icon" in raw:
        icon = str(raw.get("icon") or "")
        if icon and not ICON_REF.match(icon):
            raise ValueError("Unknown icon")
        entry["icon"] = icon
    if "ha_device" in raw:
        HA_MORE_MAX = 5
        dev = str(raw.get("ha_device") or "").strip()
        if dev and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", dev):
            raise ValueError("Unknown Home Assistant device")
        entry["ha_device"] = dev
        entry["ha_device_name"] = str(raw.get("ha_device_name") or "").strip()[:100] if dev else ""
        csc = str(raw.get("fw_region") or "").strip().upper()   # a Samsung's region code, for its newest patch (1.144)
        if csc and not fwlib.CSC_RE.match(csc):
            raise ValueError("The region code is three letters or numbers, e.g. BTU or EUX")
        entry["fw_region"] = csc
        # More Home Assistant devices for the same thing (1.93.0), e.g. a myenergi hub and Harvi beside the Zappi
        more, seen = [], {dev}
        for x in (raw.get("ha_more") or [])[:HA_MORE_MAX] if dev and isinstance(raw.get("ha_more"), list) else []:
            xid = str((x or {}).get("id") or "").strip() if isinstance(x, dict) else ""
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", xid):
                raise ValueError("Unknown Home Assistant device")
            if xid not in seen:
                seen.add(xid)
                more.append({"id": xid, "name": str(x.get("name") or "").strip()[:100]})
        entry["ha_more"] = more
    if "group" in raw:
        group = " ".join(str(raw.get("group") or "").split())
        if len(group) > 40 or not group.isprintable():
            raise ValueError("Group must be up to 40 ordinary characters")
        entry["group"] = group
    if "parent" in raw:
        parent = str(raw.get("parent") or "").strip()
        if parent and not re.fullmatch(r"[a-z0-9_]{1,80}", parent):
            raise ValueError("Unknown upstream device")
        entry["parent"] = parent
    if "mgmt" in raw:
        mgmt = str(raw.get("mgmt") or "").strip()
        if mgmt and mgmt != "none" and not re.fullmatch(r"[a-z0-9_]{1,80}", mgmt):
            raise ValueError("Unknown management controller")
        entry["mgmt"] = mgmt
    if "subtitle" in raw:
        sub = str(raw.get("subtitle") or "")
        if sub not in SUBTITLES:
            raise ValueError("Unknown choice for the line under the name")
        entry["subtitle"] = sub
    if "model" in raw:
        model = str(raw.get("model") or "").strip()
        if len(model) > 64 or not model.isprintable():
            raise ValueError("Make and model must be up to 64 ordinary characters")
        entry["model"] = model
    if "ilo_user" in raw:
        user = str(raw.get("ilo_user") or "").strip()
        if len(user) > 39 or not user.isprintable():
            raise ValueError("The iLO user name must be up to 39 ordinary characters")
        entry["ilo_user"] = user
        pw = raw.get("ilo_pass")
        if pw not in (None, ""):
            pw = str(pw)
            if len(pw) > 63 or not pw.isprintable():
                raise ValueError("The iLO password must be up to 63 ordinary characters")
            entry["ilo_pass"] = pw
    if "opnsense_url" in raw:
        url = str(raw.get("opnsense_url") or "").strip()
        entry["opnsense_url"] = opnlib.clean_url(url) if url else ""
        for k, what in (("opnsense_key", "API key"), ("opnsense_secret", "API secret")):
            v = str(raw.get(k) or "").strip()
            if v:
                if not opnlib.KEY_RE.match(v):
                    raise ValueError(f"That doesn't look like an OPNsense {what} (letters, numbers, + / and =)")
                entry[k] = v
    if "vmware_url" in raw:
        url = str(raw.get("vmware_url") or "").strip()
        entry["vmware_url"] = vmlib.clean_url(url) if url else ""
        user = str(raw.get("vmware_user") or "").strip()
        if len(user) > 128 or not user.isprintable():
            raise ValueError("The VMware user name must be up to 128 ordinary characters")
        entry["vmware_user"] = user
        pw = raw.get("vmware_pass")
        if pw not in (None, ""):
            pw = str(pw)
            if len(pw) > 256 or not pw.isprintable():
                raise ValueError("The VMware password must be up to 256 ordinary characters")
            entry["vmware_pass"] = pw
    if "jellyfin_url" in raw:
        url = str(raw.get("jellyfin_url") or "").strip()
        entry["jellyfin_url"] = jflib.clean_url(url) if url else ""
        key = str(raw.get("jellyfin_key") or "").strip()
        if key:
            if not jflib.KEY_RE.match(key):
                raise ValueError("That doesn't look like a Jellyfin API key (letters and numbers, usually 32)")
            entry["jellyfin_key"] = key
    for app in malib.APPS:   # download and request apps (1.143): each its own address and key
        if f"{app}_url" in raw:
            url = str(raw.get(f"{app}_url") or "").strip()
            entry[f"{app}_url"] = malib.clean_url(url, app) if url else ""
            key = str(raw.get(f"{app}_key") or "").strip()
            if key:
                entry[f"{app}_key"] = malib.clean_key(key, app)
            if raw.get(f"{app}_via") == "agent":   # read on the device itself by its agent (it listens on localhost)
                malib.local_target(entry[f"{app}_url"], app)
                entry[f"{app}_via"] = "agent"
    if "plex_url" in raw:
        url = str(raw.get("plex_url") or "").strip()
        entry["plex_url"] = pxlib.clean_url(url) if url else ""
        key = str(raw.get("plex_token") or "").strip()
        if key:
            if not pxlib.TOKEN_RE.match(key):
                raise ValueError("That doesn't look like a Plex token (letters, numbers, - and _, usually 20)")
            entry["plex_token"] = key
    if "unifi_url" in raw:   # UniFi Network (unifi.py, 1.144): an API key, a local account, or both
        url = str(raw.get("unifi_url") or "").strip()
        entry["unifi_url"] = unlib.clean_url(url) if url else ""
        site = str(raw.get("unifi_site") or "default").strip() or "default"
        if not unlib.SITE_RE.match(site):
            raise ValueError("The UniFi site is its short name, e.g. default")
        entry["unifi_site"] = site
        key = str(raw.get("unifi_key") or "").strip()
        if key:
            if not unlib.KEY_RE.match(key):
                raise ValueError("That doesn't look like a UniFi API key (letters, numbers, - and _)")
            entry["unifi_key"] = key
        user = str(raw.get("unifi_user") or "").strip()
        if len(user) > 128 or (user and not user.isprintable()):
            raise ValueError("The UniFi user name is too long")
        entry["unifi_user"] = user
        pw = raw.get("unifi_pass")
        if pw not in (None, ""):
            if len(str(pw)) > 256:
                raise ValueError("The UniFi password is too long")
            entry["unifi_pass"] = str(pw)
        if raw.get("unifi_clear_key"):
            entry["unifi_clear_key"] = True
        if raw.get("unifi_clear_login"):
            entry["unifi_clear_login"] = True
    if "starlink_source" in raw:
        src = str(raw.get("starlink_source") or "local")
        if src not in ("local", "account"):
            raise ValueError("Read the Starlink dish locally or through the account")
        entry["starlink_source"] = src
        addr = str(raw.get("starlink_addr") or "").strip()
        entry["starlink_addr"] = sllib.clean_addr(addr) if addr else ""
        cookie = str(raw.get("starlink_cookie") or "").strip()
        if cookie:
            entry["starlink_cookie"] = sllib.clean_cookie(cookie)
        dish = str(raw.get("starlink_dish") or "").strip()
        if dish and not re.match(r"^[A-Za-z0-9._\-]{4,100}$", dish):
            raise ValueError("That isn't a Starlink dish from the account")
        entry["starlink_dish"] = dish
        entry["starlink_dish_name"] = str(raw.get("starlink_dish_name") or "").strip()[:100]
    comm = raw.get("snmp_community")
    if comm not in (None, ""):
        comm = str(comm)
        if len(comm) > 64 or not comm.isprintable():
            raise ValueError("The SNMP community must be up to 64 ordinary characters")
        entry["snmp_community"] = comm
    return entry


def load_options() -> dict:
    opts = dict(DEFAULTS)
    try:
        opts.update(json.loads(OPTIONS_PATH.read_text()))
    except FileNotFoundError:
        log.warning("No options file at %s, using defaults", OPTIONS_PATH)
    return opts


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "host"


def fmt_duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    parts = [f"{d}d"] if d else []
    if h or d:
        parts.append(f"{h}h")
    parts.append(f"{m}m")
    return " ".join(parts)


def _day(ymd: str | None) -> str:
    """2024-10-08 as 8 Oct 2024."""
    try:
        t = time.strptime(str(ymd), "%Y-%m-%d")
    except ValueError:
        return str(ymd or "")
    return f"{t.tm_mday} {time.strftime('%b %Y', t)}"


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))


# The Vulnerabilities check's advice for an out-of-support Windows release that isn't ticked (owner 18 Dec)
EOL_TICK = "If it's kept on purpose, tick it in Settings, Vulnerabilities and software, End-of-life systems"


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------

class Store:
    """Check results. `host` is the host key, or `<host>__<service>` for services.

    The database is in WAL mode (writes go to a log beside it, so a save doesn't rewrite the database each time, and a
    write cut off part-way is rolled back when it's next opened), with synchronous=NORMAL: safe against the add-on
    stopping at any moment, and on a power cut the last second or so of results may be lost but never half of one.
    Results are kept in memory as they come in and saved together in one transaction (all of them or none): after
    each device's check, every second from the monitoring loop, before anything reads them, and at shutdown."""

    INSERT = "INSERT INTO checks (host, ts, ok, latency) VALUES (?, ?, ?, ?)"
    MAX_PENDING = 5000   # more than this waiting: saved straight away

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.pending: list[tuple] = []
        # One connection can't be used by two threads at once: a worker thread reading history for a page (the
        # Overview's week, a device's graphs) while the monitoring loop saved results failed with "bad parameter or
        # other API misuse", and those results were lost (owner, 10 Dec). So the main connection is the monitoring
        # loop's alone, every write happens there, and a worker thread reads through its own (conn()).
        self._owner = threading.get_ident()
        self._local = threading.local()
        self._fail_logged = 0.0
        try:
            mode = self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            self.db.execute("PRAGMA synchronous=NORMAL")
            if str(mode).lower() != "wal":
                log.warning("The history database couldn't use WAL mode (it's in %s mode); carrying on", mode)
        except sqlite3.Error as e:
            log.warning("Couldn't set the history database's journal mode: %s", e)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS checks ("
            " host TEXT NOT NULL, ts REAL NOT NULL, ok INTEGER NOT NULL, latency REAL)"
        )
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_checks ON checks(host, ts)")
        self.db.commit()

    def add(self, key: str, ts: float, ok: bool | int, latency: float | None) -> None:
        self.pending.append((key, ts, int(ok), latency))
        if len(self.pending) >= self.MAX_PENDING:
            self.flush()

    def set_ok(self, key: str, ts: float, ok: int) -> None:
        """Change one result already added (a miss found to be a shared blip, 1.144): the one still waiting, or the
        saved one. Monitoring loop only."""
        for i, r in enumerate(self.pending):
            if r[0] == key and abs(r[1] - ts) < 1e-6:   # that one result: the next can be well under a millisecond on
                self.pending[i] = (r[0], r[1], int(ok), r[3])
                return
        if threading.get_ident() != self._owner:
            return
        try:
            with self.db:
                self.db.execute("UPDATE checks SET ok = ? WHERE host = ? AND ts BETWEEN ? AND ?", (int(ok), key, ts - 1e-6, ts + 1e-6))
        except sqlite3.Error as e:
            log.warning("Couldn't change a check result for %s: %s", key, e)

    def conn(self) -> sqlite3.Connection:
        """The connection for the calling thread: the main one on the monitoring loop's thread; in a worker thread, one
        of its own that can only read (kept for that thread). Results still waiting to be saved aren't seen there:
        they're saved within a second."""
        if threading.get_ident() == self._owner:
            return self.db
        c = getattr(self._local, "db", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=10)
            c.execute("PRAGMA query_only = ON")
            self._local.db = c
        return c

    def flush(self) -> int:
        """Save the results waiting, in one transaction: all of them, or (if it fails) none, and the database is as it
        was; then they're kept and tried again at the next save, rather than lost (up to MAX_PENDING of them: past
        that, the oldest go), unless a row in it is bad, which no retry would fix. Only on the monitoring loop's thread: elsewhere it leaves them for the loop, which saves
        every second. Returns how many were saved."""
        if not self.pending or threading.get_ident() != self._owner:
            return 0
        rows, self.pending = self.pending, []
        try:
            with self.db:   # commits, or rolls back on an error
                self.db.executemany(self.INSERT, rows)
        except sqlite3.IntegrityError as e:   # a bad row: trying again wouldn't help, so this batch goes
            log.warning("Couldn't save %d check results: %s", len(rows), e)
            return 0
        except sqlite3.Error as e:            # busy, or the misuse above: kept for the next save
            self.pending = (rows + self.pending)[-self.MAX_PENDING:]
            now = time.time()
            if now - self._fail_logged > 60:   # once a minute while it lasts, not every second
                self._fail_logged = now
                log.warning("Couldn't save %d check results yet, will try again: %s", len(rows), e)
            return 0
        if self._fail_logged:
            log.info("Saved the %d check results that were waiting", len(rows))
            self._fail_logged = 0.0
        return len(rows)

    def close(self) -> None:
        """At shutdown: save what's waiting and fold the WAL back into the database."""
        self.flush()
        try:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.db.close()
        except sqlite3.Error:
            pass

    def prune(self, before: float) -> None:
        """Delete results older than `before`. Rows go in as they happen, so the old ones are the first rows: find
        where the ones to keep start (a few rows in, not a scan of the table) and delete up to there by row number.
        Measured at 10 million rows: 0.54 s scanning the table every hour, 0.09 s like this, with no index on the
        time (which would make the database a third bigger and every save slower)."""
        self.flush()
        first = self.db.execute("SELECT rowid FROM checks WHERE ts >= ? ORDER BY rowid LIMIT 1", (before,)).fetchone()
        if first:
            cur = self.db.execute("DELETE FROM checks WHERE rowid < ? AND ts < ?", (first[0], before))
        else:
            cur = self.db.execute("DELETE FROM checks WHERE ts < ?", (before,))
        self.db.commit()
        if cur.rowcount:
            log.debug("Pruned %d old check rows", cur.rowcount)

    def clear(self, host: str | None = None) -> int:
        """Delete history for one host (and its services), or everything."""
        self.flush()
        self.cleared = getattr(self, "cleared", 0) + 1   # worked-out uptime kept elsewhere is out of date now
        if host is None:
            cur = self.db.execute("DELETE FROM checks")
        else:
            prefix = host + "__"
            cur = self.db.execute(
                "DELETE FROM checks WHERE host = ? OR substr(host, 1, ?) = ?",
                (host, len(prefix), prefix),
            )
        self.db.commit()
        return cur.rowcount

    def rows(self, key: str, since: float) -> list[tuple[float, int]]:
        """Checks since `since`, plus the one just before it (state carried in)."""
        self.flush()
        db = self.conn()
        prev = db.execute(
            "SELECT ts, ok FROM checks WHERE host = ? AND ts < ? ORDER BY ts DESC LIMIT 1",
            (key, since),
        ).fetchall()
        rest = db.execute(
            "SELECT ts, ok FROM checks WHERE host = ? AND ts >= ? ORDER BY ts",
            (key, since),
        ).fetchall()
        return prev + rest

    def recent(self, key: str, n: int = 2) -> list[tuple[float, int, float | None]]:
        self.flush()
        return self.db.execute(
            "SELECT ts, ok, latency FROM checks WHERE host = ? ORDER BY ts DESC LIMIT ?",
            (key, n),
        ).fetchall()


def coverage(rows, start: float, end: float, max_gap: float) -> tuple[float, float, float]:
    """Seconds (up, down, maintenance) between start and end.

    Each check's result is assumed to hold until the next check, capped at
    max_gap so periods when the add-on wasn't running aren't extrapolated.
    """
    up = down = maint = 0.0
    for i, (ts, ok) in enumerate(rows):
        seg_start = max(ts, start)
        seg_end = rows[i + 1][0] if i + 1 < len(rows) else end
        seg_end = min(seg_end, end, ts + max_gap)
        if seg_end <= seg_start:
            continue
        d = seg_end - seg_start
        if ok == MAINT_OK:
            maint += d
        elif ok:
            up += d
        else:
            down += d
    return up, down, maint


def bucket_coverage(rows, bounds, max_gap: float) -> list[list[float]]:
    """[up, down] seconds in each (start, end, ...) of bounds, which follow on in time order, in one pass over the
    rows: the same as coverage() for each bound, without going through every row once per bound (1.134: the
    Overview's 30 days took 7 s for 40 devices checked every minute)."""
    out = [[0.0, 0.0] for _ in bounds]
    if not bounds:
        return out
    last, j, n = bounds[-1][1], 0, len(bounds)
    for i, (ts, ok) in enumerate(rows):
        if ok == MAINT_OK:
            continue
        seg_end = min(rows[i + 1][0] if i + 1 < len(rows) else last, ts + max_gap)
        while j < n and bounds[j][1] <= ts:
            j += 1
        k, side = j, 0 if ok else 1
        while k < n and bounds[k][0] < seg_end:
            a, b = max(ts, bounds[k][0]), min(seg_end, bounds[k][1])
            if b > a:
                out[k][side] += b - a
            if bounds[k][1] >= seg_end:
                break
            k += 1
    return out


def day_summary(rows, first: float, now: float, size: float, n: int, max_gap: float) -> tuple[float | None, list[str]]:
    """24-hour uptime % and the history strip (n segments of `size` seconds from `first`), in one pass
    over the rows. Same rules as coverage() and uptime_pct(): each result holds until the next check,
    for at most max_gap; maintenance counts as neither up nor down."""
    day0 = now - DAY
    up = down = 0.0
    acc = [[0.0, 0.0, 0.0] for _ in range(n)]  # up, down, maintenance seconds per segment
    for i, (ts, ok) in enumerate(rows):
        end = rows[i + 1][0] if i + 1 < len(rows) else now
        end = min(end, now, ts + max_gap)
        if end <= ts:
            continue
        kind = 2 if ok == MAINT_OK else 0 if ok else 1
        if kind != 2 and end > day0:
            d = end - max(ts, day0)
            if kind == 0:
                up += d
            else:
                down += d
        a = max(ts, first)
        while a < end:
            b = int((a - first) // size)
            if b >= n:
                break
            stop = min(first + (b + 1) * size, end)
            acc[b][kind] += stop - a
            a = stop
    strip = [("m" if m > 0 else "n") if u + dn <= 0 else ("g" if dn == 0 else "r" if u == 0 else "a") for u, dn, m in acc]
    return (round(100.0 * up / (up + down), 2) if up + down > 0 else None), strip


def uptime_pct(rows, start: float, end: float, max_gap: float) -> float | None:
    """Time-weighted % up. Maintenance time counts as neither up nor down."""
    up, down, _ = coverage(rows, start, end, max_gap)
    if up + down <= 0:
        return None
    return round(100.0 * up / (up + down), 2)


# --------------------------------------------------------------------------
# Probing
# --------------------------------------------------------------------------
RTT_RE = re.compile(r"=\s*[\d.]+/([\d.]+)/")


async def resolve(host: str) -> str | None:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, None, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
        return infos[0][4][0] if infos else None
    except (socket.gaierror, OSError) as err:
        log.debug("Could not resolve %s: %s", host, err)
        return None


# The add-on doesn't ask for the NET_RAW privilege: ping uses unprivileged ICMP
# sockets, which Docker allows by default. If this system doesn't, hosts are
# checked by TCP instead (any answer, even "connection refused", means it's up).
PING_MODE = "icmp"
PING_BLOCKED = re.compile(r"socket:|Operation not permitted|Lacking privilege|permission denied|not supported by protocol", re.I)
TCP_PROBE_PORTS = [445, 3389, 22, 443, 80, 135, 53, 8080, 8443, 139]


async def detect_ping_mode() -> str:
    """Try pinging this container's own loopback once at start-up."""
    global PING_MODE
    try:
        proc = await asyncio.create_subprocess_exec("ping", "-n", "-c", "1", "-W", "1", "127.0.0.1",
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
        text = out.decode(errors="replace")
        if proc.returncode == 0:
            PING_MODE = "icmp"
        elif PING_BLOCKED.search(text):
            PING_MODE = "tcp"
            log.warning("This system doesn't allow ping without extra privileges (%s). Hosts will be checked by "
                        "TCP instead: a host counts as up if any common port answers, even with 'refused'.",
                        text.strip().splitlines()[-1][:120])
    except (FileNotFoundError, asyncio.TimeoutError, OSError) as err:
        PING_MODE = "tcp"
        log.warning("ping isn't usable (%s); checking hosts by TCP instead", err)
    return PING_MODE


async def tcp_alive(ip: str, ports: list[int], timeout: float) -> tuple[bool, float | None]:
    """Up if any port connects or actively refuses; down if they all time out."""
    async def one(port):
        t0 = time.monotonic()
        try:
            _r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            w.close()
            return (time.monotonic() - t0) * 1000
        except ConnectionRefusedError:
            return (time.monotonic() - t0) * 1000
        except (asyncio.TimeoutError, OSError):
            return None
    tasks = [asyncio.create_task(one(p)) for p in ports]
    try:
        for fut in asyncio.as_completed(tasks):
            ms = await fut
            if ms is not None:
                return True, round(ms, 1)
        return False, None
    finally:
        for t in tasks:
            t.cancel()


async def ping(ip: str, count: int, timeout: int, ports: list[int] | None = None) -> tuple[bool, float | None]:
    if PING_MODE == "tcp":
        seen, order = set(), []
        for p in (ports or []) + TCP_PROBE_PORTS:
            if p and p not in seen:
                seen.add(p)
                order.append(p)
        return await tcp_alive(ip, order[:16], max(1.0, float(timeout)))
    cmd = ["ping", "-n", "-c", str(count), "-W", str(timeout), "-i", "0.5", ip]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
        )
    except FileNotFoundError:
        log.error("ping binary not found")
        return False, None
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=count * (timeout + 1) + 5)
    except asyncio.TimeoutError:
        # No answer in time (often a name that's slow to look up while the computer is off). It may have finished just
        # as the time ran out, and then there's nothing left to stop.
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(proc.wait(), 5)
        except asyncio.TimeoutError:
            pass
        return False, None
    ok = proc.returncode == 0
    match = RTT_RE.search(out.decode(errors="replace"))
    return ok, (round(float(match.group(1)), 1) if ok and match else None)


async def tcp_check(ip: str, port: int, timeout: float) -> tuple[bool, float | None, str]:
    t0 = time.monotonic()
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except asyncio.TimeoutError:
        return False, None, "timed out"
    except ConnectionRefusedError:
        return False, None, "connection refused"
    except OSError as err:
        return False, None, (err.strerror or type(err).__name__).lower()
    ms = round((time.monotonic() - t0) * 1000, 1)
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 2)
    except Exception:  # noqa: BLE001
        pass
    return True, ms, "port open"


_STATUS_LINE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})")
_tls_ctx: ssl.SSLContext | None = None
_legacy_tls_ctx: ssl.SSLContext | None = None


def _permissive_tls_context(max_tls12: bool) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ValueError, AttributeError):
        pass
    if max_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    for ciphers in ("ALL:@SECLEVEL=0", "ALL", "DEFAULT"):
        try:
            ctx.set_ciphers(ciphers)
            break
        except ssl.SSLError:
            continue
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return ctx


def health_tls_context() -> ssl.SSLContext:
    """A deliberately permissive TLS context for health checks.

    We only want to know whether the web service answers, not whether it's
    secure, so this accepts self-signed certs, small keys, TLS 1.0 and the old
    ciphers and renegotiation that devices like Dell iDRAC 6 still use.
    """
    global _tls_ctx
    if _tls_ctx is None:
        _tls_ctx = _permissive_tls_context(max_tls12=False)
    return _tls_ctx


def legacy_tls_context() -> ssl.SSLContext:
    """health_tls_context() capped at TLS 1.2, for old embedded web servers (HPE iLO 3, Dell iDRAC 6).

    Since OpenSSL 3.5 (Alpine 3.22 on), offering TLS 1.3 adds a post-quantum key share
    (X25519MLKEM768) to the first message, taking it from about 500 bytes to over 1,600.
    Some old embedded TLS stacks can't take a first message that size, or key types they
    don't know, and answer with an "internal error" alert. Without TLS 1.3 there's no key
    share, so the first message is back to its old size.
    """
    global _legacy_tls_ctx
    if _legacy_tls_ctx is None:
        _legacy_tls_ctx = _permissive_tls_context(max_tls12=True)
    return _legacy_tls_ctx


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


async def _http_once(scheme: str, host: str, port: int, path: str,
                     timeout: float, legacy: bool = False) -> tuple[bool | None, float | None, str]:
    """One GET request, reading only the status line.

    Returns (ok, ms, detail). ok is None when the port answered but not with
    HTTP over this scheme (TLS failure, connection dropped, garbage), which is
    the case where trying the other scheme is worthwhile. If the TLS handshake
    fails, it's tried once more capped at TLS 1.2 (see legacy_tls_context).
    """
    t0 = time.monotonic()
    tls = (legacy_tls_context() if legacy else health_tls_context()) if scheme == "https" else None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=tls,
                                    server_hostname=(None if not tls or _is_ip(host) else host)),
            timeout)
    except asyncio.TimeoutError:
        return False, None, "timed out"
    except ConnectionRefusedError:
        return False, None, "connection refused"
    except ssl.SSLError as err:
        if tls is not None and not legacy:
            return await _http_once(scheme, host, port, path, max(1.0, timeout - (time.monotonic() - t0)), legacy=True)
        return None, None, f"TLS handshake failed ({err.reason or type(err).__name__})".replace("_", " ").lower()
    except (ConnectionResetError, asyncio.IncompleteReadError):
        if tls is not None and not legacy:  # some old stacks just drop the connection instead
            return await _http_once(scheme, host, port, path, max(1.0, timeout - (time.monotonic() - t0)), legacy=True)
        return None, None, "connection reset"
    except OSError as err:
        return False, None, (err.strerror or type(err).__name__).lower()
    try:
        host_header = host if port == (443 if tls else 80) else f"{host}:{port}"
        writer.write((f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n"
                      "User-Agent: HA-Ping-Monitor\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode())
        await writer.drain()
        remaining = max(0.5, timeout - (time.monotonic() - t0))
        line = await asyncio.wait_for(reader.readline(), remaining)
    except asyncio.TimeoutError:
        return False, None, "no response (timed out)"
    except (ssl.SSLError, OSError, asyncio.IncompleteReadError):
        return None, None, "connection closed"
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass
    m = _STATUS_LINE.match(line)
    if not m:
        return None, None, "no HTTP response" if not line else "not an HTTP response"
    code = int(m.group(1))
    ms = round((time.monotonic() - t0) * 1000, 1)
    # Anything below 500 means the app answered: 401 (Windows auth) and
    # redirects to a login page count as up. 5xx (e.g. a stopped IIS app pool) fails.
    return (code < 500), (ms if code < 500 else None), f"HTTP {code}"


async def http_check(url: str, timeout: float, fallback: bool = False,
                     preferred: str | None = None) -> tuple[bool, float | None, str, str]:
    """Check a URL. Returns (ok, ms, detail, scheme_that_answered).

    With fallback, if the port answers but not with HTTP over the given scheme,
    the other scheme is tried (e.g. Plex with "secure connections required"
    answers only HTTPS on 32400).
    """
    u = urlparse(url)
    scheme = (preferred or u.scheme).lower()
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    order = [scheme] + ([("http" if scheme == "https" else "https")] if fallback else [])
    first = None
    for i, sch in enumerate(order):
        ok, ms, detail = await _http_once(sch, host, port, path, timeout)
        if ok is not None:
            if sch != u.scheme:
                detail += f" via {sch}"
            return ok, ms, detail, sch
        first = first or detail
    return False, None, first or "no HTTP response", scheme


# --------------------------------------------------------------------------
# Home Assistant
# --------------------------------------------------------------------------

def _vacuum_own_connection() -> tuple[int, int, float]:
    """Manage > Database > Compact, run in a worker thread, so with a connection of its own (see Store.conn). While it
    runs the monitoring loop's saves wait, and keep their results for the next try if it takes too long."""
    db = sqlite3.connect(DB_PATH, timeout=30)
    try:
        return dblib.vacuum(db, DB_PATH)
    finally:
        db.close()

class HomeAssistant:
    def __init__(self, session: ClientSession):
        self.session = session
        self.enabled = bool(SUPERVISOR_TOKEN)
        self.sem = asyncio.Semaphore(6)  # a few updates at a time, so a slow Home Assistant isn't swamped
        if not self.enabled:
            log.warning("SUPERVISOR_TOKEN not set; Home Assistant updates disabled")

    async def call(self, method: str, path: str, payload: dict | None = None) -> None:
        if not self.enabled:
            return
        try:
            async with self.sem, self.session.request(
                method,
                HA_API + path,
                json=payload,
                headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"},
            ) as resp:
                if resp.status >= 400:
                    body = (await resp.text())[:200]
                    log.warning("HA API %s %s -> %s %s", method, path, resp.status, body)
        except asyncio.TimeoutError:
            log.warning("HA API %s %s failed: Home Assistant didn't answer in time", method, path)
        except Exception as err:  # noqa: BLE001
            log.warning("HA API %s %s failed: %s", method, path, err)

    async def set_state(self, entity_id: str, state: str, attributes: dict) -> None:
        await self.call("POST", f"/states/{entity_id}", {"state": state, "attributes": attributes})

    async def service(self, domain: str, service: str, data: dict) -> None:
        await self.call("POST", f"/services/{domain}/{service}", data)

    async def run_service(self, domain: str, service: str, data: dict) -> str | None:
        """Call a service and wait for it; None if it worked, else why not."""
        if not self.enabled:
            return "Home Assistant isn't available"
        try:
            async with self.session.post(f"{HA_API}/services/{domain}/{service}", json=data, timeout=ClientTimeout(total=30),
                                         headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"}) as resp:
                if resp.status >= 400:
                    return f"Home Assistant said {resp.status}: {(await resp.text())[:150]}"
                return None
        except Exception as err:  # noqa: BLE001
            return f"couldn't reach Home Assistant ({err})"

    async def fire(self, event: str, data: dict) -> None:
        await self.call("POST", f"/events/{event}", data)

    async def delete_state(self, entity_id: str) -> None:
        await self.call("DELETE", f"/states/{entity_id}")

    async def clear_option_hosts(self) -> None:
        """Empty the Configuration tab's hosts once they've been imported."""
        if not self.enabled:
            return
        try:
            raw = await self.read_options() or json.loads(OPTIONS_PATH.read_text())
            raw["hosts"] = []
            async with self.session.post(
                f"{SUPERVISOR_API}/addons/self/options",
                json={"options": raw},
                headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"},
            ) as resp:
                if resp.status >= 400:
                    log.warning("Couldn't clear hosts from the Configuration tab (%s). They're imported; "
                                "you can delete them from the Configuration tab yourself.", resp.status)
                else:
                    write_options_file(raw)
                    log.info("Cleared hosts from the Configuration tab; manage them on the dashboard now")
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't clear hosts from the Configuration tab: %s", err)

    async def restore_options(self, saved: dict) -> str:
        """Put an export's Configuration-tab settings on this install (keeping its own host list)."""
        if not self.enabled:
            return "not changed (no Supervisor access)"
        try:
            current = await self.read_options() or json.loads(OPTIONS_PATH.read_text())
        except (OSError, ValueError):
            current = {}
        # (not "Dashboard only through Home Assistant": an export from an install with it off mustn't turn it off here)
        merged = {**current, **{k: v for k, v in saved.items() if k in DEFAULTS and k != "hosts" and k not in settingslib.HA_ONLY}}
        merged["hosts"] = current.get("hosts") or []
        try:
            async with self.session.post(f"{SUPERVISOR_API}/addons/self/options", json={"options": merged},
                                         headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"}) as resp:
                if resp.status >= 400:
                    body = (await resp.text())[:200]
                    log.warning("Couldn't apply the exported settings (%s): %s", resp.status, body)
                    return f"not applied ({resp.status}); set them in the Configuration tab"
            write_options_file(merged)
            log.info("Applied the exported Configuration-tab settings")
            return "applied"
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't apply the exported settings: %s", err)
            return "not applied; set them in the Configuration tab"

    async def write_options(self, options: dict) -> str | None:
        """Save the add-on's options (what the Configuration tab shows) through the Supervisor,
        which checks them against config.yaml's schema. None if saved, else why not."""
        if not self.enabled:
            return "no Supervisor access"
        try:
            async with self.session.post(f"{SUPERVISOR_API}/addons/self/options", json={"options": options},
                                         headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"}) as resp:
                if resp.status < 400:
                    return None
                text = (await resp.text())[:400]
                try:
                    text = json.loads(text).get("message") or text
                except (ValueError, AttributeError):
                    pass
                log.warning("Home Assistant didn't accept the settings (%s): %s", resp.status, text)
                return f"Home Assistant didn't accept them: {text}"
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't save the settings: %s", err)
            return f"couldn't reach Home Assistant ({err})"

    async def restart_self(self) -> bool:
        """Ask the Supervisor to restart this add-on (shortly, so the reply gets out first)."""
        if not self.enabled:
            return False

        async def later():
            await asyncio.sleep(1.5)
            try:
                async with self.session.post(f"{SUPERVISOR_API}/addons/self/restart",
                                             headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"}) as resp:
                    if resp.status >= 400:
                        log.warning("Couldn't restart to apply the import (%s); restart the add-on yourself", resp.status)
            except Exception as err:  # noqa: BLE001
                log.warning("Couldn't restart to apply the import (%s); restart the add-on yourself", err)
        asyncio.get_running_loop().create_task(later())
        return True

    async def get_json(self, path: str):
        """GET from HA's REST API; None if unavailable."""
        if not self.enabled:
            return None
        try:
            async with self.session.get(HA_API + path, headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"},
                                        timeout=ClientTimeout(total=10)) as resp:
                if resp.status == 404:
                    return {"_missing": True}
                if resp.status >= 400:
                    log.warning("HA API GET %s -> %s", path, resp.status)
                    return None
                return await resp.json()
        except Exception as err:  # noqa: BLE001
            log.warning("HA API GET %s failed: %s", path, err)
            return None

    async def ws_calls(self, types: list[str], what: str) -> list | None:
        """Run websocket commands on one connection; each result, or None if anything failed."""
        if not self.enabled:
            return None
        try:
            async with self.session.ws_connect(HA_WS, timeout=10, heartbeat=None, max_msg_size=64 * 1024 * 1024) as ws:
                msg = await ws.receive_json(timeout=10)
                if msg.get("type") == "auth_required":
                    await ws.send_json({"type": "auth", "access_token": SUPERVISOR_TOKEN})
                    msg = await ws.receive_json(timeout=10)
                if msg.get("type") != "auth_ok":
                    log.warning("HA websocket auth failed: %s", msg.get("message") or msg.get("type"))
                    return None
                out = []
                for n, t in enumerate(types, 1):
                    await ws.send_json({"id": n, "type": t})
                    while True:
                        msg = await ws.receive_json(timeout=20)
                        if msg.get("id") == n:
                            break
                    if not msg.get("success"):
                        log.warning("Couldn't read HA %s: %s", what, (msg.get("error") or {}).get("message"))
                        return None
                    out.append(msg.get("result") or [])
                return out
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't read HA %s: %s", what, err)
            return None

    async def list_users(self) -> list[dict] | None:
        """Home Assistant's user list (id, name, username, admin flags), via the websocket API."""
        got = await self.ws_calls(["config/auth/list"], "users")
        return got[0] if got else None

    async def registry(self) -> dict | None:
        """HA's devices and their entities (from the device and entity registries), cached 10 minutes."""
        now = time.time()
        cached = getattr(self, "_registry", None)
        if cached and now - cached[0] < 600:
            return cached[1]
        got = await self.ws_calls(["config/device_registry/list", "config/entity_registry/list"], "devices")
        if not got:
            return cached[1] if cached else None  # keep using the last good copy
        devices = {d["id"]: d for d in got[0] if isinstance(d, dict) and d.get("id")}
        by_device: dict[str, list] = {}
        for e in got[1]:
            if isinstance(e, dict) and e.get("device_id") and not e.get("disabled_by"):
                by_device.setdefault(e["device_id"], []).append(e)
        reg = {"devices": devices, "entities": by_device}
        self._registry = (now, reg)
        return reg

    async def states_map(self) -> dict | None:
        """Every entity's state, keyed by entity id; shared by checks running together (5 seconds)."""
        now = time.time()
        cached = getattr(self, "_states", None)
        if cached and now - cached[0] < 5:
            return cached[1]
        lock = getattr(self, "_states_lock", None) or asyncio.Lock()
        self._states_lock = lock
        async with lock:
            cached = getattr(self, "_states", None)
            if cached and time.time() - cached[0] < 5:
                return cached[1]
            st = await self.get_json("/states")
            if not isinstance(st, list):
                return None
            m = {x.get("entity_id"): x for x in st if isinstance(x, dict)}
            self._states = (time.time(), m)
            return m

    async def read_options(self) -> dict | None:
        """The add-on's options as the Supervisor holds them now (they're only written to options.json at start)."""
        if not self.enabled:
            return None
        try:
            async with self.session.get(f"{SUPERVISOR_API}/addons/self/info",
                                        headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"}) as resp:
                if resp.status >= 400:
                    return None
                opts = (await resp.json()).get("data", {}).get("options")
                return opts if isinstance(opts, dict) else None
        except Exception:  # noqa: BLE001
            return None

    async def addon_network(self) -> dict:
        """This add-on's port mappings, e.g. {"5140/udp": 514}."""
        if not self.enabled:
            return {}
        try:
            async with self.session.get(f"{SUPERVISOR_API}/addons/self/info",
                                        headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"}) as resp:
                if resp.status >= 400:
                    return {}
                return (await resp.json()).get("data", {}).get("network") or {}
        except Exception:  # noqa: BLE001
            return {}

    async def host_interfaces(self) -> list[dict]:
        """Home Assistant's connected network interfaces from the Supervisor:
        [{"name": "eth0", "addresses": ["192.168.1.5/24"], "primary": True}, ...]. "primary" is the one
        with the default route, which reaches anything not on a directly attached subnet."""
        if not self.enabled:
            return []
        try:
            async with self.session.get(f"{SUPERVISOR_API}/network/info",
                                        headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"}) as resp:
                if resp.status >= 400:
                    return []
                data = (await resp.json()).get("data") or {}
        except Exception:  # noqa: BLE001
            return []
        out = []
        for i in data.get("interfaces") or []:
            if i.get("connected") is False:
                continue
            addrs = [a for a in ((i.get("ipv4") or {}).get("address") or []) if isinstance(a, str)]
            if addrs:
                out.append({"name": str(i.get("interface") or "?"), "addresses": addrs, "primary": i.get("primary") is True})
        return out

    async def host_networks(self) -> list[str]:
        """Home Assistant's own IPv4 addresses with prefix, e.g. ["192.168.1.5/24"], from the Supervisor."""
        return [a for i in await self.host_interfaces() for a in i["addresses"]]

    async def addon_slug(self) -> str | None:
        """This add-on's slug from the Supervisor (e.g. local_ping_monitor)."""
        if not self.enabled:
            return None
        try:
            async with self.session.get(
                f"{SUPERVISOR_API}/addons/self/info",
                headers={"Authorization": f"Bearer {SUPERVISOR_TOKEN}"},
            ) as resp:
                if resp.status >= 400:
                    log.debug("Supervisor self info -> %s", resp.status)
                    return None
                return (await resp.json()).get("data", {}).get("slug")
        except Exception as err:  # noqa: BLE001
            log.debug("Supervisor self info failed: %s", err)
            return None


# --------------------------------------------------------------------------
# Monitor
# --------------------------------------------------------------------------
SECURITY_CHECKS = ("security", "defender", "secrets", "integrity", "domain", "vulns", "machinekeys")  # emailed under "Security"
TIME_ACK_KINDS = ("events", "security", "secrets", "integrity", "domain", "gpochanges", "privileged")
SECURITY_KINDS = ("security", "failed_logons")  # kept until acknowledged, not just 24 hours
NO_ACK = ("defender",)  # cleared on the device itself (a threat removed), then the next report shows it
TIME_ACK_TEXT = {"events": "alert-worthy events up to then", "security": "security alerts up to then",
                 "secrets": "passwords found up to then", "integrity": "changes to the agent's files up to then",
                 "domain": "privileged group changes up to then"}


@dataclass
class Service:
    key: str
    label: str
    kind: str                 # "tcp" or "http"
    port: int | None
    url: str | None           # http only; may contain {host}
    desc: str                 # human-readable target, e.g. tcp/1433 or https:443/owa
    fallback: bool = False    # http(s):PORT checks may try the other scheme
    scheme_pref: str | None = None  # the scheme that last answered, tried first next time
    entity: str | None = None       # ha only: the Home Assistant entity to read
    op: str | None = None           # ha only: >, <, =, ... (None: just needs to be available)
    value: str | None = None        # ha only: what the state is compared with
    target: str | None = None       # ping / tcp on another address of the device (None: its main address)
    resolved: str | None = None     # that address's IP at the last check
    status: str = UNKNOWN
    failures: int = 0
    acked: bool = False                # acknowledged: counts as OK while it stays like this
    latency: float | None = None
    detail: str | None = None
    last_check: float | None = None
    last_change: float | None = None
    cert_until: float | None = None    # cert only: when the certificate it last saw expires, and its name (1.138)
    cert_name: str = ""


@dataclass
class Host:
    key: str
    name: str
    host: str
    ip: str | None = None
    status: str = UNKNOWN
    failures: int = 0
    fail_since: float | None = None    # when it first stopped answering (this time)
    backup_note: str = ""              # missing checks while being backed up: which backup (held amber, not down)
    live_hold: float | None = None     # its agent service said Windows was restarting: amber, not down, until then
    latency: float | None = None
    last_check: float | None = None
    last_change: float | None = None
    down_since: float | None = None
    next_due: float = 0.0
    checking: bool = False
    maint_until: float | None = None   # set while paused for maintenance
    maint_seen_down: bool = False      # has it stopped replying (or restarted) since the pause began?
    maint_started: float | None = None # when the pause began
    maint_hold: bool = False           # stays paused through restarts until resumed or the time limit (#26, 1.138)
    maint_open: bool = False           # no time limit: paused until someone resumes it (#27, 1.139)
    maint_by: str = ""                 # who paused it: a person, or an API key's name
    maint_reason: str = ""             # why, as they put it ("patching")
    ping_seen: float | None = None     # last time it really answered ping (not counted as up by its agent)
    maint_ended: float | None = None   # when the last pause ended (agent gets a fresh stale period)
    schedule: dict | None = None       # None: monitored all the time
    expect_off: bool = False           # usually off (e.g. cold storage): off is normal, checked while on
    startup_grace: int = 15            # expect_off: minutes after it comes on before its services and agent alert
    startup_end: float | None = None   # when the current start-up allowance ends (None: not starting up)
    no_alerts: bool = False            # show its status, never notify
    weak_tls_ok: bool = False          # old TLS and weak ciphers here are known and accepted: shown, never amber (1.122)
    any_addr: bool = False             # up while any of its addresses answers, e.g. LAN or VPN (#23, 1.131)
    ignore_one: bool = False           # a single missed check isn't shown amber or counted (1.144)
    miss_held: bool = False            # its first miss wasn't shown amber (ignore_one, or in a shared-blip group)
    blip_note: str = ""                # its newest shared blip, for its page
    no_rdp: bool = False               # no Remote Desktop button for it (1.135)
    web_ports: str = ""                # its web page opened through its relay, these ports; blank: off (1.135)
    via_addr: str = ""                 # with any_addr: the other address it answered on when the main one didn't
    critical: bool = False             # its problem alerts are critical notifications on phones
    voice: bool = False                # its alerts are announced on speakers (Settings, Voice announcements)
    off_schedule: bool = False         # outside its monitoring schedule right now
    boot_running: str | None = None    # combined into one PC (#29): the key of the OS running now ("" none), else None
    reachable: bool | None = None      # answered its last ping (shown while off schedule)
    check_by: str = "auto"             # how to tell it's up: "auto" (ping, or a recent agent report), "ping", "agent" or
                                       # "ha" (its linked Home Assistant device reporting, e.g. a phone's Companion app)
    ha_quiet_hours: int = 24           # check_by "ha": amber after this long without a report
    ha_seen: float | None = None       # check_by "ha": when its linked device last reported
    relay: str = ""                    # checked from this device's agent service, on its own network (relay.py)
    relay_down: bool = False           # its relay isn't connected: not checked just now (no alert)
    via_agent: bool = False            # up only because its agent is reporting (no ping reply)
    icon: str = ""                     # "b:<built-in>" or "u:<uploaded file>"; blank = pick from what it is
    model: str = ""                    # make and model, e.g. "Dell PowerEdge R720xd"
    subtitle: str = ""                 # the line under the name: "" (the default), model, os, address or none
    group: str = ""                    # the Overview group, e.g. "Servers"; "" = from the icon's type
    nic_prev: tuple | None = None      # (received, {adapter: counters}) from the last agent report, for rates
    nic_rates: dict = field(default_factory=dict)  # adapter -> {rx_bps, tx_bps, new_errors}
    snmp_community: str | None = None  # SNMP v2c community (None: "public")
    snmp_version: str = "2c"
    snmp_v3: dict = field(default_factory=dict)  # user, auth, auth_pass, priv, priv_pass
    snmp_watch: list[int] = field(default_factory=list)  # switch ports (ifIndex) that alert when down
    ups_limits: dict = field(default_factory=dict)  # this UPS's own runtime_warn / runtime_crit / load_warn, over the add-on's
    snmp_data: dict | None = None      # latest SNMP poll
    snmp_items: list[dict] = field(default_factory=list)  # problems found in it
    snmp_polled: float | None = None
    snmp_rediscover: bool = False      # Check now: re-read the port list (names, descriptions) at the next poll
    snmp_restart_ack: float = 0        # start time of an acknowledged restart (not flagged)
    snmp_acks: dict = field(default_factory=dict)  # acknowledged problems: what -> its level (warn / crit) then
    snmp_vpn_ignore: list[str] = field(default_factory=list)  # Sophos VPN connections that never alert
    snmp_ignore: list[str] = field(default_factory=list)  # SNMP problems that never alert here, e.g. "Server" (powered off)
    vpn_alerted: set = field(default_factory=set)    # VPN connections already alerted as down
    vpn_down_prev: set = field(default_factory=set)  # VPN connections down at the previous poll
    vpn_polled: bool = False                         # polled since the add-on started
    readings_cfg: dict = field(default_factory=dict)  # syslog readings: {"temp0": {"name": "CPU", "warn": 80, "crit": 90}}
    ilo_user: str = ""                 # HPE iLO login for its health (ilo:device)
    ilo_pass: str = ""
    ilo_data: dict | None = None       # latest iLO reading
    ilo_items: list[dict] = field(default_factory=list)  # problems found in it
    ilo_polled: float | None = None    # when it was last read (or tried)
    ilo_result: tuple | None = None    # the check result from that reading, reused until the next one
    ilo_err: str | None = None         # the last reading failed: "login" (refused) or "read"
    ilo_recheck: bool = False          # something new failed: read it again at the next check
    ilo_acks: dict = field(default_factory=dict)  # acknowledged problems: what -> its level (warn / crit) then
    ilo_ignore: list[str] = field(default_factory=list)  # problems that never alert here, e.g. "Power redundancy"
    jf_url: str = ""                   # Jellyfin's address ("" = http://<host>:8096)
    jf_key: str = ""                   # Jellyfin API key: only ever sent to jf_url, never shown again
    jf_data: dict | None = None        # its latest reading
    ma_url: dict = field(default_factory=dict)    # download and request apps (1.143): {app: address} ("" = default port)
    ma_key: dict = field(default_factory=dict)    # {app: API key}: each only ever sent to its own address
    ma_data: dict = field(default_factory=dict)   # {app: latest reading}
    ma_via: set = field(default_factory=set)      # apps read through this device's agent, on localhost (1.143)
    ma_agent: dict = field(default_factory=dict)  # {app: the agent's latest answers, with "got"}
    im_key: str = ""                   # Immich API key for this device's Linux agent (1.141): sent only to that agent, signed, over HTTPS
    im_key_managed: bool = False       # set (or removed) here: the agent keeps whatever it was installed with until then
    notes: str = ""                    # the admins' own notes on this device (plain text)
    notes_by: str = ""                 # who last changed them, and when
    notes_at: float | None = None
    op_url: str = ""                   # OPNsense's address ("" = https://<host>)
    op_key: str = ""                   # its API key and secret: only ever sent to op_url, never shown again
    op_secret: str = ""
    op_data: dict | None = None        # its latest reading
    vm_url: str = ""                   # ESXi / vCenter / Aria address ("" = https://<host>)
    vm_user: str = ""                  # its read-only account
    vm_pass: str = ""                  # only ever sent to vm_url (or https://<host>), never shown again
    vm_data: dict | None = None        # its latest reading
    vm_items: list[dict] = field(default_factory=list)  # problems in it
    vm_polled: float | None = None
    vm_result: tuple | None = None
    vm_ignore: list[str] = field(default_factory=list)  # problems that never alert here, e.g. "Datastore ISO"
    px_url: str = ""                   # Plex's address ("" = http://<host>:32400)
    px_key: str = ""                   # Plex token: only ever sent to px_url, never shown again
    px_data: dict | None = None        # its latest reading
    ft_data: dict | None = None        # Fire TV: its latest reading (firetv.py)
    ft_mem: dict = field(default_factory=dict)  # what the next check compares with (recent CPU, disabled apps...)
    px_base: str = ""                  # the address that last answered (https when Plex drops plain HTTP)
    un_url: str = ""                   # UniFi Network (unifi.py): "" = https://<host> (:11443 for UniFi OS Server)
    un_site: str = "default"
    un_key: str = ""                   # API key: only ever sent to un_url, never shown again
    un_user: str = ""                  # and/or a local account (View Only is enough)
    un_pass: str = ""
    un_data: dict | None = None        # its latest reading
    un_hist: list = field(default_factory=list)   # what happened in the last day (not saved)
    sl_source: str = "local"           # Starlink: read the dish itself ("local") or through the account ("account")
    sl_addr: str = ""                  # the dish's local API ("" = 192.168.100.1:9200)
    sl_cookie: str = ""                # starlink.com session cookie: only ever sent to starlink.com, never shown again
    sl_dish: str = ""                  # the account's dish to read (its id, "ut...")
    sl_dish_name: str = ""
    sl_data: dict | None = None        # its latest reading
    sl_map: dict | None = None         # its obstruction map, read when the Starlink tab opens (not saved)
    sl_map_at: float = 0.0
    sl_state: dict = field(default_factory=dict)  # the short-lived starlink.com token (not saved)
    ha_device: str = ""                # linked Home Assistant device id ("" = none)
    ha_device_name: str = ""
    ha_more: list = field(default_factory=list)  # more linked HA devices: [{"id", "name"}] (1.93.0)
    fw_region: str = ""                # a Samsung phone's region code (CSC) for its newest patch, "" = try the usual ones
    ha_data: dict | None = None        # its entities as last read, with what Rollcall made of them
    parent: str = ""                   # the upstream device it's reached through (its key), e.g. a router; "" = none
    mgmt: str = ""                     # its management controller (an iDRAC's or iLO's key); "" = found by serial number, "none" = never
    mecm_hold: float = 0               # down inside its MECM maintenance window: no alert unless still down at this time
    unreachable: bool = False          # not answering while a device upstream of it is down: shown, not alerted
    upstream_down: str = ""            # while unreachable: the key of that upstream device
    alert_held: tuple | None = None    # (reason, since): its down alert waits for its upstream device's next check
    down_quiet: bool = False           # its down alert wasn't sent (unreachable), so no "back up" either
    syslog_alert: int = 3              # alert on this severity and worse (-1 = never)
    syslog_keywords: list[str] = field(default_factory=list)  # always alert (red)
    syslog_ignore: list[str] = field(default_factory=list)    # never alert
    syslog_ack: float = 0              # alerts before this are acknowledged
    sched_started: float | None = None # when the current on-period began (start-up allowance, agent grace)
    checks: list[str] = field(default_factory=list)   # as configured
    services: list[Service] = field(default_factory=list)
    removed: bool = False              # deleted while a check was in flight
    agent_id: str | None = None        # linked agent
    agent_checks: list[Service] = field(default_factory=list)
    agent_report: dict | None = None   # latest report from the agent
    agent_seen: float | None = None    # when it arrived
    agent_history: dict = field(default_factory=lambda: {"events": [], "security": [], "detections": [], "failed_logons": []})

    @property
    def entity_id(self) -> str:
        return f"sensor.ping_monitor_{self.key}"


def fmt_ago(sec: float) -> str:
    sec = max(0, int(sec))
    return (f"{sec}s ago" if sec < 60 else f"{sec // 60} min ago" if sec < 3600
            else f"{sec // 3600} h ago" if sec < 86400 else f"{sec // 86400} days ago")


def svc_key(h: Host, s: Service) -> str:
    return f"{h.key}__{s.key}"


def svc_entity(h: Host, s: Service) -> str:
    return f"sensor.ping_monitor_{h.key}_{s.key}"


class Monitor:
    def __init__(self, opts: dict, store: Store, ha: HomeAssistant):
        self._day_cache: dict = {}  # key -> (worked out at, strip start, (uptime %, strip)); see _day
        self._pub_pending: set = set()  # hosts to send to Home Assistant in the background
        self._pub_task: asyncio.Task | None = None
        self._pub_all: asyncio.Task | None = None
        self._sw: dict = {}          # agent id -> its software list, loaded when first needed
        self._sec: dict = {}         # agent id -> where its password scan found passwords, loaded when first needed
        self.want_secrets: set = set()  # agents whose scan findings Rollcall is missing
        self.winget = None           # the winget catalogue (wingetidx.Index), for newer versions of Windows programs
        self.winget_info: dict = {}
        self._newer: dict = {}       # (agent id, list hash, catalogue) -> {program index: newer version}
        self.want_apps: set = set()  # agents whose software list Rollcall is missing
        self.want_ioc: set = set()  # agents whose compromise-check list Rollcall is missing
        # A Mac's agent logs (macOS agent 1.2.0; owner, 25 Dec): asked for in a reply, sent with a report
        self.logs_asked: dict = {}   # agent id -> when an admin asked
        self.agent_logs: dict = {}   # agent id -> {"at", "files"}
        self.want_dch: set = set()  # agents whose last DC health checks Rollcall is missing (1.138)
        self.boot = multiboot.Store(BOOT_PATH)   # devices combined into one PC, one per OS (#29, 1.143)
        self.dch = dchlib.DcHealth(DCH_DIR)
        self.ioc = ioclib.Store(IOC_DIR)
        self.fwbad = knownbad.FwBad(DB_PATH.parent / "known_bad_seen.json")   # firewalls' logs naming known-bad addresses (1.134)
        self.want_elog_list: set = set()  # host keys asked for their list of event logs
        self.vulnfeeds = vulnlib.Feeds(VULN_DIR, log)  # known vulnerabilities: Microsoft, OSV.dev, CISA (vulns.py)
        self.io = rcio.DiskIO()   # Rollcall's own disk reads and writes, a minute at a time (owner, 12 Dec)
        # The vulnerability lists load after start, in the background (1.133, owner 13 Dec), not before the dashboard
        # can open: until they have, each device's Vulnerabilities check keeps what it said before
        self.vuln_loading = False   # set while load_vulns runs (tests that build a Monitor never start it)

        self._vf: dict = {}          # agent id -> (what it was worked out from, findings)
        self._wp: dict = {}          # agent id -> its WordPress sites as last sent (wordpress.py)
        self._hw: dict = {}          # agent id -> its hardware specs as last sent
        self.want_hw: set = set()    # agents whose hardware specs Rollcall is missing
        self._svc: dict = {}         # agent id -> every service its computer has, as last sent
        self.want_svc: set = set()   # agents whose service list Rollcall is missing
        self.live: dict[str, dict] = {}      # agent id -> its agent service's connection (agentlive.py)
        self.oui = toolslib.Oui(DB_PATH.parent / "oui.csv.gz")   # MAC address makers (Tools), fetched when first wanted
        self.live_ws: dict[str, web.WebSocketResponse] = {}
        self.live_run_asked: dict[str, float] = {}
        self.probe_wait: dict[int, tuple[str, asyncio.Future]] = {}   # relay probes waiting for their answer
        self.relay_syslog_stats: dict[str, dict] = {}   # relay's device key -> syslog it passed on (since Rollcall started)
        self._probe_n = 0
        self._sfc_tick = 0.0  # Check now for a service that posts: told with its next post
        self.want_wp: set = set()    # agents whose WordPress list Rollcall is missing
        self.wpdata = wplib.Data(VULN_DIR / "wordpress", log)
        self.a1: dict = {"data": None, "error": "", "tried": None}   # Action1: its endpoints as last read (action1.py)
        try:
            self.a1["data"] = json.loads((VULN_DIR / "action1.json").read_text())
        except (OSError, ValueError):
            pass
        self._a1m: tuple | None = None   # (what it was worked out from, {host key: endpoint})
        self.voice_q: list[str] = []         # announcements gathered (voice_alert)
        self._voice_task: asyncio.Task | None = None
        self.bw: dict = bwlib.new_store()  # backup windows from Veeam servers' agents (backupwin.py)
        try:
            d = json.loads(BW_PATH.read_text())
            if isinstance(d, dict) and isinstance(d.get("vms"), dict):
                self.bw = {"vms": d["vms"], "running": d.get("running") or {}}
        except (OSError, ValueError):
            pass
        self._bwi: dict | None = None      # {name: VM key}, worked out again when the windows change
        self.tpdata = tplib.Data(VULN_DIR / "nvd", log)   # other programs' CVEs from the NVD (thirdparty.py)
        self._tp: dict = {}
        self._tpf: dict = {}
        self._wpf: dict = {}         # agent id -> (what they were worked out from, its programs' findings)
        try:
            self.tpdata.load()
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't read the saved NVD data (%s); it will be fetched again", err)
        try:
            self.wpdata.load()
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't read the saved WordPress data (%s); it will be fetched again", err)
        self.opts = opts
        self.store = store
        self.logs = sysloglib.LogStore(store.db)
        self.fw = sophoslog.EventStore(store.db, conn=store.conn)  # Sophos firewall mail and attack events, from its syslog
        self.elogs = eventlogs.LogStore(store.db, conn=store.conn)  # other Windows event logs chosen in Settings, and each computer's list
        self.agentlog = logsearch.AgentLog(store.db)  # agents' events and security events, for the Logs search
        self.metrics = metricslib.Metrics(store.db, conn=store.conn)
        self.dbh = dblib.Health(DB_HEALTH_PATH)  # Manage > Database (dbhealth.py)
        self.claude = hintlib.ClaudeHints(CLAUDE_HINTS_PATH)  # hints for errors (hints.py)
        self.db_started = time.time()
        self.email = emaillib.Emailer(lambda: self.opts, lambda: self.agent_settings, lambda: self._save_agent_settings())
        self.syslog_unknown: dict[str, dict] = {}
        self.scan: discovery.Scan | None = None
        self.discovery = self._load_discovery()
        self._ifaces: tuple[float, list] = (0.0, [])  # (when fetched, Home Assistant's interfaces)
        self.syslog_port: int | None = None  # the port on the Home Assistant machine, if known
        self.ha = ha
        self.interval = int(opts["interval"])
        self.retry_interval = int(opts["retry_interval"])
        self.svc_timeout = float(opts.get("service_timeout") or 5)
        # Service checks (port, web page, SIP, SNMP...) running at once, across all devices: a lot of devices due
        # together queue here instead of opening hundreds of connections at the same moment
        self.probe_sem = asyncio.Semaphore(self._probe_limit())
        self.probes_now = self.probes_peak = 0
        self.max_gap = max(self.interval, self.retry_interval) * 2 + 60
        self.click_url: str | None = None   # set in main() once the slug is known
        self.sem = asyncio.Semaphore(32)
        self.tasks: set[asyncio.Task] = set()
        self.hosts: dict[str, Host] = {}
        self.imported = 0  # hosts taken from the Configuration tab this start
        self.agents: AgentStore | None = None  # set by attach_agents()
        self.messages = msglib.Messages(MESSAGES_PATH)  # messages to users' screens
        self.actions = actlib.Actions(ACTIONS_PATH)  # actions from Rollcall: updates, restarts, browsers
        self.deploy = deploylib.Groups(DEPLOY_PATH)   # deployment groups (1.146): the admins' own, none built in
        self.deploy_secrets = deploylib.Secrets(DEPLOY_SECRETS)   # their install options (Duo's keys): never shown again
        self._deploy_inst: dict = {}                  # (package, version, arch) -> (when, installer or the reason not)
        self.ss = sslib.Store(SS_PATH)               # Self Service (1.141): its settings and every press
        self.blips = bliplib.Blips(BLIPS_PATH)       # devices that keep missing a check together (1.144)
        self.patches = fwlib.Lookups()               # the newest patch for each phone model (1.144)
        # The agents' latest answers for the media apps they read, kept across restarts (owner, 25 Dec: Sonarr, Radarr
        # and the rest went amber "waiting for the agent" after every Rollcall update, until the agents reported again)
        self._ma_saved = self._load_media_agent()
        self._ma_dirty, self._ma_saved_at = False, 0.0
        self.alerts_open = esclib.Alerts(ESCALATE_PATH)   # red alerts sent: acknowledged, escalated (1.144)
        self._esc_at = 0.0
        self.ss_apps: dict = {}                      # app updates resolved for Self Service offers: "pkg|version" -> spec
        self.started = time.time()  # agents get a full stale period after a restart
        self.agent_settings = {"global_ignore": [], "hosts": {}}
        try:
            self.agent_settings.update(json.loads(AGENT_SETTINGS.read_text()))
        except FileNotFoundError:
            pass
        except Exception as err:  # noqa: BLE001
            log.error("Could not read %s: %s", AGENT_SETTINGS, err)
        self._notice = 0

        now = time.time()
        for i, entry in enumerate(self._load_host_entries(opts.get("hosts") or [])):
            h = self._make_host(entry, now + i * 0.2)
            self.hosts[h.key] = h

        self._load_maint()
        if not self.hosts:
            log.warning("No hosts yet - add some with 'Add device' on the dashboard")
        log.info(
            "Monitoring %d host(s) and %d service check(s), interval %ss, retry %ss",
            len(self.hosts), sum(len(h.services) for h in self.hosts.values()),
            self.interval, self.retry_interval,
        )

    # -- host list ----------------------------------------------------------
    # The host list lives in /data/hosts.json and is edited from the dashboard.
    # Anything in the Configuration tab's `hosts` option is merged in at start-up
    # (matched by name), after which main() clears that option.
    @staticmethod
    def _new_id(name: str, taken) -> str:
        key, n = slugify(name), 2
        while key in taken:
            key, n = f"{slugify(name)}_{n}", n + 1
        return key

    def _load_host_entries(self, from_options: list) -> list[dict]:
        entries: list[dict] = []
        exists = HOSTS_PATH.exists()
        if exists:
            try:
                entries = json.loads(HOSTS_PATH.read_text())
            except Exception as err:  # noqa: BLE001
                backup = HOSTS_PATH.with_suffix(f".bad-{int(time.time())}.json")
                HOSTS_PATH.rename(backup)
                log.error("Could not read %s (%s); moved it to %s", HOSTS_PATH, err, backup.name)
                entries, exists = [], False
        # Only import when the Configuration tab's list has changed since the last
        # import, so dashboard edits aren't overwritten on every restart if the
        # option couldn't be cleared.
        signatures = [json.dumps(e, sort_keys=True) for e in from_options]
        try:
            seen_before = set(json.loads(IMPORT_MARK.read_text()))
        except (FileNotFoundError, ValueError):
            seen_before = set()
        new_from_options = [e for e, sig in zip(from_options, signatures) if sig not in seen_before]
        if len(new_from_options) < len(from_options):
            log.debug("Skipping %d Configuration tab host(s) already imported",
                      len(from_options) - len(new_from_options))
        from_options = new_from_options
        by_name = {e["name"].lower(): e for e in entries}
        for raw in from_options:
            try:
                entry = validate_entry(raw)
            except ValueError as err:
                log.warning("Skipping host from Configuration %s: %s", raw, err)
                continue
            match = by_name.get(entry["name"].lower())
            if match:
                match.update(host=entry["host"], checks=entry["checks"])
            else:
                entry = {"id": self._new_id(entry["name"], {e["id"] for e in entries}), **entry}
                entries.append(entry)
                by_name[entry["name"].lower()] = entry
            self.imported += 1
        if self.imported or not exists:
            self._write_hosts(entries)
        if signatures:
            IMPORT_MARK.write_text(json.dumps(signatures))
        if self.imported:
            log.info("Imported %d host(s) from the Configuration tab", self.imported)
        return entries

    @staticmethod
    def _write_hosts(entries: list[dict]) -> None:
        privfile.write(HOSTS_PATH, json.dumps(entries, indent=2))

    def _save_hosts(self) -> None:
        self._write_hosts([self._entry(h) for h in self.hosts.values()])

    @staticmethod
    def _entry(h: "Host") -> dict:
        """A dashboard entry as it's saved in hosts.json."""
        return {"id": h.key, "name": h.name, "host": h.host, "checks": h.checks,
                **({"schedule": h.schedule} if h.schedule else {}),
                **({"expect_off": True, "grace": h.startup_grace} if h.expect_off else {}),
                **({"no_alerts": True} if h.no_alerts else {}),
                **({"weak_tls_ok": True} if h.weak_tls_ok else {}),
                **({"any_addr": True} if h.any_addr else {}),
                **({"ignore_one": True} if h.ignore_one else {}),
                **({"no_rdp": True} if h.no_rdp else {}),
                **({"web_ports": h.web_ports} if h.web_ports else {}),
                **({"critical": True} if h.critical else {}),
                **({"check_by": h.check_by} if h.check_by != "auto" else {}),
                **({"ha_quiet_hours": h.ha_quiet_hours} if h.ha_quiet_hours != 24 else {}),
                **({"relay": h.relay} if h.relay else {}),
                **({"icon": h.icon} if h.icon else {}),
                **({"model": h.model} if h.model else {}),
                **({"subtitle": h.subtitle} if h.subtitle else {}),
                **({"group": h.group} if h.group else {}),
                **({"parent": h.parent} if h.parent else {}),
                **({"mgmt": h.mgmt} if h.mgmt else {}),
                **({"ha_device": h.ha_device, "ha_device_name": h.ha_device_name} if h.ha_device else {}),
                **({"fw_region": h.fw_region} if h.fw_region else {}),
                **({"ha_more": h.ha_more} if h.ha_device and h.ha_more else {}),
                **({"snmp_community": h.snmp_community} if h.snmp_community else {}),
                **({"snmp_version": "3", "snmp_v3": h.snmp_v3} if h.snmp_version == "3" else
                               {"snmp_version": "1"} if h.snmp_version == "1" else {}),
                            **({"snmp_watch": h.snmp_watch} if h.snmp_watch else {}),
                            **({"ups_limits": h.ups_limits} if h.ups_limits else {}),
                            **({"snmp_restart_ack": h.snmp_restart_ack} if h.snmp_restart_ack else {}),
                            **({"snmp_acks": h.snmp_acks} if h.snmp_acks else {}),
                            **({"snmp_vpn_ignore": h.snmp_vpn_ignore} if h.snmp_vpn_ignore else {}),
                **({"snmp_ignore": h.snmp_ignore} if h.snmp_ignore else {}),
                **({"ilo_user": h.ilo_user, "ilo_pass": h.ilo_pass} if h.ilo_user or h.ilo_pass else {}),
                **({"ilo_acks": h.ilo_acks} if h.ilo_acks else {}),
                **({"ilo_ignore": h.ilo_ignore} if h.ilo_ignore else {}),
                **({"notes": h.notes, "notes_by": h.notes_by, "notes_at": h.notes_at} if h.notes else {}),
                **({"opnsense_url": h.op_url} if h.op_url else {}),
                **({"opnsense_key": h.op_key, "opnsense_secret": h.op_secret} if h.op_key or h.op_secret else {}),
                **({"vmware_url": h.vm_url} if h.vm_url else {}),
                **({"vmware_user": h.vm_user, "vmware_pass": h.vm_pass} if h.vm_user or h.vm_pass else {}),
                **({"vmware_ignore": h.vm_ignore} if h.vm_ignore else {}),
                **({"jellyfin_url": h.jf_url} if h.jf_url else {}),
                **({"jellyfin_key": h.jf_key} if h.jf_key else {}),
                **{f"{a}_url": u for a, u in h.ma_url.items() if u and a in malib.APPS},
                **{f"{a}_key": k for a, k in h.ma_key.items() if k and a in malib.APPS},
                **{f"{a}_via": "agent" for a in sorted(h.ma_via) if a in malib.APPS},
                **({"immich_key": h.im_key} if h.im_key else {}),
                **({"immich_key_managed": True} if h.im_key_managed else {}),
                **({"plex_url": h.px_url} if h.px_url else {}),
                **({"plex_token": h.px_key} if h.px_key else {}),
                **({"unifi_url": h.un_url} if h.un_url else {}),
                **({"unifi_site": h.un_site} if h.un_site != "default" else {}),
                **({"unifi_key": h.un_key} if h.un_key else {}),
                **({"unifi_user": h.un_user, "unifi_pass": h.un_pass} if h.un_user else {}),
                **({"starlink_source": h.sl_source} if h.sl_source != "local" else {}),
                **({"starlink_addr": h.sl_addr} if h.sl_addr else {}),
                **({"starlink_cookie": h.sl_cookie} if h.sl_cookie else {}),
                **({"starlink_dish": h.sl_dish, "starlink_dish_name": h.sl_dish_name} if h.sl_dish else {}),
                            **({"readings_cfg": h.readings_cfg} if h.readings_cfg else {}),
                            **({"syslog_alert": h.syslog_alert} if h.syslog_alert != 3 else {}),
                            **({"syslog_keywords": h.syslog_keywords} if h.syslog_keywords else {}),
                            **({"syslog_ignore": h.syslog_ignore} if h.syslog_ignore else {}),
                            **({"syslog_ack": h.syslog_ack} if h.syslog_ack else {})}

    def _make_host(self, entry: dict, due: float) -> Host:
        h = Host(key=entry["id"], name=entry["name"], host=entry["host"],
                 checks=list(entry.get("checks") or []), next_due=due)
        h.expect_off, h.no_alerts = bool(entry.get("expect_off")), bool(entry.get("no_alerts"))
        h.weak_tls_ok = bool(entry.get("weak_tls_ok"))
        h.any_addr = bool(entry.get("any_addr"))
        h.ignore_one = bool(entry.get("ignore_one"))
        h.no_rdp = bool(entry.get("no_rdp"))
        h.web_ports = webproxy.ports(entry.get("web_ports"))
        h.startup_grace = _grace_minutes(entry.get("grace"))
        h.critical = bool(entry.get("critical")) and not h.no_alerts
        h.voice = bool(entry.get("voice")) and not h.no_alerts
        h.snmp_community = entry.get("snmp_community") or None
        h.check_by = entry.get("check_by") if entry.get("check_by") in ("ping", "agent", "ha") else "auto"
        h.ha_quiet_hours = int(entry.get("ha_quiet_hours") or 24)
        h.relay = str(entry.get("relay") or "")
        h.icon = str(entry.get("icon") or "") if ICON_REF.match(str(entry.get("icon") or "")) else ""
        h.model = str(entry.get("model") or "")[:64]
        h.subtitle = entry.get("subtitle") if entry.get("subtitle") in SUBTITLES else ""
        h.group = str(entry.get("group") or "")[:40]
        h.parent = str(entry.get("parent") or "")[:80]
        h.mgmt = str(entry.get("mgmt") or "")[:80]
        h.ha_device = str(entry.get("ha_device") or "")[:64]
        h.ha_device_name = str(entry.get("ha_device_name") or "")[:100]
        h.fw_region = str(entry.get("fw_region") or "")[:3]
        h.ha_more = [{"id": str(x.get("id"))[:64], "name": str(x.get("name") or "")[:100]} for x in (entry.get("ha_more") or [])
                     if isinstance(x, dict) and x.get("id")][:5] if h.ha_device else []
        h.snmp_version = entry.get("snmp_version") if entry.get("snmp_version") in ("1", "3") else "2c"
        h.snmp_v3 = dict(entry.get("snmp_v3") or {})
        h.snmp_watch = [int(x) for x in entry.get("snmp_watch") or [] if str(x).isdigit()]
        h.snmp_vpn_ignore = [str(x)[:100] for x in entry.get("snmp_vpn_ignore") or [] if str(x).strip()][:200]
        h.snmp_ignore = [str(x)[:100] for x in entry.get("snmp_ignore") or [] if str(x).strip()][:200]
        h.ups_limits = clean_ups_limits(entry.get("ups_limits"))
        h.readings_cfg = clean_readings_cfg(entry.get("readings_cfg"))
        h.ilo_user, h.ilo_pass = str(entry.get("ilo_user") or "")[:39], str(entry.get("ilo_pass") or "")[:63]
        h.ilo_acks = ({str(k)[:100]: v for k, v in entry["ilo_acks"].items() if v in ("warn", "crit")}
                      if isinstance(entry.get("ilo_acks"), dict) else {})
        h.ilo_ignore = [str(x)[:100] for x in entry.get("ilo_ignore") or [] if str(x).strip()][:200]
        h.notes = clean_notes(entry.get("notes"))
        h.notes_by = str(entry.get("notes_by") or "")[:100] if h.notes else ""
        h.notes_at = entry.get("notes_at") if h.notes and isinstance(entry.get("notes_at"), (int, float)) else None
        h.op_url = str(entry.get("opnsense_url") or "")[:300]
        h.op_key, h.op_secret = str(entry.get("opnsense_key") or "")[:128], str(entry.get("opnsense_secret") or "")[:128]
        h.vm_url = str(entry.get("vmware_url") or "")[:300]
        h.vm_user, h.vm_pass = str(entry.get("vmware_user") or "")[:128], str(entry.get("vmware_pass") or "")[:256]
        h.vm_ignore = [str(x)[:200] for x in entry.get("vmware_ignore") or [] if str(x).strip()][:200]
        h.jf_url = str(entry.get("jellyfin_url") or "")[:300]
        h.jf_key = str(entry.get("jellyfin_key") or "")[:128]
        h.ma_url = {a: str(entry[f"{a}_url"])[:300] for a in malib.APPS if entry.get(f"{a}_url")}
        h.ma_key = {a: str(entry[f"{a}_key"])[:128] for a in malib.APPS if entry.get(f"{a}_key")}
        h.ma_via = {a for a in malib.APPS if entry.get(f"{a}_via") == "agent"}
        h.im_key = str(entry.get("immich_key") or "")[:256]
        h.im_key_managed = entry.get("immich_key_managed") is True
        h.px_url = str(entry.get("plex_url") or "")[:300]
        h.px_key = str(entry.get("plex_token") or "")[:128]
        h.un_url, h.un_site = str(entry.get("unifi_url") or "")[:300], str(entry.get("unifi_site") or "default")[:64]
        h.un_key, h.un_user, h.un_pass = str(entry.get("unifi_key") or "")[:128], str(entry.get("unifi_user") or "")[:128], str(entry.get("unifi_pass") or "")[:256]
        h.sl_source = "account" if entry.get("starlink_source") == "account" else "local"
        h.sl_addr = str(entry.get("starlink_addr") or "")[:300]
        h.sl_cookie = str(entry.get("starlink_cookie") or "")[:16000]
        h.sl_dish, h.sl_dish_name = str(entry.get("starlink_dish") or "")[:100], str(entry.get("starlink_dish_name") or "")[:100]
        try:
            h.snmp_restart_ack = float(entry.get("snmp_restart_ack") or 0)
            h.snmp_acks = ({str(k)[:200]: v for k, v in entry["snmp_acks"].items() if v in ("warn", "crit")}
                           if isinstance(entry.get("snmp_acks"), dict) else {})
        except (TypeError, ValueError):
            h.snmp_restart_ack = 0
        self._apply_syslog(h, entry)
        try:
            h.syslog_ack = float(entry.get("syslog_ack") or 0)
        except (TypeError, ValueError):
            h.syslog_ack = 0
        try:
            h.schedule = clean_schedule(entry.get("schedule"))
        except ValueError as err:
            log.warning("%s: ignoring its schedule (%s)", h.name, err)
        h.services = self._build_services(h.name, h.checks)
        self._restore(h)
        return h

    async def add_host(self, entry: dict) -> Host:
        h = self._make_host({"id": self._new_id(entry["name"], self.hosts), **entry}, 0)
        self.hosts[h.key] = h
        self._save_hosts()
        log.info("Added %s (%s) with checks %s", h.name, h.host, h.checks or "none")
        return h

    async def update_host(self, h: Host, entry: dict) -> None:
        old_jf_base = h.jf_url or jflib.default_url(h.host)
        old_ma_base = {a: h.ma_url.get(a) or malib.default_url(h.host, a) for a in malib.APPS}
        old_vm_base = h.vm_url or vmlib.default_url(h.host)
        old_op_base = h.op_url or opnlib.default_url(h.host)
        old_px_base = h.px_url or pxlib.default_url(h.host)
        old_un_base = self.unifi_base(h)
        if entry["host"] != h.host:
            h.host, h.ip, h.failures = entry["host"], None, 0
        h.name = entry["name"]
        h.checks = entry["checks"]
        h.schedule = entry.get("schedule")
        h.expect_off, h.no_alerts = bool(entry.get("expect_off")), bool(entry.get("no_alerts"))
        h.weak_tls_ok = bool(entry.get("weak_tls_ok"))
        h.any_addr = bool(entry.get("any_addr"))
        h.ignore_one = bool(entry.get("ignore_one"))
        h.no_rdp = bool(entry.get("no_rdp"))
        h.web_ports = webproxy.ports(entry.get("web_ports"))
        h.startup_grace = _grace_minutes(entry.get("grace"))
        h.critical = bool(entry.get("critical")) and not h.no_alerts
        h.voice = bool(entry.get("voice")) and not h.no_alerts
        if entry.get("snmp_community"):  # blank keeps the one already set
            h.snmp_community = entry["snmp_community"]
        if "ilo_user" in entry:
            pw = entry.get("ilo_pass") or h.ilo_pass  # blank keeps the one already set
            if (entry["ilo_user"], pw) != (h.ilo_user, h.ilo_pass):
                h.ilo_user, h.ilo_pass = entry["ilo_user"], pw
                h.ilo_polled = h.ilo_result = None  # read it again with the new login
        if h.op_key or "opnsense_url" in entry:
            new_url = entry.get("opnsense_url", h.op_url)
            new_base = new_url or opnlib.default_url(entry["host"])
            if entry.get("opnsense_key"):
                h.op_key = entry["opnsense_key"]
            if entry.get("opnsense_secret"):
                h.op_secret = entry["opnsense_secret"]
            if not entry.get("opnsense_key") and h.op_key and not opnlib.same_server(old_op_base, new_base):
                h.op_key = h.op_secret = ""  # only ever sent to the firewall it was given for
                log.info("%s: OPNsense address changed, so its API key was cleared", h.name)
            h.op_url, h.op_data = new_url, None
        if h.vm_pass or "vmware_url" in entry:
            new_url = entry.get("vmware_url", h.vm_url)
            new_base = new_url or vmlib.default_url(entry["host"])
            if "vmware_user" in entry:
                h.vm_user = entry["vmware_user"]
            if entry.get("vmware_pass"):
                h.vm_pass = entry["vmware_pass"]
            elif h.vm_pass and not vmlib.same_server(old_vm_base, new_base):
                h.vm_pass = ""  # a password only goes to the server it was given for: enter it again for a new one
                log.info("%s: VMware address changed, so its password was cleared", h.name)
            h.vm_url, h.vm_data, h.vm_polled, h.vm_result = new_url, None, None, None
        if h.jf_key or "jellyfin_url" in entry:
            old_base = old_jf_base
            new_url = entry.get("jellyfin_url", h.jf_url)
            new_base = new_url or jflib.default_url(entry["host"])
            if entry.get("jellyfin_key"):
                h.jf_key = entry["jellyfin_key"]
            elif h.jf_key and not jflib.same_server(old_base, new_base):
                h.jf_key = ""  # a key only goes to the server it was given for: enter it again for a new one
                log.info("%s: Jellyfin address changed, so its API key was cleared", h.name)
            h.jf_url, h.jf_data = new_url, None
        for a in malib.APPS:
            if not (h.ma_key.get(a) or f"{a}_url" in entry):
                continue
            new_url = entry.get(f"{a}_url", h.ma_url.get(a, ""))
            if entry.get(f"{a}_key"):
                h.ma_key[a] = entry[f"{a}_key"]
            elif h.ma_key.get(a) and not malib.same_server(old_ma_base[a], new_url or malib.default_url(entry["host"], a)):
                h.ma_key.pop(a)  # a key only goes to the server it was given for
                log.info("%s: %s address changed, so its API key was cleared", h.name, malib.name(a))
            if new_url:
                h.ma_url[a] = new_url
            else:
                h.ma_url.pop(a, None)
            if f"{a}_url" in entry:   # the form says how it's read each time it's saved
                h.ma_via.discard(a)
                if entry.get(f"{a}_via") == "agent":
                    h.ma_via.add(a)
            h.ma_data.pop(a, None)
            h.ma_agent.pop(a, None)
        if h.px_key or "plex_url" in entry:
            new_url = entry.get("plex_url", h.px_url)
            new_base = new_url or pxlib.default_url(entry["host"])
            if entry.get("plex_token"):
                h.px_key = entry["plex_token"]
            elif h.px_key and not pxlib.same_server(old_px_base, new_base):
                h.px_key = ""  # a token only goes to the server it was given for: enter it again for a new one
                log.info("%s: Plex address changed, so its token was cleared", h.name)
            h.px_url, h.px_data = new_url, None
        if "unifi_url" in entry:
            new_un = entry["unifi_url"] or unlib.default_url(h.host, int(urlparse(old_un_base).port or 443))
            if not unlib.same_server(old_un_base, new_un):   # a key or password only goes where it was given: enter it again
                if h.un_key or h.un_pass:
                    log.info("%s: UniFi address changed, so its key and password were cleared", h.name)
                h.un_key, h.un_pass = "", ""
            h.un_url, h.un_site = entry["unifi_url"], entry.get("unifi_site") or "default"
            if entry.get("unifi_key"):
                h.un_key = entry["unifi_key"]
            if entry.get("unifi_clear_key"):
                h.un_key = ""
            h.un_user = entry.get("unifi_user", h.un_user)
            if entry.get("unifi_pass"):
                h.un_pass = entry["unifi_pass"]
            if entry.get("unifi_clear_login") or not h.un_user:
                h.un_user, h.un_pass = "", ""
            h.un_data = None
        if "starlink_source" in entry:
            new = (entry["starlink_source"], entry.get("starlink_addr", ""), entry.get("starlink_dish", ""))
            if new != (h.sl_source, h.sl_addr, h.sl_dish):
                h.sl_data = None
            h.sl_source, h.sl_addr, h.sl_dish = new
            h.sl_dish_name = entry.get("starlink_dish_name", "") or (h.sl_dish_name if h.sl_dish else "")
            if entry.get("starlink_cookie"):              # blank keeps the one already set
                h.sl_cookie, h.sl_state = entry["starlink_cookie"], {}
                h.sl_data = None
        if "check_by" in entry:
            h.check_by = entry["check_by"]
        if "ha_quiet_hours" in entry:
            h.ha_quiet_hours = int(entry["ha_quiet_hours"])
            h.next_due = 0
        if "relay" in entry:
            h.relay = entry["relay"]
            h.relay_down = False
            h.next_due = 0
        if "icon" in entry:
            h.icon = entry["icon"]
        if "model" in entry:
            h.model = entry["model"]
        if "subtitle" in entry:
            h.subtitle = entry["subtitle"]
        if "group" in entry:
            h.group = entry["group"]
        if "mgmt" in entry:
            h.mgmt = entry["mgmt"]
        if "parent" in entry and entry["parent"] != h.parent:
            h.parent = entry["parent"]
            if not h.parent:
                h.unreachable, h.upstream_down = False, ""
            h.next_due = 0
        if "ha_device" in entry:
            if entry["ha_device"] != h.ha_device or entry.get("ha_more", []) != h.ha_more:
                h.ha_data = None
            h.ha_device, h.ha_device_name = entry["ha_device"], entry.get("ha_device_name", "")
            h.ha_more = list(entry.get("ha_more") or []) if h.ha_device else []
            if entry.get("fw_region", "") != h.fw_region:
                h.fw_region, h.ha_data = entry.get("fw_region", ""), None
        if "snmp_version" in entry:
            h.snmp_version = entry["snmp_version"]
            if h.snmp_version == "3":
                new = dict(entry["snmp_v3"])
                for k in ("auth_pass", "priv_pass"):  # blank keeps the one already set
                    if k not in new and h.snmp_v3.get(k):
                        new[k] = h.snmp_v3[k]
                h.snmp_v3 = new
        self._apply_syslog(h, entry)
        if h.no_alerts:
            await self.dismiss(f"ping_monitor_{h.key}")
        await self._rebuild_services(h)
        log.info("Updated %s (%s) with checks %s", h.name, h.host, h.checks or "none")
        self.publish_soon(h)

    async def _rebuild_services(self, h: Host) -> None:
        """Remake a device's checks from its settings, keeping the history and state of the ones still there."""
        old = {s.desc: s for s in h.services}
        new = self._build_services(h.name, h.checks)
        for s in new:
            prev = old.pop(s.desc, None)
            if prev:  # same target: keep its key (history) and current state
                s.key = prev.key
                for f in ("status", "failures", "latency", "detail", "last_check", "last_change",
                          "scheme_pref", "resolved"):
                    setattr(s, f, getattr(prev, f))
        for gone in old.values():
            await self.dismiss(f"ping_monitor_{svc_key(h, gone)}")
            await self.ha.delete_state(svc_entity(h, gone))
        h.services = new
        if h.status == DEGRADED and not any(s.status == RED for s in new):
            h.status = GREEN
        h.next_due = 0
        self._save_hosts()

    @staticmethod
    def _apply_syslog(h: Host, entry: dict) -> None:
        if "syslog_alert" in entry:
            h.syslog_alert = int(entry["syslog_alert"])
        for k in ("syslog_keywords", "syslog_ignore"):
            if k in entry:
                setattr(h, k, list(entry[k]))

    # ---- Syslog ----
    def _syslog_target(self, ip: str, via: str = "") -> Host | None:
        """The device syslog from this address is from. Arriving here: a device checked from Home Assistant. Passed
        on by a relay (via, its device's key): a device checked from that relay. So the same private address at two
        sites (a printer on 192.168.1.100 here and there) isn't mixed up."""
        cands = [h for h in self.hosts.values() if (h.relay or "") == via and
                 (ip in (h.ip, h.host) or any(ip in (s.resolved, s.target) for s in h.services if s.target))]
        return next((h for h in cands if any(s.kind == "syslog" for s in h.services)), None) or (cands[0] if cands else None)

    def on_syslog(self, ip: str, m: dict, via: str = "") -> None:
        now = time.time()
        h = self._syslog_target(ip, via)
        if via and not (h and any(s.kind == "syslog" for s in h.services)):
            return  # passed on by a relay, but none of its devices with Syslog ticked has that address
        if h and any(s.kind == "syslog" for s in h.services):
            if not via:   # what was held from this address arrived here, not through a relay
                self._syslog_claim(ip, h)
            self._file_syslog(h, now, m)
            lvl = sysloglib.alert_level(m, h.syslog_alert, h.syslog_keywords, h.syslog_ignore)
            svc = next(s for s in h.services if s.kind == "syslog")
            if lvl and (svc.status == GREEN or (lvl == "red" and svc.status != RED)):
                h.next_due = 0  # show it now rather than at the next check
            return
        u = self.syslog_unknown.get(ip)
        if not u:
            if len(self.syslog_unknown) >= 100:
                self.syslog_unknown.pop(min(self.syslog_unknown, key=lambda k: self.syslog_unknown[k]["last"]))
            u = self.syslog_unknown[ip] = {"ip": ip, "first": now, "count": 0, "held": []}
            log.info("Syslog from %s, which %s", ip, f"is {h.name} but Syslog isn't ticked for it" if h
                     else "isn't a device in Rollcall (yet)")
        # Kept in memory for a while: a device added by name isn't matched until its name has been
        # looked up (just after a restart, or after its address changes), and these are filed then.
        u["held"] = (u["held"] + [(now, m)])[-SYSLOG_HELD:]
        u.update(count=u["count"] + 1, last=now, msg=m["msg"][:200], app=m["app"], sev=m["sev"], name=m["host"],
                 host_key=h.key if h else None)

    def _file_syslog(self, h: Host, ts: float, m: dict) -> None:
        """Keeps one syslog message (and a Sophos event in it), unless a hide rule says not to keep it."""
        drops = self.log_drop_rules()
        if drops:
            if any(logsearch.rule_hits(r, logsearch.row_for("syslog", h.key, m.get("app") or "", 0, m.get("msg") or "")) for r in drops):
                return
            e = sophoslog.event(m.get("msg") or "") if "log_type=" in (m.get("msg") or "") else None
            if e and any(logsearch.rule_hits(r, logsearch.fw_row(ts, h.key, e[0], e[1])) for r in drops):
                return
        self.logs.add(h.key, ts, m)
        self.fw.add(h.key, ts, m["msg"])
        if self.__dict__.get("badlist") and self.opts.get("compromise_check", True):
            self._bad_in_syslog(h, ts, m.get("msg") or "")

    # -- Search logs: saved searches and hide rules (kept with the agent settings, so they're exported) --
    def log_rules(self) -> list:
        return [r for r in self.agent_settings.get("log_hide") or [] if isinstance(r, dict) and r.get("id")]

    def log_drop_rules(self) -> list:
        return [r for r in self.log_rules() if r.get("drop")]

    def log_hidden(self, row: dict) -> dict | None:
        """The first hide rule that covers this row, if any."""
        return next((r for r in self.log_rules() if logsearch.rule_hits(r, row)), None)

    def _syslog_claim(self, ip: str, h: Host) -> None:
        """This sender turned out to be a known device: file what was held and stop listing it as unknown."""
        u = self.syslog_unknown.pop(ip, None)
        if not u:
            return
        held = [(ts, m) for ts, m in u.get("held", []) if ts > time.time() - 3600]
        for ts, m in held:
            self._file_syslog(h, ts, m)
        log.info("Syslog from %s is %s: %d held message(s) filed", ip, h.name, len(held))

    def syslog_sweep(self) -> None:
        for ip in list(self.syslog_unknown):
            h = self._syslog_target(ip)
            if h and any(s.kind == "syslog" for s in h.services):
                self._syslog_claim(ip, h)

    def syslog_state(self, h: Host, now: float) -> tuple:
        """Alerts in the last 24 hours that haven't been acknowledged."""
        since = max(now - DAY, h.syslog_ack)
        rows = self.logs.query(h.key, since=since, max_sev=7, limit=2000)
        hits = [(sysloglib.alert_level(r, h.syslog_alert, h.syslog_keywords, h.syslog_ignore), r) for r in rows]
        hits = [(lvl, r) for lvl, r in hits if lvl]
        n, last = self.logs.stats(h.key, now - DAY)
        # SIP lines whose registration the device logs (e.g. Cisco SPA ATAs): failed or lapsed goes red
        regs = syslogreadings.registrations(self.logs, h.key, now)
        bad = [r for r in regs if r["state"] in ("failed", "lapsed")]
        over = []
        if h.readings_cfg:  # readings with alert limits set
            over = [r for r in syslogreadings.readings(self.logs, h.key, now, h.readings_cfg)["sensors"] if r.get("level")]
        if over and not bad:
            worst = "crit" if any(r["level"] == "crit" for r in over) else "warn"
            detail = "; ".join(f"{r['label']} {r['value']:g} {r['unit']} ({'below' if r['dir'] == 'below' else 'over'} "
                               f"{r['crit'] if r['level'] == 'crit' else r['warn']:g})" for r in over)
            if hits:
                detail += f" (and {len(hits)} log alert{'s' if len(hits) != 1 else ''})"
            return False, None, detail[:240], ("now" if worst == "crit" else "warn")
        if bad:
            detail = "; ".join(f"Line {r['line']}: {r['detail']}" for r in bad)
            if over:
                detail += "; " + "; ".join(f"{r['label']} {r['value']:g} {r['unit']}" for r in over)
            if hits:
                detail += f" (and {len(hits)} log alert{'s' if len(hits) != 1 else ''})"
            return False, None, detail[:240], "now"
        if not hits:
            reg = (" · " + ", ".join(f"line {r['line']} registered" for r in regs if r["state"] == "registered")) if regs else ""
            return True, None, (f"{n} message{'s' if n != 1 else ''} in 24 h, last {fmt_ago(now - last)}" if n
                                else "No messages in the last 24 h") + reg
        worst = "red" if any(lvl == "red" for lvl, _ in hits) else "amber"
        top = next(r for lvl, r in hits if lvl == worst)
        more = f" (+{len(hits) - 1} more)" if len(hits) > 1 else ""
        detail = f"{sysloglib.SEVERITY[top['sev']]}: {(top['app'] + ': ') if top['app'] else ''}{top['msg']}"[:200] + more
        return False, None, detail, ("now" if worst == "red" else "warn")

    def boot_running(self, h: Host, ok: bool, now: float) -> str | None:
        """For a device combined into one PC (#29): which of the PC's operating systems is running ("" none), else
        None. `ok` is this device's own answer just now; the others' come from their last check."""
        keys = self.boot.members(h.key)
        if not keys:
            return None
        rows = []
        for k in keys:
            m = self.hosts.get(k)
            if not m:
                continue
            lv = agentlive.verdict(self.live.get(m.agent_id or ""), now, m.agent_seen)[0] if m.agent_id else None
            rows.append({"key": k, "agent": bool(m.agent_id), "live": lv == "up", "seen": m.agent_seen,
                         "up": bool(ok) if k == h.key else bool(m.reachable)})
        return multiboot.running(rows, now, AGENT_FRESH)

    def boot_view(self, h: Host) -> dict | None:
        """What the page shows of a combined PC: on the main entry, every OS and which is running; on the others, whose
        PC they're part of."""
        keys = self.boot.members(h.key)
        if not keys:   # not combined: whether the offer to combine is shown, and any devices that look like this PC
            if h.key in self.boot.hidden or not self.opts.get("multiboot_offer", True):
                return {"offer": False}
            sug = [{"key": o, "name": self.hosts[o].name, "why": p["why"]} for p in self.same_pc()
                   for o in ([p["b"]] if p["a"] == h.key else [p["a"]] if p["b"] == h.key else []) if o in self.hosts]
            return {"suggest": sug} if sug else None
        main = keys[0]
        run = next((x.boot_running for x in (self.hosts.get(k) for k in keys) if x and x.boot_running), "")
        # Every OS of the PC, for the tabs along the top of each one's page (stage 2, owner 25 Dec)
        pc = [{"key": k, "name": self.hosts[k].name, "os": (self.hosts[k].agent_report or {}).get("os") or "",
               "running": k == run, "status": self.hosts[k].status, "seen": self.hosts[k].agent_seen}
              for k in keys if k in self.hosts]
        if h.key != main:
            return {"of": main, "of_name": self.hosts[main].name if main in self.hosts else main, "running": run == h.key, "pc": pc}
        return {"members": pc, "running": run, "pc": pc}

    PTR_TTL, PTR_WAIT, PTR_MAX = 6 * 3600, 2.0, 40

    async def ptr_names(self, addrs) -> dict:
        """{address: its name} by reverse DNS (owner, 25 Dec: the name against a failed sign-in's address). Cached for
        a few hours, a failed lookup too; at most PTR_WAIT seconds for the lot, so the page is never held up."""
        cache = self.__dict__.setdefault("_ptr", {})
        now, want = time.time(), []
        for a in dict.fromkeys(str(x or "").strip() for x in addrs or []):
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
                continue
            c = cache.get(a)
            if not c or now - c[1] > self.PTR_TTL:
                want.append(a)
        loop = asyncio.get_running_loop()

        async def one(a):
            try:
                host, _ = await loop.getnameinfo((a, 0), socket.NI_NAMEREQD)
                cache[a] = (host if host != a else "", time.time())
            except (OSError, socket.gaierror):
                cache[a] = ("", time.time())
        if want:
            try:
                await asyncio.wait_for(asyncio.gather(*(one(a) for a in want[:self.PTR_MAX])), self.PTR_WAIT)
            except asyncio.TimeoutError:
                pass   # those not back yet are looked up next time
        if len(cache) > 5000:
            for k in sorted(cache, key=lambda k: cache[k][1])[:1000]:
                cache.pop(k, None)
        return {a: cache[a][0] for a in (str(x or "").strip() for x in addrs or []) if a in cache and cache[a][0]}

    def app_actions_view(self, h: Host) -> list:
        """The installs and uninstalls asked of this device: still on their way, or finished in the last day, so its
        Software list shows them rather than offering the button again (1.143)."""
        now, out, seen = time.time(), [], set()
        for a in self.actions.for_device(h.key) if getattr(self, "actions", None) else []:   # newest first
            if a["action"] not in actlib.SOFTWARE_ONLY:
                continue
            k = (a["action"], a.get("app"), a.get("code") or "", a.get("arch") or "", str(a.get("dir") or "").lower(), a.get("kind") or "", a.get("slug") or "")
            if k in seen:
                continue
            seen.add(k)
            if a["state"] in actlib.FINAL and now - float(a.get("updated") or a.get("at") or 0) > 86400:
                continue
            out.append({"action": a["action"], "app": a.get("app") or "", "code": a.get("code") or "", "arch": a.get("arch") or "",
                        "state": a["state"], "detail": a.get("detail") or "", "at": a.get("at"),
                        **({k: a.get(k) or "" for k in ("dir", "kind", "slug", "to")} if a["action"] == "wp_update" else {})})
        return out

    def same_pc(self) -> list:
        """Devices that look like one PC from their hardware (#29 stage 3), worked out at most every 30 seconds."""
        now = time.time()
        c = self.__dict__.get("_same_pc_cache")
        if c and now - c[0] < 30:
            return c[1]
        out = []
        if self.opts.get("multiboot_offer", True):
            devs = []
            for h in self.hosts.values():
                if h.removed or not h.agent_id or not h.agent_report or h.key in self.boot.hidden or multiboot.is_vm(h.agent_report):
                    continue   # (a VM never dual-boots: owner, 25 Dec, "none of the checks confuse any VMs on the same host")
                devs.append({"key": h.key, "name": h.name, "serial": multiboot.serial_of(h.agent_report),
                             "macs": multiboot.macs_of(h.agent_report), "seen": h.agent_seen, "pc": self.boot.members(h.key)})
            out = multiboot.suggestions(devs, now, AGENT_FRESH, self.boot.not_same)
        self._same_pc_cache = (now, out)
        return out

    def same_pc_view(self) -> list:
        """For the Overview's "Same PC?" panel."""
        def one(k):
            x = self.hosts[k]
            return {"key": k, "name": x.name, "os": (x.agent_report or {}).get("os") or ""}
        return [{"a": one(p["a"]), "b": one(p["b"]), "why": p["why"]} for p in self.same_pc()
                if p["a"] in self.hosts and p["b"] in self.hosts][:20]

    # -- Shared blips (1.144, owner 26 Dec): blips.py has the rules ------------------------------------------------------
    def blip_window(self) -> float:
        """How close two misses must be to count as the same moment: a check interval, and a little."""
        return float(min(max(self.interval, 30) + 30, 900))

    def shared_blip(self, h: Host, at: float, now: float) -> None:
        """It missed one check at `at` and answers again now: noted, and if others in its group missed at the same
        moment, a shared blip for each of them (neither up nor down in their uptime)."""
        self.blips.note_miss(h.key, at, now)
        w = self.blip_window()
        others = self.blips.shared_with(h.key, at, w, now)
        if not others:
            return
        names = []
        for k, t in [(h.key, at)] + others:
            x = self.hosts.get(k)
            if not x:
                continue
            names.append(x.name)
            if self.blips.mark_blip(k, t):
                self.store.set_ok(k, t, MAINT_OK)
        why = self.blip_reason([h.key] + [k for k, _t in others], at)   # the UniFi controller's account of it
        for k, _t in [(h.key, at)] + others:
            x = self.hosts.get(k)
            if x:
                rest = sorted((n for n in names if n != x.name), key=str.lower)
                x.blip_note = f"{time.strftime('%H:%M', time.localtime(at))} with {', '.join(rest)}" + (f": {why}" if why else "")
        log.info("Shared blip: %s missed a check together and answered at the retry", ", ".join(names))

    def blip_view(self, h: Host) -> dict | None:
        """For its page: who it misses checks with, and how often that's been a shared blip this week."""
        g = self.blips.group(h.key, self.blip_window())
        n, last = self.blips.count(h.key)
        if not g and not n:
            return None
        return {"with": sorted((self.hosts[k].name for k in g if k in self.hosts), key=str.lower), "week": n, "last": last,
                "note": h.blip_note, "why": self.blip_reason([h.key] + sorted(g), last) if last else ""}

    def blips_overview(self) -> list:
        """For the Overview: each group, and its shared blips this week."""
        out = []
        for g in self.blips.groups(self.blip_window()):
            keys = [k for k in g if k in self.hosts]
            if len(keys) < 2:
                continue
            counts = [self.blips.count(k) for k in keys]
            out.append({"keys": sorted(keys, key=lambda k: self.hosts[k].name.lower()),
                        "names": sorted((self.hosts[k].name for k in keys), key=str.lower),
                        "week": max(c[0] for c in counts), "last": max((c[1] or 0) for c in counts) or None,
                        "why": self.blip_reason(keys, max((c[1] or 0) for c in counts)) if any(c[1] for c in counts) else ""})
        return sorted(out, key=lambda x: -(x["last"] or 0))[:10]

    async def delete_host(self, h: Host) -> None:
        h.removed = True
        self.boot.forget(h.key)   # its PC carries on with the others (#29)
        self.deploy.forget_device(h.key)   # out of its deployment groups too (1.146)
        if self.agent_settings["hosts"].pop(h.key, None) is not None:
            self._save_agent_settings()
        self.fwbad.forget(h.key)
        self.blips.forget(h.key)
        self.hosts.pop(h.key, None)
        for c in self.hosts.values():  # devices that were behind it: no upstream device any more
            if c.parent == h.key:
                c.parent, c.unreachable, c.upstream_down, c.next_due = "", False, "", 0
        self._save_hosts()
        if h.maint_until:
            self._save_maint()
        self.store.clear(h.key)
        self.logs.clear(h.key)
        self.fw.clear(h.key)
        self.elogs.clear(h.key)
        self.agentlog.clear(h.key)
        self.metrics.clear(h.key)
        await self.dismiss(f"ping_monitor_{h.key}")
        await self.ha.delete_state(h.entity_id)
        for s in h.services + h.agent_checks:
            await self.dismiss(f"ping_monitor_{svc_key(h, s)}")
            await self.ha.delete_state(svc_entity(h, s))
        for eid in self._metric_entities(h):
            await self.ha.delete_state(eid)
        if h.agent_id and self.agents and h.agent_id in self.agents.agents:
            a = self.agents.revoke(h.agent_id)
            log.info("Revoked the agent on %s along with it", a["hostname"])
        log.info("Deleted %s (%s)", h.name, h.host)

    # -- upstream devices: a device reached through another (e.g. a router) ---------------
    PARENT_WAIT = 180  # longest a device's down alert waits to hear whether its upstream device is down too

    def ancestors(self, h: Host) -> list[Host]:
        """Its upstream device, that device's upstream device, and so on (nearest first)."""
        out, seen, key = [], {h.key}, h.parent
        while key and key not in seen and len(out) < 20:
            p = self.hosts.get(key)
            if not p:
                break
            out.append(p)
            seen.add(key)
            key = p.parent
        return out

    def children(self, h: Host) -> list[Host]:
        return [c for c in self.hosts.values() if c.parent == h.key and c is not h]

    def descendants(self, h: Host) -> list[Host]:
        """Every device behind it, however many levels down."""
        out, seen, todo = [], {h.key}, [h]
        while todo:
            for c in self.children(todo.pop()):
                if c.key not in seen:
                    seen.add(c.key)
                    out.append(c)
                    todo.append(c)
        return out

    def check_parent(self, key: str | None, parent: str) -> None:
        """Raises ValueError if `parent` can't be the upstream device of the device `key` (None: a new one)."""
        if not parent:
            return
        p = self.hosts.get(parent)
        if not p:
            raise ValueError("The upstream device doesn't exist any more")
        if key and (parent == key or any(a.key == key for a in self.ancestors(p))):
            raise ValueError(f"{p.name} is behind this device, so it can't be its upstream device too")

    def check_downstream(self, h: Host, keys: list, parent: str | None = None) -> list:
        """The devices to put behind h (its downstream list, from its Edit): known devices, not h itself, and
        none that h is behind (a loop), counting the upstream device it's being given (`parent`) in the same
        edit. Raises ValueError naming the first that can't be."""
        p = self.hosts.get(h.parent if parent is None else parent)
        anc = {a.key for a in self.ancestors(p)} | {p.key} if p else set()
        wanted = []
        for k in dict.fromkeys(str(k) for k in keys if k):
            c = self.hosts.get(k)
            if not c or c is h:
                continue
            if c.key in anc:
                raise ValueError(f"{h.name} is behind {c.name}, so {c.name} can't be behind it too")
            wanted.append(c)
        return wanted

    def set_downstream(self, h: Host, wanted: list) -> int:
        """Make h the upstream device of exactly the devices in `wanted` (from check_downstream): ticked ones
        get it, ones that had it and aren't ticked any more are cleared. Returns how many changed."""
        keep, changed = {c.key for c in wanted}, 0
        for c in self.hosts.values():
            new = h.key if c.key in keep else ("" if c.parent == h.key else c.parent)
            if new != c.parent:
                c.parent, changed = new, changed + 1
                if not new:
                    c.unreachable, c.upstream_down = False, ""
                c.next_due = 0
        if changed:
            self._save_hosts()
            log.info("%s: %d device(s) now behind it", h.name, len(keep))
        return changed

    def upstream(self, h: Host) -> tuple[Host | None, bool]:
        """The device upstream of it that's down, furthest up (the cause), with True; else the nearest
        one that has just missed a check, with False."""
        anc = self.ancestors(h)
        down = [p for p in anc if p.status == RED or ((p.maint_until or p.off_schedule) and p.reachable is False)]
        if down:
            return down[-1], True
        return next((p for p in anc if p.status == AMBER), None), False

    WINDOW_GRACE = 300  # after a maintenance window ends, how long a device has to come back before it alerts

    async def settle_window(self, h: Host, now: float) -> None:
        """A device that went down inside its maintenance window: alerted once the window (and a few minutes) is over
        if it still isn't answering."""
        if not h.mecm_hold:
            return
        if h.status != RED or h.removed:
            h.mecm_hold = 0
            return
        if now >= h.mecm_hold:
            h.mecm_hold, h.down_quiet = 0, False
            await self._alert_down(h, "after_window")

    async def settle_held(self, h: Host, now: float) -> None:
        """A device whose down alert is waiting on its upstream device: unreachable once that's down
        too (no alert of its own: the upstream device's alert lists it), or alerted as usual once that
        has answered a check since, or after PARENT_WAIT whatever happens."""
        if not h.alert_held:
            return
        reason, since = h.alert_held
        if h.status != RED or h.removed or h.maint_until or h.off_schedule:
            h.alert_held = None
            return
        blocker, sure = self.upstream(h)
        if sure:
            h.alert_held, h.unreachable, h.upstream_down, h.down_quiet = None, True, blocker.key, True
            log.info("%s: unreachable, behind %s which is down; no alert of its own", h.name, blocker.name)
            self.publish_soon(h)
            return
        p = self.hosts.get(h.parent)
        waiting = blocker is not None or (p is not None and (p.checking or (p.last_check or 0) < since))
        if waiting and now - since < self.PARENT_WAIT:
            return
        h.alert_held = None
        await self._alert_down(h, reason)

    @staticmethod
    def _build_services(host_name: str, checks) -> list[Service]:
        if isinstance(checks, str):
            checks = [c for c in re.split(r"[,\s]+", checks) if c]
        services: list[Service] = []
        for entry in checks:
            if not str(entry).strip():
                continue
            try:
                defs = parse_check(entry)
            except ValueError as err:
                log.warning("%s: skipping check: %s", host_name, err)
                continue
            for d in defs:
                if any(s.desc == d["desc"] for s in services):
                    continue  # same target already checked (e.g. dc + fileserver both SMB)
                key, n = slugify(d["label"]), 2
                while any(s.key == key for s in services):
                    key, n = f"{slugify(d['label'])}_{n}", n + 1
                services.append(Service(key=key, **d))
        return services

    def _recent_state(self, key: str) -> tuple[float, float | None, int] | None:
        recent = self.store.recent(key, 2)
        if not recent:
            return None
        fails = 0
        for _, ok, _ in recent:
            if ok:
                break
            fails += 1
        return recent[0][0], (recent[0][2] if recent[0][1] else None), fails

    def _restore(self, h: Host) -> None:
        """Pick up the last known status so a restart doesn't re-alert or show blanks."""
        st = self._recent_state(h.key)
        if not st:
            return
        h.last_check, h.latency, h.failures = st
        h.status = GREEN if h.failures == 0 else AMBER if h.failures == 1 else RED
        if h.status == GREEN:
            for s in h.services:
                sst = self._recent_state(svc_key(h, s))
                if sst:
                    s.last_check, s.latency, s.failures = sst
                    s.status = GREEN if s.failures == 0 else AMBER if s.failures == 1 else RED
            if any(s.status == RED for s in h.services):
                h.status = DEGRADED

    # -- maintenance --------------------------------------------------------
    def _load_maint(self) -> None:
        try:
            saved = json.loads(MAINT_PATH.read_text())
        except FileNotFoundError:
            return
        except Exception as err:  # noqa: BLE001
            log.warning("Could not read %s: %s", MAINT_PATH, err)
            return
        for key, m in saved.items():
            h = self.hosts.get(key)
            if h and m.get("until"):
                h.maint_until = float(m["until"])
                h.maint_seen_down = bool(m.get("seen_down"))
                h.maint_started = m.get("started")
                h.maint_hold = bool(m.get("hold"))
                h.maint_open = bool(m.get("open"))
                h.maint_by, h.maint_reason = str(m.get("by") or ""), str(m.get("reason") or "")
                h.status = MAINT
                for s in h.services:
                    s.status, s.failures = UNKNOWN, 0
                log.info("%s: maintenance restored, until %s", h.name, iso(h.maint_until))

    def _save_maint(self) -> None:
        data = {h.key: {"until": h.maint_until, "seen_down": h.maint_seen_down, "started": h.maint_started,
                        "hold": h.maint_hold, "open": h.maint_open, "by": h.maint_by, "reason": h.maint_reason}
                for h in self.hosts.values() if h.maint_until}
        try:
            MAINT_PATH.write_text(json.dumps(data))
        except Exception as err:  # noqa: BLE001
            log.warning("Could not write %s: %s", MAINT_PATH, err)

    def _load_pauses(self) -> None:
        try:
            raw = json.loads(PAUSES_PATH.read_text())
            self.pauses = {k: [p for p in v if isinstance(p, dict)][-PAUSES_KEEP:] for k, v in raw.items() if isinstance(v, list)}
        except (OSError, ValueError, AttributeError):
            self.pauses = {}

    def pause_note(self, h: Host, what: str, by: str = "", **extra) -> None:
        """One line in the device's list of pauses: paused, resumed, or how a pause ended (#26)."""
        if not hasattr(self, "pauses"):
            self._load_pauses()
        self.pauses.setdefault(h.key, []).append({"at": int(time.time()), "what": what, "by": by, **extra})
        self.pauses[h.key] = self.pauses[h.key][-PAUSES_KEEP:]
        try:
            PAUSES_PATH.write_text(json.dumps(self.pauses))
        except OSError as err:
            log.warning("Could not write %s: %s", PAUSES_PATH, err)

    def pauses_for(self, key: str) -> list:
        if not hasattr(self, "pauses"):
            self._load_pauses()
        return list(reversed(self.pauses.get(key) or []))

    def _end_pause(self, h: Host, now: float, how: str, by: str = "") -> None:
        h.maint_until = None
        h.maint_seen_down = False
        h.maint_hold = False
        h.maint_open = False
        h.maint_by = h.maint_reason = ""
        h.maint_ended = now
        self._save_maint()
        self.pause_note(h, how, by)

    OPEN_PAUSE = 10 * 365 * DAY   # "no time limit": far enough off never to end by itself

    async def start_maintenance(self, h: Host, minutes: int, hold: bool = False, by: str = "", reason: str = "",
                                open_ended: bool = False) -> None:
        """Pause a device's alerts. open_ended (#27): no time limit, through any restarts, until someone resumes it."""
        now = time.time()
        old = h.status
        h.maint_until = now + (self.OPEN_PAUSE if open_ended else minutes * 60)
        h.maint_seen_down = False
        h.maint_started = now
        h.maint_open = bool(open_ended)
        h.maint_hold = bool(hold) or h.maint_open
        h.maint_by, h.maint_reason = str(by or "")[:80], str(reason or "").strip()[:120]
        h.status = MAINT
        h.last_change = now
        h.down_since = None
        self._save_maint()
        if h.maint_open:
            self.pause_note(h, "paused", h.maint_by, open=True, hold=True, reason=h.maint_reason)
        else:
            self.pause_note(h, "paused", h.maint_by, minutes=minutes, hold=h.maint_hold, reason=h.maint_reason)
        log.info("%s: paused for maintenance %s%s%s", h.name, "with no time limit" if h.maint_open else f"for {minutes} min",
                 " (until resumed)" if h.maint_hold and not h.maint_open else "", f" by {h.maint_by}" if h.maint_by else "")
        if old == RED:
            await self.dismiss(f"ping_monitor_{h.key}")
        await self.reset_services(h)
        await self.ha.fire("ping_monitor_status_changed", self._event(h, old, MAINT))
        self.publish_soon(h)

    async def resume(self, h: Host, by: str = "") -> None:
        """Manual resume: check straight away, starting the amber/red count fresh."""
        if not h.maint_until:
            return
        h.failures = 0
        h.next_due = 0
        self._end_pause(h, time.time(), "resumed", str(by or "")[:80])
        log.info("%s: maintenance ended manually%s", h.name, f" by {by}" if by else "")

    def _event(self, h: Host, old: str, new: str) -> dict:
        return {"name": h.name, "host": h.host, "ip": h.ip, "old_status": old,
                "new_status": new, "entity_id": h.entity_id, "unreachable": h.unreachable,
                "upstream": (self.hosts[h.upstream_down].name if h.upstream_down in self.hosts else None)}

    # -- settings changed while running ------------------------------------
    def apply_options(self, changed: dict) -> list[str]:
        """Use new settings straight away. Most are read from self.opts each time they're needed;
        this updates the few that are kept elsewhere. Returns notes for the person who changed them."""
        notes = []
        old = dict(self.opts)
        self.opts.update(changed)
        now = time.time()
        if {"interval", "retry_interval"} & changed.keys():
            self.interval = int(self.opts["interval"])
            self.retry_interval = int(self.opts["retry_interval"])
            self.max_gap = max(self.interval, self.retry_interval) * 2 + 60
            # Shorter intervals start now, rather than after each device's current wait.
            moved = 0
            for i, h in enumerate(list(self.hosts.values())):
                if h.checking or not h.last_check:
                    continue
                wait = min(self.retry_interval, self.interval) if h.status == AMBER else self.interval
                due = max(h.last_check + wait, now + i * 0.2)
                if due < h.next_due:
                    h.next_due, moved = due, moved + 1
            if moved:
                notes.append(f"{moved} device(s) will be checked sooner to match the new interval")
        if "service_timeout" in changed:
            self.svc_timeout = float(self.opts.get("service_timeout") or 5)
        if "service_concurrency" in changed:   # checks already running finish under the old limit
            self.probe_sem = asyncio.Semaphore(self._probe_limit())
        if "log_level" in changed:
            logging.getLogger().setLevel(getattr(logging, str(self.opts["log_level"]).upper(), logging.INFO))
        if "history_days" in changed and int(changed["history_days"]) < int(old.get("history_days") or 0):
            self.start_cleanup(now, rollup=False)   # in the background, a batch at a time
            notes.append("older history has been removed")
        for keys, attr, loop in (({"wordpress_checks", "wordfence_api_key"}, "_wp_task", self.wp_loop),
                                 ({"action1_region", "action1_client_id", "action1_client_secret", "action1_org"}, "_a1_task", self.a1_loop),
                                 ({"vuln_third_party", "vuln_software_extra", "vuln_checks"}, "_tp_task", self.tp_loop)):
            if keys & changed.keys():
                self._tp.clear()
                task = getattr(self, attr, None)
                if task:  # fetch what the new settings need now
                    task.cancel()
                    setattr(self, attr, asyncio.create_task(loop(first_wait=1)))
                for h in list(self.hosts.values()):
                    if h.agent_id and h.agent_report:
                        asyncio.create_task(self.reevaluate(h))
        if "agent_watch_services" in changed:  # taken off the list for every server: stops alerting now
            now_on = {str(x).strip().lower() for x in self.opts.get("agent_watch_services") or []}
            gone = [str(x).strip() for x in old.get("agent_watch_services") or [] if str(x).strip() and str(x).strip().lower() not in now_on]
            if gone:
                for h in list(self.hosts.values()):
                    if h.agent_id and h.agent_report:
                        self._unwatch(h, gone)
                        asyncio.create_task(self.reevaluate(h))
                self._save_agent_settings()
        if "secret_ignore_folders" in changed:
            for h in list(self.hosts.values()):  # whether each device's password findings count
                if h.agent_id and h.agent_report:
                    asyncio.create_task(self.reevaluate(h))
        if "vuln_skip_os_programs" in changed or "agent_sfc_ignore" in changed:
            for h in list(self.hosts.values()):
                if h.agent_id and h.agent_report:
                    asyncio.create_task(self.reevaluate(h))
        if "vuln_skip_os" in changed and not ({"vuln_checks", "vuln_min_score", "vuln_linux_source"} & changed.keys()):
            for h in list(self.hosts.values()):  # only whether each one alerts changes: judge them again
                if h.agent_id and h.agent_report:
                    asyncio.create_task(self.reevaluate(h))
        if {"vuln_checks", "vuln_min_score", "vuln_linux_source"} & changed.keys():
            self._vf.clear()
            task = getattr(self, "_vulns_task", None)
            if task:  # fetch what the new settings need now, then work every device out again
                task.cancel()
                self._vulns_task = asyncio.create_task(self.vulns_loop(first_wait=1, reeval=True))
        if "software_updates" in changed and bool(changed["software_updates"]) != bool(old.get("software_updates", True)):
            task = getattr(self, "_winget_task", None)
            if task:
                task.cancel()
                self._winget_task = asyncio.create_task(self.winget_loop())
        thresholds = {"cert_warn_days", "cert_crit_days", "agent_disk_warn", "agent_disk_crit", "agent_memory_warn", "agent_memory_crit", "agent_cpu_warn", "agent_cpu_reports", "agent_patch_days",
                      "agent_laps_overdue_days", "agent_krbtgt_days", "agent_gpo_alert", "agent_priv_alert", "agent_sso_key_days", "agent_machine_key_days", "agent_bitlocker_require", "agent_sql_backup_hours",
                      "agent_exchange_queue_warn", "agent_time_warn_seconds", "agent_time_crit_seconds", "agent_failed_logons", "agent_event_watch", "agent_event_logs", "agent_security_alert_ids",
                      "agent_watch_services", "agent_ignore", "ups_runtime_warn_minutes", "ups_runtime_crit_minutes",
                      "ups_load_warn", "printer_supply_warn", "agent_secret_scan"}
        if thresholds & changed.keys():
            notes.append("new limits apply from each device's next check or agent report")
        return notes

    # -- scheduling -------------------------------------------------------
    SETTLE_SECONDS = 120   # up this long, and
    CALM_SECONDS = 60      # not held up for this long, before clean-ups and other housekeeping start

    def mark_up(self, dog=None) -> None:
        """Called once agents, the dashboard and syslog are being answered."""
        self.up_at = time.monotonic()
        self.dog = dog
        log.info("Rollcall is up; checks start now, clean-ups once it has settled (about %d s)", self.SETTLE_SECONDS)

    def settled(self) -> bool:
        """Up for SETTLE_SECONDS and answering promptly for the last CALM_SECONDS (from the watchdog)."""
        up = getattr(self, "up_at", None)
        if up is None:
            return False
        if time.monotonic() - up < self.SETTLE_SECONDS:
            return False
        dog = getattr(self, "dog", None)
        ok = dog is None or dog.calm_for() >= self.CALM_SECONDS
        if ok and not getattr(self, "_settled_said", False):
            self._settled_said = True
            log.info("Rollcall has settled; clean-ups and housekeeping start now")
        return ok

    def spread_first_checks(self, now: float) -> None:
        """Devices loaded at start are all due; spread their first checks from when monitoring starts, not all at once
        (up to a minute in all, at most 0.2 s apart)."""
        hosts = [h for h in self.hosts.values() if not h.checking]
        step = min(0.2, 60.0 / max(len(hosts), 1))
        for i, h in enumerate(sorted(hosts, key=lambda x: x.next_due)):
            h.next_due = max(h.next_due, now + i * step)

    def start_cleanup(self, now: float, rollup: bool = True) -> None:
        """Old history out, in the background, a batch at a time (one at once)."""
        if getattr(self, "_cleanup_task", None) and not self._cleanup_task.done():
            return
        self._cleanup_task = asyncio.create_task(self._cleanup(now, rollup))

    async def _cleanup(self, now: float, rollup: bool) -> None:
        before = now - int(self.opts["history_days"]) * DAY
        try:
            self.store.prune(before)
        except sqlite3.Error as e:
            log.warning("Couldn't tidy the check history: %s", e)
        for logstore in (self.logs, self.fw, self.elogs, self.agentlog):  # a batch at a time: page and agents keep a turn
            try:
                for _n in logstore.prune_steps(before):
                    await asyncio.sleep(0)
            except sqlite3.Error as e:
                log.warning("Couldn't tidy old log messages: %s", e)
        if rollup:
            await asyncio.sleep(0)
            try:
                self.metrics.rollup(now, int(self.opts.get("metrics_days") or 365))
            except sqlite3.Error as e:
                log.warning("Couldn't tidy the metrics history: %s", e)

    async def run(self) -> None:
        last_publish = last_prune = 0.0
        self.spread_first_checks(time.time())
        while True:
            try:
                last_publish, last_prune = await self._tick(last_publish, last_prune)
            except Exception:  # noqa: BLE001 - one bad pass mustn't stop monitoring
                log.exception("Monitoring loop hit an error; carrying on")
            await asyncio.sleep(1)

    async def _tick(self, last_publish: float, last_prune: float) -> tuple[float, float]:
        if True:
            now = time.time()
            for h in list(self.hosts.values()):
                if not h.checking and now >= h.next_due:
                    h.checking = True
                    task = asyncio.create_task(self.check(h))
                    self.tasks.add(task)
                    task.add_done_callback(self.tasks.discard)
            # Re-publish periodically so sensors reappear quickly after an HA restart.
            if now - last_publish >= 60:
                last_publish = now
                self.rollout_watch(now)
            if now - self._sfc_tick >= sfcqueue.EVERY:
                self._sfc_tick = now
                try:
                    await self.sfc_queue_tick(now)
                except Exception:  # noqa: BLE001
                    log.exception("System file check turns: carrying on")
                await self.email_summary_tick(now)
                if self.settled():   # the daily database check reads the whole file: only once Rollcall has settled
                    await self.db_health_tick(now)
                await self.backup_retry_tick(now)
                if not self._pub_all or self._pub_all.done():  # in the background: a slow Home Assistant mustn't hold up checks
                    self._pub_all = asyncio.create_task(self._publish_all())
            if now - last_prune >= 3600 and self.settled():   # the first clean-up only once Rollcall has settled
                last_prune = now
                self.start_cleanup(now)
            for h in list(self.hosts.values()):
                if h.alert_held and now - h.alert_held[1] >= self.PARENT_WAIT:
                    await self.settle_held(h, now)
            if self.agents:
                await self.check_stale_agents(now)
            self.store.flush()   # results from checks that finished this second, in one transaction
            self.blips.save()
            self.save_media_agent(now)
            if now - self._esc_at >= 30:
                self._esc_at = now
                await self.escalate_due(now)
        return last_publish, last_prune

    async def ha_seen(self, h: Host) -> float | None:
        """When its linked Home Assistant device(s) last reported anything: the newest last_reported of their entities."""
        if not h.ha_device:
            return None
        reg = await self.ha.registry()
        states = await self.ha.states_map()
        if reg is None or states is None:
            return h.ha_seen   # couldn't read Home Assistant: keep what we had
        best = None
        for dev in [h.ha_device] + [x["id"] for x in h.ha_more]:
            for e in reg["entities"].get(dev, []):
                st = states.get(e.get("entity_id")) or {}
                t = hadevice._ts(st.get("last_reported") or st.get("last_updated"))
                if t and st.get("state") not in ("unavailable", "unknown") and (best is None or t > best):
                    best = t
        return best

    async def check(self, h: Host) -> None:
        prev_fails, prev_since = h.failures, h.fail_since   # before this check: for shared blips (1.144)
        try:
            if h.check_by == "ha":
                # Never pinged (1.137, owner 18 Dec: a phone's address fails once it leaves the network, and Android
                # ignores ping with the screen off): up while its linked Home Assistant device (the Companion app)
                # keeps reporting; amber once it has been quiet for ha_quiet_hours, never red.
                now = time.time()
                h.ha_seen = await self.ha_seen(h)
                age = now - h.ha_seen if h.ha_seen else None
                ok, latency = age is not None and age <= h.ha_quiet_hours * 3600, None
                h.last_check, h.latency, h.via_agent = now, None, False
                h.failures = 0 if ok else 1
                if not ok and h.ha_seen and not h.fail_since:
                    h.fail_since = h.ha_seen + h.ha_quiet_hours * 3600
                reason = "ha_never" if age is None else "ha_quiet"
                lv, lv_since = None, None
                old = h.status
                pinged = ok
            elif h.check_by == "agent":
                # Up while its agent reports on time: for devices that report over the internet
                # and can't be pinged. Late (more than 2 runs) is amber; past agent_stale_minutes, down.
                now = time.time()
                age = now - h.agent_seen if h.agent_seen else None
                late, stale = 11 * 60, max(int(self.opts["agent_stale_minutes"]) * 60, 12 * 60)
                if os.environ.get("PM_AGENT_LATE"):  # for testing
                    late, stale = (int(x) for x in os.environ["PM_AGENT_LATE"].split(","))
                ok, latency, ip = age is not None and age <= late, None, await self._agent_host_ip(h)
                h.ip = ip or h.ip
                h.last_check = now
                h.latency = None
                h.failures = 0 if ok else (1 if age is None or age <= stale else 2)  # never reported: amber, not a down alert
                if not ok and h.agent_seen and not h.fail_since:
                    h.fail_since = h.agent_seen + late   # late since then
                reason = "agent_never" if age is None else "agent_late"
                # Its agent service (agentlive.py), where it has one, knows sooner: connected is up; gone without a
                # word (and no report since) is amber, then down, within minutes; a restart it announced is held.
                lv, lv_since = agentlive.verdict(self.live.get(h.agent_id or ""), now, h.agent_seen)
                if lv == "up":
                    ok, h.failures = True, 0
                elif lv in ("hold", "amber", "down"):
                    ok, h.failures = False, 2 if lv == "down" else 1
                    h.fail_since = h.fail_since if h.fail_since and h.fail_since <= (lv_since or now) else lv_since
                    if lv == "down":
                        said = ((self.live.get(h.agent_id or "") or {}).get("bye") or {}).get("reason")
                        reason = "restart_timeout" if said == "shutdown" else "agent_gone"
                h.via_agent = ok
                old = h.status
                pinged = ok
            elif h.relay:
                # Checked from its relay, on its own network: the relay looks the name up and pings it there
                r = await self.relay_probe(h, {"kind": "ping", "host": h.host, "count": int(self.opts["ping_count"])},
                                           int(self.opts["ping_count"]) * int(self.opts["ping_timeout"]) + 2)
                h.relay_down = r is None
                ok, latency = bool(r and r["ok"]), (r or {}).get("ms")
                ip = (r or {}).get("ip") or h.ip
                if ip:
                    h.ip = ip
                now = time.time()
                pinged = ok
                if pinged:
                    h.ping_seen = now
                h.via_agent = False
                lv, lv_since = (None, None)
                h.last_check = now
                h.latency = latency if ok else None
                h.failures = 0 if ok or h.relay_down else h.failures + 1
                if h.failures == 1:
                    h.fail_since = now
                old = h.status
                reason = "down"
            else:
                async with self.sem:
                    ip = await resolve(h.host)
                    if ip:
                        if ip != h.ip and self.syslog_unknown:
                            h.ip = ip
                            self.syslog_sweep()  # syslog that arrived before this name was looked up
                        h.ip = ip
                        ok, latency = await ping(
                            ip, int(self.opts["ping_count"]), int(self.opts["ping_timeout"]),
                            [s.port for s in h.services if s.port and not s.target and s.kind not in ("cert", "sip")],
                        )
                    else:
                        ok, latency = False, None
                h.via_addr = ""
                if not ok and h.any_addr:
                    # Up while any of its addresses answers (#23): a laptop or phone on the network, or on the VPN
                    for alt in [x for x in h.services if x.kind == "ping" and x.target]:
                        aip = await resolve(alt.target)
                        if not aip:
                            continue
                        async with self.sem:
                            aok, alat = await ping(aip, int(self.opts["ping_count"]), int(self.opts["ping_timeout"]), [])
                        if aok:
                            ok, latency, h.via_addr = True, alat, f"{alt.label} ({aip})" if alt.label and alt.label != alt.target else aip
                            alt.resolved = aip
                            break
                now = time.time()
                pinged = ok
                if pinged:
                    h.ping_seen = now
                # Automatic: a device whose agent reported in the last 10 minutes is up even if it
                # doesn't answer ping (e.g. a laptop reporting over the internet, or ICMP blocked).
                h.via_agent = bool(not ok and h.check_by == "auto" and h.agent_id and h.agent_seen
                                   and now - h.agent_seen <= AGENT_FRESH)
                lv, lv_since = agentlive.verdict(self.live.get(h.agent_id or ""), now, h.agent_seen) if h.agent_id else (None, None)
                if not ok and h.check_by == "auto" and h.agent_id:
                    # Its agent service: connected means it's there (as a fresh report does); gone without a word,
                    # with no report since, means the last report no longer counts
                    if lv == "up":
                        h.via_agent = True
                    elif lv in ("amber", "down", "hold"):
                        h.via_agent = False
                if h.via_agent:
                    ok = True
                h.last_check = now
                h.latency = latency if ok and not h.via_agent else None
                h.failures = 0 if ok else h.failures + 1
                if h.failures == 1:
                    h.fail_since = now
                old = h.status
                reason = "unresolved" if ip is None else ("down_agent" if h.check_by == "auto" and h.agent_id else "down")
                if not ok and lv == "down" and ((self.live.get(h.agent_id or "") or {}).get("bye") or {}).get("reason") == "shutdown":
                    reason = "restart_timeout"
                elif not ok and reason == "down_agent" and lv in ("amber", "down") and h.agent_seen and now - h.agent_seen <= AGENT_FRESH:
                    reason = "down_gone"  # a recent report, but its agent service has gone since

            on, since, _next = schedule_state(h.schedule, now)
            if h.expect_off:
                # Only switched on now and then: being off is normal, and it's "on" while it answers.
                on = bool(ok)
                # Already up before an add-on restart (its status was restored): no fresh start-up allowance
                since = (h.sched_started or (now - 86400 if h.status in (GREEN, DEGRADED) else now)) if ok else None
            boot = self.boot_running(h, ok, now)
            h.boot_running = boot
            if boot is not None:
                # One PC, several operating systems (#29): the running one is monitored as if just switched on; the
                # others aren't running, which is normal (never an alert). With none running, the main entry is the
                # PC (its own schedule decides), and the others stay quiet.
                if boot == h.key:
                    on, since = True, (h.sched_started or now)
                elif boot or self.boot.main_of(h.key) != h.key:
                    on, since = False, None
            grace = (h.schedule or {}).get("grace", 15) * 60
            h.reachable = bool(ok)
            was_off = h.off_schedule
            h.off_schedule = not on
            if on and since and (was_off or h.sched_started is None):
                h.sched_started = since
            if not on:
                h.sched_started = None
            in_grace = bool(on and since and now < since + grace and h.status in (MAINT, UNKNOWN) and not h.maint_until)

            held = False   # its first miss, not shown amber (1.144)
            if h.maint_until:
                # Paused: keep pinging, but don't alert. End the pause once it has
                # gone away and come back, or when the window runs out.
                alive = ok
                if (h.check_by == "auto" and h.via_agent and h.ping_seen
                        and h.ping_seen >= (h.maint_started or now) - 900):
                    # It normally answers ping, so a missed ping means it's restarting, even though
                    # its agent reported a few minutes ago; and it's back when ping answers again.
                    alive = pinged
                if not alive and not h.maint_seen_down:
                    h.maint_seen_down = True
                    self._save_maint()
                    log.info("%s: stopped answering during maintenance", h.name)
                if alive and h.maint_seen_down and not h.maint_hold:   # held: stays paused through more restarts
                    new, reason = GREEN, "maint_back"
                elif now >= h.maint_until:
                    new = GREEN if ok else RED
                    reason = "maint_quiet" if ok else "maint_timeout"
                else:
                    new = MAINT
                if new != MAINT:
                    self._end_pause(h, now, {"maint_back": "back up", "maint_quiet": "time limit",
                                             "maint_timeout": "time limit, still down"}[reason])
                    log.info("%s: maintenance ended (%s)", h.name, reason)
            elif not on:
                # Outside its schedule: keep an eye on it, but it isn't expected to be up.
                new = MAINT
            elif in_grace and not ok:
                # Its window has just started: give it time to start up before alerting.
                new = MAINT
            else:
                if was_off or (h.status == MAINT and since):
                    h.failures = 0 if ok else 2  # past its start-up allowance: alert straight away
                    reason = "down" if ok else "sched_timeout"
                if not ok and h.failures == 1:
                    # Its first miss isn't shown amber (1.144) when it's set to ignore one, or it keeps missing checks
                    # together with others (a shared blip is likely): it's re-checked, and amber only if still missing
                    h.miss_held = h.status in (GREEN, DEGRADED) and h.check_by in ("auto", "ping") and bool(
                        h.ignore_one or self.blips.group(h.key, self.blip_window()))
                fails = h.failures - (1 if h.miss_held and not ok else 0)
                held = not ok and fails == 0
                new = GREEN if ok else h.status if held else AMBER if fails == 1 else RED
                if h.check_by == "ha" and new == RED:
                    new = AMBER   # a phone gone quiet is never "down" (1.137)
            h.live_hold = None
            if not ok and new in (AMBER, RED) and lv == "hold":
                # Its agent service said Windows was shutting down or restarting: amber ("Restarting"), not down,
                # until RESTART_HOLD after it said so. Not back by then, it's down as usual.
                rec = self.live.get(h.agent_id or "") or {}
                h.live_hold = float((rec.get("bye") or {}).get("at") or now) + agentlive.RESTART_HOLD
                if new == RED and h.status != RED:
                    new = AMBER
            if ok:
                h.fail_since, h.backup_note = None, ""
            elif new in (AMBER, RED) and h.status != RED:
                # Stopped answering while it's being backed up (its snapshot freezes it for a moment): amber,
                # re-checking, for up to BACKUP_HOLD; still not answering after that, it's down as usual.
                why = self.backup_label(h, h.fail_since or now, now)
                if not why:   # or during an Action1 automation that may restart it (1.121)
                    a1 = self.a1_restart_label(h, h.fail_since or now)
                    why = f"Action1: {a1}" if a1 else None
                h.backup_note = why or ""
                if why and new == RED and now - (h.fail_since or now) < BACKUP_HOLD:
                    new = AMBER

            if h.relay and h.relay_down:
                new = UNKNOWN   # its relay isn't connected: not checked just now; no alert, and not counted as down
            # A miss not shown (ignore one): neither up nor down; in a shared-blip group it counts as down unless the
            # retry finds it shared (then changed to neither, see shared_blip)
            self.store.add(h.key, now, MAINT_OK if new in (MAINT, UNKNOWN) or (held and h.ignore_one) else ok, latency)
            if not ok and not held and h.miss_held and h.failures == 2 and h.ignore_one and prev_since:
                self.store.set_ok(h.key, prev_since, 0)   # still missing at the retry: the first miss counts after all
            if ok and prev_fails == 1 and prev_since and new not in (MAINT, UNKNOWN):
                self.shared_blip(h, prev_since, now)
            if ok or not held:
                h.miss_held = held

            # Services are only checked while the box itself is answering pings.
            # If it's down or paused, their state is cleared so they start fresh.
            if new == GREEN and not held:
                if h.services:
                    await self.check_services(h, now)
                if any(s.status == RED for s in h.services + h.agent_checks):
                    new = DEGRADED
            elif new in (RED, MAINT):
                await self.reset_services(h)

            if h.removed:
                return
            was_unreachable = h.unreachable
            blocker, sure = self.upstream(h) if new in (AMBER, RED) and h.parent else (None, False)
            h.unreachable, h.upstream_down = bool(sure), blocker.key if sure else ""
            if h.unreachable and new == RED:
                h.alert_held = None
            h.status = new
            prev_end, starting = h.startup_end, startup_until(h, now)
            retry = (new == AMBER or held or (new == MAINT and not h.off_schedule)
                     or any(s.status == AMBER for s in h.services)
                     or (starting and any(s.status == MAINT for s in h.services)))
            h.next_due = now + (min(self.retry_interval, self.interval) if retry else self.interval)
            if starting and any(s.status == MAINT for s in h.services + h.agent_checks):
                h.next_due = min(h.next_due, starting + 1)  # check again as soon as its allowance ends
            h.startup_end = starting
            if prev_end and not starting and any(s.status == MAINT for s in h.agent_checks):
                await self.reevaluate(h)  # allowance over: anything the agent still finds wrong alerts now
            if h.maint_until and not h.maint_seen_down and not h.maint_hold:
                h.next_due = min(h.next_due, now + 5)  # paused until it's back: check often, so a quick restart isn't missed
            if h.live_hold:
                h.next_due = min(h.next_due, h.live_hold + 1)  # restarting, as its agent service said: down once the hold ends
            elif lv == "amber" and lv_since:
                h.next_due = min(h.next_due, lv_since + agentlive.LOST_DOWN + 1)  # gone without a word: down on time
            nxt = schedule_state(h.schedule, now)[2] if h.schedule else None
            if nxt and now < nxt < h.next_due:
                h.next_due = nxt + 1  # check as soon as its window opens or closes
            if new != old:
                h.last_change = now
                log.info("%s (%s): %s -> %s%s", h.name, h.ip or h.host, old, new,
                         f" (unreachable: {blocker.name} is down)" if h.unreachable else "")
                await self.on_change(h, old, new, reason)
            else:
                log.debug("%s (%s): %s, %s ms", h.name, h.ip or h.host, new, latency)
                if new == RED and was_unreachable and not h.unreachable and not h.alert_held:
                    # Its upstream device is back, but it isn't: now it gets its own down alert
                    # (or, if that device has only just missed a check again, after its next one).
                    if blocker:
                        h.alert_held = (reason, now)
                    else:
                        await self._alert_down(h, reason)
            await self.publish(h)
            if h.mecm_hold:
                await self.settle_window(h, now)
            if old == RED and new in (GREEN, DEGRADED):
                for d in self.descendants(h):  # back up: see straight away which devices behind it are too
                    if d.unreachable and not d.checking:
                        d.next_due = min(d.next_due, now + 1)
            for c in self.children(h):
                if c.alert_held:
                    await self.settle_held(c, now)
        except Exception:  # noqa: BLE001
            log.exception("Check failed for %s", h.name)
            h.next_due = time.time() + self.interval
        finally:
            h.checking = False
            self.store.flush()   # this device's results (and its services'), in one transaction

    def _probe_limit(self) -> int:
        try:
            return max(8, min(512, int(self.opts.get("service_concurrency") or 64)))
        except (TypeError, ValueError):
            return 64

    async def check_services(self, h: Host, now: float) -> None:
        via_ip = None
        if h.any_addr and h.via_addr:
            alt = next((x for x in h.services if x.kind == "ping" and x.target and x.resolved and x.resolved in h.via_addr), None)
            via_ip = alt.resolved if alt else None

        async def run_one(s: Service):
            if h.any_addr and s.target and s.kind in ("ping", "tcp"):
                # Either/or addresses (#23): one that isn't answering just isn't the one in use now
                if s.kind == "ping" and via_ip and s.resolved == via_ip:
                    return True, h.latency, f"{via_ip} replied (in use now)"
                ip = await resolve(s.target)
                if ip:
                    s.resolved = ip
                    if s.kind == "ping":
                        ok, ms = await ping(ip, int(self.opts["ping_count"]), int(self.opts["ping_timeout"]), [])
                    else:
                        ok, ms, _d = (await tcp_check(ip, s.port, self.svc_timeout))[:3]
                    if ok:
                        return True, ms, f"{ip} replied" + (" (in use now)" if ip == via_ip else "")
                return False, None, f"not answering on {s.target} (fine: it's up on {'its main address' if not h.via_addr else h.via_addr})", "info"
            if via_ip and not s.target and s.kind in ("tcp", "http", "https"):
                # The main address isn't answering, but another is: its checks go there
                if s.kind == "tcp":
                    return await tcp_check(via_ip, s.port, self.svc_timeout)
                ok, ms, detail, scheme = await http_check(s.url.replace("{host}", via_ip), self.svc_timeout, s.fallback, s.scheme_pref)
                return ok, ms, detail
            if s.kind in ("syslog", "reading"):   # worked out from what's already here: nothing to wait for
                return await probe(s)
            async with self.probe_sem:
                self.probes_now += 1
                self.probes_peak = max(self.probes_peak, self.probes_now)
                try:
                    return await probe(s)
                finally:
                    self.probes_now -= 1

        async def probe(s: Service):
            if s.kind == "ha":
                return await self.ha_check(s)
            if s.kind == "snmp":
                return await self.snmp_check(h, now)
            if s.kind == "syslog":
                return self.syslog_state(h, now)
            if s.kind == "hadev":
                return await self.hadev_check(h, now)
            if s.kind == "ilo":
                return await self.ilo_check(h, now)
            if s.kind == "jellyfin":
                return await self.jellyfin_check(h)
            if s.kind == "media":
                return await self.media_check(h, s.desc.split()[-1])
            if s.kind == "vmware":
                return await self.vmware_check(h, s, now)
            if s.kind == "opnsense":
                return await self.opnsense_check(h, now)
            if s.kind == "plex":
                return await self.plex_check(h)
            if s.kind == "starlink":
                return await self.starlink_check(h)
            if s.kind == "unifi":
                return await self.unifi_check(h)
            if s.kind == "firetv":
                return await self.firetv_check(h, s)
            if h.relay and s.kind in ("tcp", "http", "https", "ping"):
                # Checked from its relay, on its own network
                if s.kind == "tcp":
                    msg = {"kind": "tcp", "host": s.target or h.host, "port": s.port}
                elif s.kind == "ping":
                    msg = {"kind": "ping", "host": s.target or h.host, "count": int(self.opts["ping_count"])}
                else:
                    msg = {"kind": "http", "url": s.url.replace("{host}", h.host)}
                r = await self.relay_probe(h, msg, self.svc_timeout)
                if r is None:
                    return False, None, "its relay isn't connected just now", "warn"
                return r["ok"], r.get("ms"), r.get("detail") or ("answered" if r["ok"] else "no answer")
            if s.kind == "reading":  # from the source's latest reading: nothing extra is asked of the device
                src, _, rid = (s.entity or "").partition(".")
                ok, txt = readlib.judge(readlib.lookup(h, src, rid), s.op, s.value)
                return ok, None, txt
            async with self.sem:
                if s.kind == "cert":
                    ip = await resolve(s.target) if s.target else (h.ip or (h.host if h.relay else None))
                    if not ip:
                        return False, None, f"can't resolve {s.target}"
                    s.resolved = ip if s.target else None
                    rel = None
                    if h.relay and not s.target:   # from its relay, on its own network (1.121)
                        tls, tcp = self.relayed_tls(h)
                        rel = certcheck.Relayed(tls, tcp, s.port)
                    certcheck.SEEN.pop((ip, s.port), None)
                    res = await certcheck.check(ip, s.port, s.target or h.host, int(self.opts["cert_warn_days"]),
                                                int(self.opts["cert_crit_days"]), self.svc_timeout,
                                                weak_tls=bool(self.opts.get("cert_weak_tls", True)), relay=rel,
                                                weak_ok=h.weak_tls_ok, fresh_after=getattr(h, "check_asked", 0))
                    seen = certcheck.SEEN.get((ip, s.port))
                    if seen:
                        s.cert_until, s.cert_name = seen[0], str(seen[1] or "")[:120]
                    return res
                if s.kind == "sip":
                    ip = await resolve(s.target) if s.target else h.ip
                    if not ip:
                        return False, None, f"can't resolve {s.target}"
                    s.resolved = ip if s.target else None
                    return await sipcheck.check(ip, s.port, self.svc_timeout)
                if s.target:
                    ip = await resolve(s.target)
                    if not ip:
                        return False, None, f"can't resolve {s.target}"
                    s.resolved = ip
                    if s.kind == "ping":
                        ok, ms = await ping(ip, int(self.opts["ping_count"]), int(self.opts["ping_timeout"]), [])
                        return ok, ms, (f"{ip} replied" if ok else f"no reply from {ip}")
                    return await tcp_check(ip, s.port, self.svc_timeout)
                if s.kind == "tcp":
                    return await tcp_check(h.ip, s.port, self.svc_timeout)
                ok, ms, detail, scheme = await http_check(
                    s.url.replace("{host}", h.host), self.svc_timeout, s.fallback, s.scheme_pref)
                if ok:
                    s.scheme_pref = scheme
                return ok, ms, detail

        # Readings come from the other checks' answers, so they go once those are in (this round's values, not last's)
        first = await asyncio.gather(*(run_one(s) for s in h.services if s.kind != "reading"), return_exceptions=True)
        later = await asyncio.gather(*(run_one(s) for s in h.services if s.kind == "reading"), return_exceptions=True)
        it1, it2 = iter(first), iter(later)
        results = [next(it2) if s.kind == "reading" else next(it1) for s in h.services]
        starting = startup_until(h, now)
        for s, res in zip(h.services, results):
            if isinstance(res, Exception):
                log.warning("%s %s: check error: %s", h.name, s.label, res)
                ok, lat, detail = False, None, type(res).__name__
            else:
                ok, lat, detail = res[:3]
            level = res[3] if not isinstance(res, Exception) and len(res) > 3 else None
            if level == "info":   # either/or addresses (#23): not answering, but not a problem; shown greyed
                s.last_check, s.latency, s.detail, s.failures = now, None, detail, 0
                if s.status != MAINT:
                    s.status, s.last_change = MAINT, now
                continue
            warn = level == "warn"
            s.last_check = now
            s.latency = lat if ok else None
            s.detail = detail
            s.failures = 0 if ok or warn else s.failures + 1
            new = GREEN if ok else AMBER if warn or (s.failures == 1 and level != "now") else RED
            ok = ok or warn  # a warning isn't counted as downtime
            if not ok and starting and s.status != RED:
                # Just switched on (or its window just opened): give it time to start before alerting.
                # Once the allowance is over, the next failed check alerts straight away.
                # Already red (alerted before): stays red, so it isn't alerted a second time.
                new, s.failures = MAINT, 1
                s.detail = f"starting up: {detail}"
            self.store.add(svc_key(h, s), now, MAINT_OK if new == MAINT else ok, s.latency)
            turned_red = new == RED and s.status != RED
            if new != s.status:
                old, s.status, s.last_change = s.status, new, now
                log.info("%s %s (%s): %s -> %s [%s]", h.name, s.label, s.desc, old, new, detail)
                await self.on_service_change(h, s, old, new)
            elif s.kind == "snmp" and new == RED and h.vpn_polled:
                await self._vpn_more_down(h, s)
            if s.kind == "snmp":
                down = {i["what"] for i in h.snmp_items if i["level"] == "crit" and not i.get("acked") and not i.get("ignored") and i["what"].startswith(("VPN ", "RED "))}
                if new == RED and not turned_red and h.vpn_polled and self.opts.get("notify_recovery"):
                    for what in sorted(h.vpn_alerted - down):  # back up while another is still down
                        await self.notify(f"🟢 {h.name}: {what} back up", f"{h.name}: {what} is up again.",
                                          f"ping_monitor_{svc_key(h, s)}__{re.sub(r'[^a-z0-9]+', '_', what.lower())}", cat="network")
                # Down when it went red: covered by that alert. Back up: alerts again if it drops again.
                # First poll since the add-on started, already red: those were alerted before the restart.
                h.vpn_alerted = set() if new != RED else down if turned_red or not h.vpn_polled else h.vpn_alerted & down
                h.vpn_down_prev, h.vpn_polled = down, True

    @staticmethod
    def _snmp_per(prev: dict | None) -> int:
        """Rows per request: what worked last time, doubled after a poll without timeouts, up to the
        most this device has coped with (so a device that dropped large requests isn't pushed again)."""
        if not prev:
            return 25
        per = int(prev.get("per") or 25)
        if not prev.get("timeouts"):
            per *= 2
        return max(1, min(per, int(prev.get("per_cap") or 25), 25))

    async def hadev_check(self, h: Host, now: float) -> tuple:
        """The linked Home Assistant device: its entities, with problems picked out (see hadevice.py)."""
        if not h.ha_device:
            return False, None, "no Home Assistant device linked (Edit to link one)", "warn"
        reg = await self.ha.registry()
        states = await self.ha.states_map()
        if reg is None or states is None:
            return False, None, "couldn't read Home Assistant", "warn"
        dev = reg["devices"].get(h.ha_device)
        if not dev:
            h.ha_data = None
            return False, None, f"the linked device ({h.ha_device_name or h.ha_device}) is no longer in Home Assistant", "warn"
        parts, missing = [(dev, reg["entities"].get(h.ha_device, []))], []
        for x in h.ha_more:
            more = reg["devices"].get(x["id"])
            if more:
                parts.append((more, reg["entities"].get(x["id"], [])))
            else:
                missing.append(x.get("name") or x["id"])
        d = hadevice.read_many(parts, states, missing)
        if any(t.get("label") == "Security patch" for t in d["tiles"]):
            # A phone: is its patch the newest for its model? (firmware.py, 1.144)
            dv = d["devices"][0]["device"]
            try:   # what's known now; it's looked up in the background, never holding this check up
                newest, err = self.patches.peek(dv.get("manufacturer") or "", dv.get("model") or "", h.fw_region)
            except Exception as e:  # noqa: BLE001 - never stop the device's own check
                newest, err = None, str(e)[:120]
            phone.updates(d, newest, err)
            d["newest"] = newest
        d["read"] = now
        h.ha_data = d
        h.ha_device_name = d["devices"][0]["device"]["name"] or h.ha_device_name
        for x, part in zip([y for y in h.ha_more if reg["devices"].get(y["id"])], d["devices"][1:]):
            x["name"] = part["device"]["name"] or x.get("name") or ""
        worst = "crit" if any(i["level"] == "crit" for i in d["items"]) else "warn" if any(i["level"] == "warn" for i in d["items"]) else "ok"
        if worst == "ok":
            return True, None, d["summary"]
        detail = "; ".join(f"{i['what']}: {i['detail']}" if i["detail"] else i["what"] for i in d["items"] if i["level"] == worst)
        return (False, None, detail[:240]) + (("warn",) if worst == "warn" else ())

    # -- one set of network alerts for a device with both an agent and SNMP (1.133, owner 13 Dec) ---------------
    @staticmethod
    def _mac(v) -> str:
        t = re.sub(r"[^0-9a-f]", "", str(v or "").lower())
        return t if len(t) == 12 and t != "0" * 12 else ""

    def port_links(self, h: Host) -> dict[int, str]:
        """SNMP port (ifIndex) -> the agent's adapter (nic_key) for the same network card: by MAC address first,
        then by name, then by the port's description against the adapter's name or description. Each once."""
        ports = (h.snmp_data or {}).get("ports") or []
        ads = (((h.agent_report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or []
        if not ports or not ads:
            return {}
        out, used = {}, set()
        def take(match):
            for p in ports:
                if p.get("index") in out or p.get("red"):
                    continue
                for a in ads:
                    k = agentlib.nic_key(a.get("name"))
                    if k not in used and match(p, a):
                        out[p["index"]], _ = k, used.add(k)
                        break
        take(lambda p, a: self._mac(p.get("mac")) and self._mac(p.get("mac")) == self._mac(a.get("mac")))
        take(lambda p, a: agentlib.nic_key(p.get("name")) == agentlib.nic_key(a.get("name")))
        low = lambda v: str(v or "").strip().lower()  # noqa: E731
        take(lambda p, a: bool(low(p.get("alias"))) and low(p.get("alias")) in (low(a.get("name")), low(a.get("desc"))))
        return out

    def agent_fresh(self, h: Host) -> bool:
        """Its agent has reported lately, so its adapters are the ones to alert on."""
        last = float(getattr(h, "agent_received", 0) or 0) or float(((self.agents.agents.get(h.agent_id or "") or {}) if getattr(self, "agents", None) else {}).get("last_report") or 0)
        return bool(h.agent_report) and time.time() - last < max(float(self.opts.get("agent_stale_minutes", 15)), 12) * 60

    def snmp_port_watch(self, h: Host) -> set:
        """The ports SNMP alerts on: ticked ones, less those that are one of the agent's adapters while the agent is
        reporting (the adapter alerts instead); while it isn't, also the ports of adapters ticked there."""
        watch, links = set(h.snmp_watch), self.port_links(h)
        if not links:
            return watch
        if self.agent_fresh(h):
            return watch - set(links)
        nw = (self.agent_settings["hosts"].get(h.key) or {}).get("nic_watch") or {}
        return watch | {i for i, k in links.items() if k in nw}

    def nic_watch_merged(self, h: Host) -> dict:
        """The adapters the agent's check alerts on: ticked ones, and those whose SNMP port was ticked."""
        nw = dict((self.agent_settings["hosts"].get(h.key) or {}).get("nic_watch") or {})
        ads = {agentlib.nic_key(a.get("name")): a for a in (((h.agent_report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or []}
        for i, k in self.port_links(h).items():
            if i in h.snmp_watch and k not in nw:
                nw[k] = {"name": (ads.get(k) or {}).get("name") or k}
        return nw

    def snmp_eval(self, h: Host, d: dict, prev: dict | None, watch: set | None = None, prune: bool = False) -> tuple:
        """snmplib.evaluate, then the problems someone acknowledged: marked acked and left out of the
        worst level while they're there and no worse (its figures may change, e.g. a UPS's runtime). If
        one gets worse (amber to red, e.g. non-critical to critical) it shows again. prune (after a real
        poll): forget acknowledgements of problems that have cleared, so they alert if they come back."""
        worst, items = snmplib.evaluate(d, self.snmp_port_watch(h) if watch is None else watch, prev, self.ups_limits(h),
                                        h.snmp_restart_ack, vpn_ignore=set(h.snmp_vpn_ignore))
        if d.get("dell") and h.key in self.mgmt_pairs().values():
            # Paired with its server: the server's own state says it's off (and alerts, unless it's meant to be)
            items = [i for i in items if not (i["what"] == "Server" and i["detail"] == "powered off")]
        acks = h.snmp_acks or {}
        ignore = {x.lower() for x in h.snmp_ignore}
        for i in items:
            if i["what"] != "SNMP" and i["what"].lower() in ignore:
                i["ignored"] = True  # never alerts here, e.g. a server that's often meant to be off
            elif i.get("ack") != "restart" and (acks.get(i["what"]) == i["level"] or acks.get(i["what"]) == "crit"):
                i["acked"] = True
        if prune:
            # Forgotten only once the problem's been gone for ACK_GONE readings in a row, not after one: a reading
            # that came back incomplete (a slow first one after a restart) made acknowledged problems alert again
            # (owner, 23 Dec)
            seen = {i["what"] for i in items}
            gone = h.__dict__.setdefault("_snmp_ack_gone", {})
            for w in list(gone):
                if w in seen or w not in acks:
                    gone.pop(w)
            for w in acks:
                if w not in seen:
                    gone[w] = gone.get(w, 0) + 1
            keep = {i["what"]: acks[i["what"]] for i in items if i.get("acked")}
            keep.update({w: lvl for w, lvl in acks.items() if w not in seen and gone.get(w, 0) < self.ACK_GONE})
            if keep != acks:
                h.snmp_acks = keep
                self._save_hosts()
        live = [i for i in items if not i.get("acked") and not i.get("ignored")]
        worst = "crit" if any(i["level"] == "crit" for i in live) else "warn" if live else "ok"
        return worst, items

    ACK_GONE = 3

    def ups_limits(self, h: "Host | None" = None) -> dict:
        """The add-on's UPS and printer limits, with this device's own UPS limits on top. A device whose logs also give
        its free memory (Cisco SPA ATAs) has one memory limit for both: the free-memory reading's amber, as % used."""
        out = {**self.ups_defaults(), **((h.ups_limits or {}) if h else {})}
        linked = self.mem_link(h) if h else None
        if linked and linked.get("pct") is not None:
            out["mem_warn"] = linked["pct"]
        return out

    # One memory limit for SNMP and the logs (owner, 23 Dec): the logs' reading is MB free, SNMP's % used. Its total
    # (from the logs) converts one into the other; whichever was set last is kept in the reading ("memfree").
    def mem_link(self, h: Host) -> dict | None:
        """{"total": MB, "warn_mb": MB or None, "pct": % used or None} when the device's logs give its memory."""
        now = time.time()
        cached = h.__dict__.get("_mem_total")
        if cached and now - cached[0] < 3600:
            total = cached[1]
        else:
            try:
                total = syslogreadings.mem_total_mb(self.logs, h.key, now)
            except Exception:  # noqa: BLE001
                total = None
            h.__dict__["_mem_total"] = (now, total)
        if not total:
            return None
        warn = (h.readings_cfg.get("memfree") or {}).get("warn")
        pct = round(max(0.0, min(100.0, 100 * (1 - float(warn) / total))), 1) if isinstance(warn, (int, float)) and warn > 0 else None
        return {"total": total, "warn_mb": warn, "pct": pct}

    def mem_link_from_pct(self, h: Host, pct) -> bool:
        """SNMP's memory limit set (% used): the logs' reading gets the same, in MB free. True when linked."""
        link = self.mem_link(h)
        if not link:
            return False
        cfg = dict(h.readings_cfg.get("memfree") or {})
        if pct in (None, ""):
            cfg.pop("warn", None)
        else:
            mb = round(link["total"] * (1 - float(pct) / 100), 1)
            if float(pct) == 0 or mb <= 0:
                cfg.pop("warn", None)
            else:
                cfg["warn"] = int(mb) if float(mb).is_integer() else mb
            if isinstance(cfg.get("crit"), (int, float)) and cfg.get("warn") is not None and cfg["crit"] > cfg["warn"]:
                cfg.pop("crit")     # red can't be above amber (free memory goes red below its level)
        if cfg:
            h.readings_cfg["memfree"] = cfg
        else:
            h.readings_cfg.pop("memfree", None)
        return True

    def ups_defaults(self) -> dict:
        o = self.opts
        return {"runtime_warn": int(o.get("ups_runtime_warn_minutes", 15)), "runtime_crit": int(o.get("ups_runtime_crit_minutes", 5)),
                "load_warn": int(o.get("ups_load_warn", 80)), "supply_warn": int(o.get("printer_supply_warn", 10)),
                "mem_warn": 90, "cpu_warn": 90}

    async def snmp_check(self, h: Host, now: float) -> tuple:
        """Poll the device over SNMP. Warnings (e.g. PoE near its budget) stay amber;
        problems (a watched port down, a failed disk) go red if they're still there next time."""
        prev = h.snmp_data
        try:
            v3 = None
            if h.snmp_version == "3":
                c = h.snmp_v3
                v3 = snmplib.V3(c.get("user", ""), c.get("auth"), c.get("auth_pass", ""), c.get("priv"), c.get("priv_pass", ""))
            d = await snmplib.poll(h.ip or h.host, h.snmp_community or "public", timeout=max(1.0, min(self.svc_timeout, 3.0)),
                                  v3=v3, version=1 if h.snmp_version == "1" else 2,
                                  per=self._snmp_per(prev),
                                  discovery=None if h.snmp_rediscover else (prev or {}).get("discovery"),
                                  ask_hr=(prev or {}).get("hr") is not False,  # stop asking a device that didn't answer
                                  prev=prev,
                                  port=int(os.environ.get("PM_SNMP_PORT", "161")),  # port: for testing
                                  relay=self._snmp_relay(h) if h.relay else None)
        except (snmplib.SnmpError, OSError) as err:
            h.snmp_items = [{"level": "crit", "what": "SNMP", "detail": str(err)}]
            return False, None, str(err)
        # Remember the most rows per request this device copes with, so it isn't pushed past it again.
        if d.get("timeouts"):
            d["per_cap"], d["per_cap_at"] = d["per"], now
        elif prev and prev.get("per_cap") and now - (prev.get("per_cap_at") or 0) < 6 * 3600:
            d["per_cap"], d["per_cap_at"] = prev["per_cap"], prev.get("per_cap_at")  # retried after 6 hours
        snmplib.red_activity(d, prev)
        h.snmp_data, h.snmp_polled = d, now
        hw = (d.get("dell") or {}).get("hw")
        if hw and hw is not ((prev or {}).get("dell") or {}).get("hw") and now - (hw.get("read") or 0) < 120:
            # A fresh iDRAC reading: its power draw and temperatures, for graphs
            vals = {f"temp|{t['label']}": float(t["reading"]) for t in (hw.get("temps") or [])[:12] if t.get("reading") is not None and t.get("label")}
            if isinstance(hw.get("watts"), (int, float)):
                vals["power"] = float(hw["watts"])
            try:
                self.metrics.record(h.key, now, vals)
            except sqlite3.Error as e:
                log.warning("%s: couldn't record its iDRAC readings: %s", h.name, e)
        # CPU and memory (HOST-RESOURCES-MIB, or Cisco's and Juniper's own MIBs): for the device page's small graphs,
        # kept at most every 5 minutes, as an agent's are
        load = {k: float(d[f"{k}_pct"]) for k in ("cpu", "mem") if isinstance(d.get(f"{k}_pct"), (int, float))}
        sfh = (d.get("sophos") or {}).get("health") or {}
        load.update({f"temp|{lab}": float(sfh[k]) for k, lab in (("cpu_c", "CPU"), ("npu_c", "NPU")) if isinstance(sfh.get(k), (int, float))})
        last = (prev or {}).get("load_at") or 0
        if load and now - last >= 290:
            try:
                self.metrics.record(h.key, now, load)
                d["load_at"] = now
            except sqlite3.Error as e:
                log.warning("%s: couldn't record its CPU and memory: %s", h.name, e)
        elif load:
            d["load_at"] = last
        h.snmp_rediscover = False
        worst, items = self.snmp_eval(h, d, prev, prune=True)
        h.snmp_items = items
        if worst == "ok":
            bits = []
            if d.get("ports"):
                bits.append(f"{sum(1 for p in d['ports'] if p['up'])} of {len(d['ports'])} ports up")
            if d.get("poe") and d["poe"].get("used_w") is not None:
                bits.append(f"PoE {d['poe']['used_w']}/{d['poe']['power_w']} W")
            if d.get("nas"):
                bits.append(f"{len(d['nas'].get('disks') or [])} disks OK")
            dhw = (d.get("dell") or {}).get("hw")
            if dhw:  # e.g. "320 W, 4 drives OK, 12 fans, 2 power supplies, 21°C inlet"
                bits.append(", ".join(x for x in (f"{dhw['watts']} W" if dhw.get("watts") is not None else "", ilolib.summary(dhw)) if x and x != "answering"))
            vpn = [v for v in ((d.get("vpn") or {}).get("tunnels") or []) if v.get("active")]
            if vpn:
                bits.append(f"{sum(1 for v in vpn if v.get('up'))} of {len(vpn)} VPNs up")
            u = d.get("ups")
            if u and not u.get("error"):
                bits.append(", ".join(x for x in (
                    f"UPS {u['output']}" if u.get("output") else "UPS",
                    f"battery {u['charge_pct']}%" if u.get("charge_pct") is not None else "",
                    f"{u['runtime_min']} min runtime" if u.get("runtime_min") is not None else "",
                    f"load {u['load_pct']}%" if u.get("load_pct") is not None else "") if x))
            acked = [i["what"] for i in items if i.get("acked")]
            if acked:
                bits.append("acknowledged: " + ", ".join(acked))
            ignored = [f"{i['what']} {i['detail']}" for i in items if i.get("ignored")]
            if ignored:
                bits.append("ignored: " + ", ".join(ignored))
            return True, d.get("took_ms"), "; ".join(bits) or "answering"
        detail = "; ".join(f"{i['what']} {i['detail']}".strip() for i in items if i["level"] == worst and not i.get("acked") and not i.get("ignored"))
        return (False, None, detail[:240]) + (("warn",) if worst == "warn" else ())

    ILO_EVERY = 300          # read an iLO at most every 5 minutes: its health takes it a few seconds to gather
    ILO_LOGIN_RETRY = 1800   # after it turned the login down, so its security log isn't filled with failures

    def ilo_eval(self, h: Host, d: dict, prune: bool = False) -> tuple[str, list]:
        """ilolib.evaluate, then what someone acknowledged or ignored, as for SNMP: an acknowledged
        problem doesn't count while it's there and no worse; an ignored one never alerts here.
        prune (after a real reading): forget acknowledgements of problems that have cleared."""
        items = ilolib.evaluate(d)
        if h.key in self.mgmt_pairs().values():
            # Paired with its server: the server's own state says it's off (and alerts, unless it's meant to be)
            items = [i for i in items if not (i["what"] == "Server" and i["detail"] == "powered off")]
        acks, ignore = h.ilo_acks or {}, {x.lower() for x in h.ilo_ignore}
        for i in items:
            if i["what"].lower() in ignore:
                i["ignored"] = True
            elif acks.get(i["what"]) == i["level"] or acks.get(i["what"]) == "crit":
                i["acked"] = True
        if prune:
            keep = {i["what"]: acks[i["what"]] for i in items if i.get("acked")}
            if keep != acks:
                h.ilo_acks = keep
                self._save_hosts()
        live = [i for i in items if not i.get("acked") and not i.get("ignored")]
        return ("crit" if any(i["level"] == "crit" for i in live) else "warn" if live else "ok"), items

    def ilo_result(self, h: Host) -> tuple:
        """The check result from the last reading, with acknowledgements as they are now."""
        d = h.ilo_data or {}
        worst, items = self.ilo_eval(h, d)
        h.ilo_items = items
        if worst == "ok":
            bits = [ilolib.summary(d)]
            acked = [i["what"] for i in items if i.get("acked")]
            if acked:
                bits.append("acknowledged: " + ", ".join(acked))
            ignored = [f"{i['what']} {i['detail']}" for i in items if i.get("ignored")]
            if ignored:
                bits.append("ignored: " + ", ".join(ignored))
            return True, d.get("took_ms"), "; ".join(bits)
        detail = "; ".join(f"{i['what']}: {i['detail']}" for i in items if i["level"] == worst and not i.get("acked") and not i.get("ignored"))
        return (False, None, detail[:240]) + (("warn",) if worst == "warn" else ())

    async def ilo_check(self, h: Host, now: float) -> tuple:
        """An HPE iLO's health (ilo.py), read every ILO_EVERY seconds with its login. A new failure is
        read again at the next check, and goes red only if it's still there."""
        if not h.ilo_user or not h.ilo_pass:
            h.ilo_items = []
            return False, None, "enter the iLO user name and password (Edit)", "warn"
        res = h.ilo_result
        wait = self.ILO_LOGIN_RETRY if h.ilo_err == "login" else self.ILO_EVERY
        if res is not None and h.ilo_polled and now - h.ilo_polled < wait and not h.ilo_recheck:
            if not h.ilo_err and h.ilo_data:
                res = h.ilo_result = self.ilo_result(h)  # acknowledgements may have changed
            return res
        was_red = res is not None and not res[0] and len(res) == 3
        h.ilo_polled = now
        try:
            try:
                rel = None
                if h.relay:   # from its relay, on its own network (1.121)
                    tls, _tcp = self.relayed_tls(h)
                    ilo_port = int(os.environ.get("PM_ILO_PORT", "443"))
                    rel = lambda req, t: tls(ilo_port, None, t, req)  # noqa: E731
                d = await ilolib.poll(h.ip or h.host, h.ilo_user, h.ilo_pass, legacy_tls_context(), timeout=60,
                                      port=int(os.environ.get("PM_ILO_PORT", "443")), relay=rel)
            except ilolib.IloError:
                raise
            except Exception as err:  # noqa: BLE001 - anything unexpected is a failed reading, not a stale "OK"
                log.warning("%s: reading the iLO failed: %s", h.name, err)
                raise ilolib.IloError(f"unexpected error ({type(err).__name__})") from err
        except ilolib.IloError as err:
            if err.login:
                h.ilo_err = "login"
                h.ilo_items = [{"level": "warn", "what": "iLO", "detail": str(err)}]
                log.warning("%s: the iLO refused the login; trying again in %d minutes", h.name, self.ILO_LOGIN_RETRY // 60)
                h.ilo_result = (False, None, str(err), "warn")
            else:
                h.ilo_err = "read"
                h.ilo_items = [{"level": "crit", "what": "iLO", "detail": str(err)}]
                h.ilo_result = (False, None, f"can't read the iLO: {err}")
            h.ilo_recheck = not was_red and not err.login
            return h.ilo_result
        h.ilo_err = None
        d["read"] = now
        h.ilo_data = d
        self.ilo_eval(h, d, prune=True)
        h.ilo_result = self.ilo_result(h)
        # Something new has failed: read it again at the next check, and only then does it go red
        h.ilo_recheck = not h.ilo_result[0] and len(h.ilo_result) == 3 and not was_red
        return h.ilo_result

    async def opnsense_check(self, h: Host, now: float) -> tuple:
        """OPNsense through its API (opnsense.py), judged as the FreeBSD agent's firewall report is."""
        if not h.op_key or not h.op_secret:
            h.op_data = None
            return False, None, "enter an OPNsense API key and secret under Edit", "warn"
        try:
            d = await opnlib.poll(h.op_url or opnlib.default_url(h.host), h.op_key, h.op_secret, health_tls_context(),
                                  timeout=max(self.svc_timeout, 15))
        except opnlib.OpnsenseError as err:
            h.op_data = {"_error": str(err), "read": now}
            return (False, None, str(err), "warn") if err.login else (False, None, f"can't read it: {err}")
        fw = agentlib.clean_firewall(d)
        h.op_data = {"fw": fw, "extra": d.get("extra") or {}, "name": d.get("name") or "", "read": now,
                     "sections": d.get("read_sections") or []}
        c = agentlib.firewall_check(fw)
        t = (d.get("extra") or {}).get("temps")
        tc = agentlib.temps_check(t) if t else None
        worst = max((x for x in (c, tc) if x), key=lambda x: {"ok": 0, "warn": 1, "crit": 2}[x["level"]])
        detail = "; ".join(x["detail"] for x in (c, tc) if x and (x["level"] != "ok" or x is c))
        if worst["level"] == "crit":
            return False, None, detail
        if worst["level"] == "warn":
            return False, None, detail, "warn"
        return True, d.get("ms"), detail

    VMW_EVERY = 300          # read VMware at most every 5 minutes, however often the device is checked
    VMW_LOGIN_RETRY = 1800   # a refused login is tried again after 30 minutes, not locking the account out

    async def vmware_check(self, h: Host, s, now: float) -> tuple:
        """ESXi, vCenter or Aria (vmware.py), read with a read-only account. Problems someone chose to ignore
        (vm_ignore) don't count."""
        if not h.vm_user or not h.vm_pass:
            h.vm_items = []
            return False, None, "enter a read-only VMware account under Edit", "warn"
        res = h.vm_result
        login_err = bool(res) and len(res) == 4 and (h.vm_data or {}).get("_login")
        wait = self.VMW_LOGIN_RETRY if login_err else self.VMW_EVERY
        if res is not None and h.vm_polled and now - h.vm_polled < wait:
            if h.vm_data and not h.vm_data.get("_error"):
                res = h.vm_result = self.vmware_result(h)  # ignores may have changed
            return res
        h.vm_polled = now
        base = h.vm_url or vmlib.default_url(h.host)
        try:
            try:
                d = await vmlib.poll(base, s.entity or "vsphere", h.vm_user, h.vm_pass, health_tls_context(), timeout=60)
            except vmlib.VmwareError:
                raise
            except Exception as err:  # noqa: BLE001 - anything unexpected is a failed reading, not a stale "OK"
                log.warning("%s: reading VMware failed: %s", h.name, err)
                raise vmlib.VmwareError(f"unexpected error ({type(err).__name__})") from err
        except vmlib.VmwareError as err:
            h.vm_items = [{"level": "warn" if err.login else "crit", "what": vmlib.PRODUCTS.get(s.entity or "vsphere", "VMware"),
                           "detail": str(err)}]
            h.vm_data = {"_error": str(err), "_login": err.login, "read": now}
            if err.login:
                log.warning("%s: VMware turned the account down; trying again in %d minutes", h.name, self.VMW_LOGIN_RETRY // 60)
            h.vm_result = (False, None, str(err), "warn") if err.login else (False, None, f"can't read it: {err}")
            return h.vm_result
        d["read"] = now
        h.vm_data = d
        h.vm_result = self.vmware_result(h)
        return h.vm_result

    def vmware_result(self, h: Host) -> tuple:
        d = h.vm_data or {}
        items = vmlib.problems(d, cert_warn=int(self.opts.get("cert_warn_days", 30) or 30),
                               cert_crit=int(self.opts.get("cert_crit_days", 14) or 14))
        ign = set(h.vm_ignore)
        for i in items:
            i["ignored"] = i["what"] in ign
        h.vm_items = items
        return vmlib.evaluate(d, [i for i in items if not i["ignored"]])

    async def jellyfin_check(self, h: Host) -> tuple:
        """Jellyfin's health (jellyfin.py), read with its API key at each check."""
        if not h.jf_key:
            h.jf_data = None
            return False, None, "enter a Jellyfin API key under Edit", "warn"
        base = h.jf_url or jflib.default_url(h.host)
        try:
            d = await jflib.poll(base, h.jf_key, health_tls_context(), timeout=max(self.svc_timeout, 10))
        except jflib.JellyfinError as err:
            h.jf_data = None
            return (False, None, str(err), "warn") if err.login else (False, None, str(err))
        h.jf_data = d
        return jflib.evaluate(d, None if self.offline() else await jflib.latest_release())

    async def media_check(self, h: Host, app: str) -> tuple:
        """A download or request app (mediaapps.py: Sonarr, SABnzbd, Ombi...), read with its API key at each check."""
        if app not in malib.APPS:
            return False, None, "unknown app"
        if not h.ma_key.get(app):
            h.ma_data.pop(app, None)
            return False, None, f"enter the {malib.name(app)} API key under Edit", "warn"
        if app in h.ma_via:
            return self.media_agent_state(h, app)
        base = h.ma_url.get(app) or malib.default_url(h.ip or h.host, app)
        try:
            d = await malib.poll(app, base, h.ma_key[app], health_tls_context(), timeout=max(self.svc_timeout, 10))
        except malib.AppError as err:
            h.ma_data.pop(app, None)
            return (False, None, str(err), "warn") if err.login else (False, None, str(err))
        d["read_at"] = int(time.time())
        h.ma_data[app] = d
        return malib.evaluate(d)

    MEDIA_AGENT_MIN = {"windows": "2.1.9", "linux": "2.0.5"}
    MEDIA_STALE = 20 * 60   # the agent's answers older than this: it isn't reading the app any more
    MEDIA_START_GRACE = 15 * 60   # after Rollcall starts: no answer yet is "waiting" (grey), not a problem (amber)

    @staticmethod
    def _load_media_agent() -> dict:
        try:
            d = json.loads(MEDIA_AGENT_PATH.read_text())
            return {str(k): {str(a): g for a, g in v.items() if isinstance(g, dict)} for k, v in d.items() if isinstance(v, dict)}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, AttributeError) as e:
            log.warning("Couldn't read the agents' media answers (%s); waiting for the next reports", e)
            return {}

    def save_media_agent(self, now: float, force: bool = False) -> None:
        """At most every 30 seconds, when something changed (the monitoring loop calls it)."""
        if not self._ma_dirty or (not force and now - self._ma_saved_at < 30):
            return
        self._ma_dirty, self._ma_saved_at = False, now
        out = {k: h.ma_agent for k, h in self.hosts.items() if h.ma_agent and not h.removed}
        tmp = MEDIA_AGENT_PATH.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(out))
            os.replace(tmp, MEDIA_AGENT_PATH)
        except (OSError, TypeError, ValueError) as e:
            log.warning("Couldn't save the agents' media answers: %s", e)

    def media_agent_state(self, h: Host, app: str) -> tuple:
        """An app read by the device's agent on localhost: its answers came with the agent's last report."""
        agent = self.agents.agents.get(h.agent_id) if h.agent_id else None
        if not agent:
            h.ma_data.pop(app, None)
            return False, None, "read through the agent, but this device has no agent", "warn"
        osk = agent_os_key(agent)
        need = self.MEDIA_AGENT_MIN.get(osk)
        if not need or not agentlib.version_at_least(agent.get("agent_version"), need):
            return False, None, (f"needs {osk.title()} agent {need} or later to read it" if need else
                                 "only the Windows and Linux agents can read it"), "warn"
        got = h.ma_agent.get(app)
        if not got and app in (self._ma_saved.get(h.key) or {}):
            got = h.ma_agent[app] = self._ma_saved[h.key].pop(app)   # from before the restart
        now = time.time()
        starting = now - self.started < self.MEDIA_START_GRACE
        if not got:
            why = h.__dict__.get("_ma_why", {}).get(app)
            if starting and not why:   # just started: the agent hasn't had its turn yet (grey, no alert)
                return False, None, "waiting for the agent's first report since Rollcall started", "info"
            return False, None, why or "waiting for the agent to read it (at its next report)", "warn"
        age = now - got.get("got", 0)
        if age > self.MEDIA_STALE:
            if starting and got.get("got", 0) < self.started:   # from before a longer stop: wait for a fresh one
                return False, None, f"waiting for the agent's first report since Rollcall started (its last answer is {int(age // 60)} minutes old)", "info"
            return False, None, f"the agent hasn't read it for {int(age // 60)} minutes"
        try:
            d = malib.parse_answers(app, got["answers"], got.get("ms"))
        except malib.AppError as err:
            h.ma_data.pop(app, None)
            return (False, None, str(err), "warn") if err.login else (False, None, str(err))
        d["read_at"] = int(got.get("at") or got.get("got") or time.time())
        d["via"] = "agent"
        h.ma_data[app] = d
        return malib.evaluate(d)

    def media_reply(self, agent: dict, body: dict, via: str, serial) -> dict:
        """The apps this agent reads on localhost, with their keys: {"media_jobs": {"jobs": [...], "sig"}}. Only over
        Rollcall's HTTPS and signed with this reply's serial; the agent uses each key there and then, never saves it."""
        h = self.hosts.get(agent.get("host_key") or "")
        if not h or not h.ma_via or not isinstance(serial, int):
            return {}
        osk = agent_os_key(agent, body)
        need = self.MEDIA_AGENT_MIN.get(osk)
        if not need or not agentlib.version_at_least(body.get("agent_version") or agent.get("agent_version"), need):
            return {}
        why = h.__dict__.setdefault("_ma_why", {})
        jobs = []
        for app in sorted(h.ma_via):
            if not h.ma_key.get(app) or not any(s.kind == "media" and s.desc.endswith(" " + app) for s in h.services):
                continue
            if via not in ("https", "own_cert"):
                why[app] = "the agent reads it once it reports over Rollcall's HTTPS (the key only goes that way)"
                continue
            try:
                port, base = malib.local_target(h.ma_url.get(app, ""), app)
            except ValueError as err:
                why[app] = str(err)
                continue
            why.pop(app, None)
            jobs.append({"app": app, "port": port, "base": base, "key": h.ma_key[app]})
        if not jobs:
            return {}
        return {"media_jobs": {"jobs": jobs, "sig": SIGNER.sign(malib.jobs_text(jobs) + f"serial={serial}\n".encode())}}

    def media_in(self, agent: dict, raw, now: float) -> None:
        """The apps the agent read on localhost since its last report (its answers, never a key)."""
        h = self.hosts.get(agent.get("host_key") or "")
        if not h or not isinstance(raw, list):
            return
        for r in raw[:len(malib.APPS)]:
            got = malib.clean_agent_reading(r)
            if not got or got["app"] not in h.ma_via:
                continue
            old = (h.ma_agent.get(got["app"]) or {}).get("answers") or {}
            if "update" not in got["answers"] and "update" in old:   # asked for only hourly: the last one stands
                got["answers"]["update"] = old["update"]
            got["got"] = now
            h.ma_agent[got["app"]] = got
            self._ma_dirty = True

    async def plex_check(self, h: Host) -> tuple:
        """Plex: what's playing and the server's state (plex.py), read with its token at each check."""
        if not h.px_key:
            h.px_data = None
            return False, None, "enter a Plex token under Edit", "warn"
        base = h.px_url or pxlib.default_url(h.host)
        if h.px_base and pxlib.same_server(h.px_base.replace("https://", "http://", 1), base.replace("https://", "http://", 1)):
            base = h.px_base  # HTTPS answered last time, where plain HTTP was dropped
        try:
            d = await pxlib.poll(base, h.px_key, health_tls_context(), timeout=max(self.svc_timeout, 10))
        except pxlib.PlexError as err:
            h.px_data, h.px_base = None, ""
            return (False, None, str(err), "warn") if err.login else (False, None, str(err))
        h.px_base = d.pop("base", "") or ""
        h.px_data = d
        return pxlib.evaluate(d)

    # -- UniFi Network (unifi.py, 1.144) ------------------------------------------------------------------------------
    @staticmethod
    def unifi_default(host: str) -> str:
        return unlib.default_url(host)

    def unifi_base(self, h: Host) -> str:
        if h.un_url:
            return h.un_url
        port = 11443 if any(c.startswith(("https:11443", "unifi-os-server")) for c in h.checks) else 8443 if "unifi" in h.checks else 443
        return unlib.default_url(h.host, port)

    async def unifi_check(self, h: Host) -> tuple:
        """Its access points, switches and clients, and what happened; red with a device offline."""
        if not h.un_key and not (h.un_user and h.un_pass):
            h.un_data = None
            return False, None, "enter an API key or a local account under Edit", "warn"
        try:
            d = await unlib.read(self.unifi_base(h), h.un_site or "default", h.un_key, h.un_user, h.un_pass,
                                 health_tls_context(), timeout=max(self.svc_timeout, 15))
        except unlib.UnifiError as err:
            h.un_data = None
            return (False, None, str(err), "warn") if err.login else (False, None, str(err))
        now = time.time()
        found = unlib.changes(h.un_data, d, now)
        h.un_hist = unlib.merge_history(h.un_hist, d, found, now)
        d["read_at"] = int(now)
        h.un_data = d
        for e in found:
            if e["what"] in ("restarted", "offline", "channel"):
                log.info("UniFi (%s): %s", h.name, e["msg"])
        return unlib.evaluate(d)

    def unifi_sources(self) -> list[Host]:
        return [x for x in self.hosts.values() if x.un_data]

    def wifi_of(self, h: Host) -> dict | None:
        """How a device is connected, from any UniFi controller Rollcall reads: by its addresses or its network cards."""
        if h.un_data:
            return None
        ips = [h.ip, h.host] + [x for s in h.services if s.kind == "ping" for x in (s.target, s.resolved) if x]   # and its other addresses
        macs = [a.get("mac") for a in (((h.agent_report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or [] if isinstance(a, dict)]
        for src in self.unifi_sources():
            c = unlib.find_client(src.un_data, ips, macs)
            if not c:
                continue
            up = unlib.device_by_mac(src.un_data, c.get("ap_mac") or c.get("sw_mac") or "") or {}
            return {"via": src.name, "via_key": src.key, "wired": c.get("wired"), "on": up.get("name") or "",
                    "on_type": unlib.TYPES.get(up.get("type") or "", ""), "essid": c.get("essid") or "", "channel": c.get("channel"),
                    "signal": c.get("signal"), "since": c.get("since"), "mac": c.get("mac"), "name": c.get("name") or ""}
        return None

    def unifi_unknown(self, h: Host) -> list:
        """The controller's clients that no Rollcall device matches (by address or network card)."""
        known_ip, known_mac = set(), set()
        for x in self.hosts.values():
            known_ip |= {x.ip, x.host}
            for a in ((((x.agent_report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or []):
                if isinstance(a, dict) and a.get("mac"):
                    known_mac.add(unlib._mac(a["mac"]))
        return [c for c in (h.un_data or {}).get("clients") or [] if c.get("ip") not in known_ip and c.get("mac") not in known_mac]

    def blip_reason(self, keys: list, at: float) -> str:
        """Why these devices missed a check together, if a UniFi controller can say."""
        for src in self.unifi_sources():
            clients = []
            for k in keys:
                x = self.hosts.get(k)
                w = x and self.wifi_of(x)
                if w and w.get("via_key") == src.key:
                    clients.append(unlib.find_client(src.un_data, [], [w["mac"]]))
            if clients:
                why = unlib.explain(src.un_data, src.un_hist, clients, at, self.blip_window())
                if why:
                    return why
        return ""

    async def starlink_check(self, h: Host) -> tuple:
        """A Starlink dish (starlink.py): from the dish's local API, or through the Starlink account."""
        try:
            if h.sl_source == "account":
                if not h.sl_cookie:
                    h.sl_data = None
                    return False, None, "paste the starlink.com sign-in under Edit", "warn"
                if not h.sl_dish:
                    h.sl_data = None
                    return False, None, "choose the dish under Edit", "warn"
                acct = sllib.Account(h.sl_cookie, h.sl_state, health_tls_context())
                try:
                    async with ClientSession() as session:
                        d = await acct.status(session, h.sl_dish)
                except sllib.StarlinkError as err:
                    # What starlink.com answered, step by step: status codes and cookie names only, never values
                    log.warning("Starlink account for %s: %s [%s]", h.name, err, "; ".join(acct.trace[-12:]))
                    raise
                finally:
                    if acct.changed and acct.cookie != h.sl_cookie:  # starlink.com renewed part of it: keep that
                        h.sl_cookie = acct.cookie
                        self._save_hosts()
            else:
                d = await sllib.read_local(h.sl_addr or sllib.DEFAULT_ADDR, timeout=max(self.svc_timeout, 10))
        except sllib.StarlinkError as err:
            h.sl_data = None
            return (False, None, str(err), "warn") if err.login else (False, None, str(err))
        d["read_at"] = int(time.time())
        h.sl_data = d
        return sllib.evaluate(d)

    async def firetv_check(self, h: Host, s) -> tuple:
        """A Fire TV / Android TV over network ADB (firetv.py): read only, with Rollcall's own key."""
        try:
            d = await ftlib.read(h.ip or h.host, s.port or ftlib.DEFAULT_PORT, FIRETV_KEY, timeout=max(self.svc_timeout, 15),
                                 auth_wait=float(os.environ.get("PM_FIRETV_AUTH_WAIT", "45")))  # (shorter only in tests)
        except ftlib.FireTVError as err:
            h.ft_data = None
            return (False, None, str(err), "warn") if err.level else (False, None, str(err))
        d["read_at"] = int(time.time())
        ok, lat, detail, level, h.ft_mem = ftlib.evaluate(d, h.ft_mem)
        h.ft_data = d
        return (ok, lat, detail, level) if level else (ok, lat, detail)

    async def starlink_map(self, h: Host, fresh: bool = False) -> dict:
        """The dish's obstruction map, read at most every few minutes (it's a bigger answer than the status, and
        changes slowly), with a summary in words. Raises StarlinkError."""
        if h.sl_map and not fresh and time.time() - h.sl_map_at < self.SL_MAP_EVERY:
            return h.sl_map
        if h.sl_source == "account":
            if not h.sl_cookie or not h.sl_dish:
                raise sllib.StarlinkError("the Starlink account isn't set up under Edit")
            acct = sllib.Account(h.sl_cookie, h.sl_state, health_tls_context())
            try:
                async with ClientSession() as session:
                    m = await acct.obstruction_map(session, h.sl_dish)
            except sllib.StarlinkError as err:
                # What starlink.com answered, step by step: status codes and cookie names only, never values
                log.warning("Starlink account for %s, obstruction map: %s [%s]", h.name, err, "; ".join(acct.trace[-12:]))
                raise
            except Exception as err:  # noqa: BLE001
                log.exception("Starlink account for %s: reading the obstruction map failed [%s]", h.name, "; ".join(acct.trace[-12:]))
                raise sllib.StarlinkError(f"something went wrong reading it ({type(err).__name__}); the add-on's log has the details") from None
            finally:
                if acct.changed and acct.cookie != h.sl_cookie:
                    h.sl_cookie = acct.cookie
                    self._save_hosts()
        else:
            m = await sllib.read_map_local(h.sl_addr or sllib.DEFAULT_ADDR, timeout=max(self.svc_timeout, 15))
        al = (h.sl_data or {}).get("alignment") or {}
        m["summary"] = sllib.map_summary(m, al.get("az", 0.0) if m["frame"] == "dish" else 0.0)
        m["read_at"] = int(time.time())
        h.sl_map, h.sl_map_at = m, time.time()
        return m

    SL_MAP_EVERY = 300

    async def ha_check(self, s: Service) -> tuple[bool, None, str]:
        """A Home Assistant entity: OK while available and, if a condition is set, not breaching it.

        The condition describes a problem, as in "CPU > 90": met means failing."""
        st = await self.ha.get_json(f"/states/{s.entity}")
        if st is None:
            return False, None, "couldn't reach Home Assistant"
        if st.get("_missing"):
            return False, None, "not found in Home Assistant"
        state = str(st.get("state"))
        unit = (st.get("attributes") or {}).get("unit_of_measurement") or ""
        shown = f"{state}{'' if unit in ('', None) else ('' if unit == '%' else ' ') + unit}"
        if state in ("unavailable", "unknown", "None", ""):
            return False, None, f"{state or 'no value'}"
        if not s.op:
            return True, None, shown
        if s.op in ("=", "!="):
            hit = state.lower() == str(s.value).lower()
            bad = hit if s.op == "=" else not hit
        else:
            try:
                v, limit = float(state), float(s.value)
            except (TypeError, ValueError):
                return False, None, f"{shown} (not a number)"
            bad = {">": v > limit, ">=": v >= limit, "<": v < limit, "<=": v <= limit}[s.op]
        return (not bad), None, shown + (f" ({HA_OPS[s.op]} {s.value})" if bad else "")

    async def reset_services(self, h: Host) -> None:
        for s in h.services:
            if s.status == RED:
                await self.dismiss(f"ping_monitor_{svc_key(h, s)}")
            s.status, s.failures, s.latency, s.detail = UNKNOWN, 0, None, None

    # -- notifications ----------------------------------------------------
    async def dismiss(self, notification_id: str) -> None:
        # Taken away because it's over (back up, acknowledged, paused, deleted): so is its red alert on the Overview,
        # with or without a 🟢 notification (owner, 13 Dec)
        self.note_red("ok", notification_id)
        if self.opts["persistent_notification"]:
            await self.ha.service("persistent_notification", "dismiss",
                                  {"notification_id": notification_id})

    async def persist(self, notification_id: str, title: str, message: str) -> None:
        if self.opts["persistent_notification"] and not self._quiet(notification_id):
            await self.ha.service("persistent_notification", "create",
                                  {"notification_id": notification_id,
                                   "title": title, "message": message})

    async def on_change(self, h: Host, old: str, new: str, reason: str) -> None:
        await self.ha.fire("ping_monitor_status_changed", self._event(h, old, new))
        tag = f"ping_monitor_{h.key}"
        if reason == "maint_back":
            if self.opts["notify_recovery"]:
                await self.notify(
                    f"✅ {h.name} is back online",
                    f"{h.name} ({h.ip or h.host}) is responding again. Maintenance ended and monitoring has resumed.",
                    tag, level="ok", cat="devices",
                )
            return
        if new == RED and old != RED:
            h.down_since = h.last_check
            if h.unreachable:
                h.down_quiet = True  # the upstream device's alert covers it
                return
            end = agentlib.mecm_window(((h.agent_report or {}).get("checks") or {}).get("mecm"), time.time()) if h.agent_id else None
            if end:
                # Inside its maintenance window (MECM): most likely restarting for updates. It alerts if it isn't
                # back a few minutes after the window ends.
                h.mecm_hold, h.down_quiet = end + self.WINDOW_GRACE, True
                log.info("%s: not answering inside its maintenance window; no alert unless it's still down at %s",
                         h.name, time.strftime("%H:%M", time.localtime(h.mecm_hold)))
                return
            p = self.hosts.get(h.parent) if h.parent else None
            if p and not h.alert_held and (self.upstream(h)[0] or p.checking or p.status == UNKNOWN
                                           or (p.last_check or 0) < (h.last_check or 0) - 30):
                # Its upstream device hasn't been checked just now: hear from it first, so a router
                # going down sends one alert rather than one for every device behind it.
                h.alert_held, h.down_quiet = (reason, h.last_check or time.time()), True
                if not p.checking:
                    p.next_due = 0
                log.info("%s: holding its down alert until %s has been checked", h.name, p.name)
                return
            await self._alert_down(h, reason)
        elif old == RED and new in (GREEN, DEGRADED):
            h.alert_held, h.mecm_hold = None, 0
            quiet, h.down_quiet = h.down_quiet, False
            if quiet:  # never alerted as down (it was behind a device that was down)
                h.down_since = None
                return
            await self.dismiss(tag)
            if self.opts["notify_recovery"]:
                dur = f" after {fmt_duration(h.last_check - h.down_since)}" if h.down_since else ""
                await self.notify(
                    f"🟢 {h.name} is back up",
                    f"{h.name} ({h.ip or h.host}) is responding again{dur}.",
                    tag, cat="devices",
                )
            h.down_since = None

    @staticmethod
    def mgmt_info(x: Host) -> dict | None:
        """What a management controller says about its server, the same for a Dell iDRAC (over SNMP) and an HPE iLO
        (its login): {kind, tag (service tag or serial number), power "on"/"off"/"", system, watts, inlet, model}.
        None if it's neither."""
        dell = (x.snmp_data or {}).get("dell")
        if dell:
            hw = dell.get("hw") or {}
            inlet = next((t for t in hw.get("temps") or [] if re.search(r"inlet", t.get("label") or "", re.I) and t.get("reading") is not None), None)
            return {"kind": "iDRAC", "tag": str(hw.get("tag") or "").strip(), "power": dell.get("power") if dell.get("power") in ("on", "off") else "",
                    "system": dell.get("system"), "watts": hw.get("watts"), "inlet": inlet.get("reading") if inlet else None, "model": hw.get("model")}
        d = x.ilo_data if x.ilo_user else None
        if d:
            inlet = next((t for t in d.get("temps") or [] if re.search(r"inlet|ambient", f"{t.get('label')} {t.get('location')}", re.I)
                          and t.get("reading") is not None), None)
            w = re.match(r"\s*(\d+)", str((d.get("power_summary") or {}).get("reading") or ""))
            items = [i for i in x.ilo_items or [] if i.get("what") != "iLO" and not i.get("ignored")]
            return {"kind": "iLO", "tag": str(d.get("serial") or "").strip(), "power": {"ON": "on", "OFF": "off"}.get(d.get("power") or "", ""),
                    "system": "critical" if any(i.get("level") == "crit" for i in items) else "non-critical" if any(i.get("level") == "warn" for i in items) else "OK",
                    "watts": int(w.group(1)) if w and int(w.group(1)) else None, "inlet": inlet.get("reading") if inlet else None, "model": d.get("model")}
        return None

    def mgmt_pairs(self) -> dict[str, str]:
        """Servers and their management controllers (a Dell iDRAC or an HPE iLO): {server key: controller key}. A
        server's own choice (Edit, Management controller), else matched by service tag or serial number: what the
        controller reports against the serial number the server's agent sends (they're the same). Each controller goes
        with one server."""
        tags: dict[str, str] = {}
        for x in self.hosts.values():
            tag = str((self.mgmt_info(x) or {}).get("tag") or "").strip().lower()
            if tag and not x.removed:
                tags.setdefault(tag, x.key)
        out: dict[str, str] = {}
        taken: set[str] = set()
        for s in sorted(self.hosts.values(), key=lambda x: (not x.mgmt or x.mgmt == "none", x.name.lower())):
            if s.removed or s.mgmt == "none":
                continue
            if s.mgmt:
                k = s.mgmt if s.mgmt in self.hosts and s.mgmt != s.key else ""
            else:
                serial = agentlib.clean_hw((s.agent_report or {}).get("serial")).strip().lower() if s.agent_id else ""
                k = tags.get(serial, "") if serial else ""
            if k and k not in taken and k != s.key:
                out[s.key] = k
                taken.add(k)
        return out

    def mgmt_power(self, h: Host) -> str:
        """What a server's paired controller says about its power: "on", "off" or "" (not paired or not known)."""
        k = self.mgmt_pairs().get(h.key)
        return (self.mgmt_info(self.hosts[k]) or {}).get("power") or "" if k and k in self.hosts else ""

    def mgmt_kind(self, h: Host) -> str:
        """"iDRAC" or "iLO": what a server's paired controller is, for messages."""
        k = self.mgmt_pairs().get(h.key)
        return (self.mgmt_info(self.hosts[k]) or {}).get("kind") or "management controller" if k and k in self.hosts else "management controller"

    def mgmt_view(self, h: Host) -> dict | None:
        """A server's controller for its details: name, health, power draw and inlet temperature, and its web page."""
        k = self.mgmt_pairs().get(h.key)
        x = self.hosts.get(k) if k else None
        if not x:
            return None
        i = self.mgmt_info(x) or {"kind": "Controller"}
        items = x.snmp_items if i["kind"] == "iDRAC" else x.ilo_items
        return {"key": x.key, "name": x.name, "status": x.status, "auto": not h.mgmt, "kind": i["kind"], "system": i.get("system"), "power": i.get("power"),
                "watts": i.get("watts"), "inlet": i.get("inlet"), "model": i.get("model"), "tag": i.get("tag"),
                "url": f"https://{x.ip or x.host}/", "problems": [f"{p['what']}: {p['detail']}" for p in (items or [])
                                                                  if p.get("level") in ("warn", "crit") and not p.get("acked") and not p.get("ignored")][:6]}

    async def _alert_down(self, h: Host, reason: str) -> None:
        """The down alert for a device, listing the devices behind it."""
        tag = f"ping_monitor_{h.key}"
        h.down_quiet = False
        why = {
            "unresolved": "Hostname could not be resolved.",
            "maint_timeout": "It did not reply before the maintenance window ended.",
            "sched_timeout": "It didn't come up after its monitoring window started.",
            "down_agent": "No reply to ping, and its agent hasn't reported for over 10 minutes.",
            "agent_late": f"Its agent hasn't reported for over {max(int(self.opts['agent_stale_minutes']), 12)} minutes.",
            "agent_never": "Its agent hasn't reported yet.",
            "down_gone": "No reply to ping, and its agent service lost its connection to Rollcall without a word.",
            "agent_gone": "Its agent service lost its connection to Rollcall without a word, and the agent hasn't reported since.",
            "restart_timeout": f"Its agent service said the computer was shutting down or restarting, and it isn't back after {agentlive.RESTART_HOLD // 60} minutes.",
            "after_window": "It stopped answering during its maintenance window (MECM) and wasn't back when the window ended.",
        }.get(reason, "No reply to ping on two consecutive checks.")
        p = self.hosts.get(h.parent) if h.parent else None
        if p and p.status in (GREEN, DEGRADED) and reason in ("down", "down_agent", "sched_timeout"):
            why += f" {p.name}, which it's reached through, is answering."
        power, title = self.mgmt_power(h), f"🔴 {h.name} is down"
        if power == "off":  # its iDRAC or iLO says so: not a mystery
            why += f" Its {self.mgmt_kind(h)} says it's powered off."
            title = f"🔴 {h.name} is powered off"
        elif power == "on":
            why += f" Its {self.mgmt_kind(h)} says it's powered on, so it's hung or off the network."
        msg = f"{h.name} ({h.ip or h.host}) is DOWN. {why}"
        behind = [d for d in self.descendants(h) if not d.maint_until and not d.off_schedule]
        if behind:
            names = [d.name for d in sorted(behind, key=lambda d: d.name.lower())]
            shown = ", ".join(names[:10]) + (f" and {len(names) - 10} more" if len(names) > 10 else "")
            msg += f" Devices behind it may also be affected ({len(names)}): {shown}."
        await self.notify(title, msg, tag, critical=h.critical, cat="devices")
        await self.persist(tag, f"Rollcall: {title[2:]}", msg)

    async def _vpn_more_down(self, h: Host, s: Service) -> None:
        """A firewall already alerting: another of its VPN connections has gone down (seen on two polls
        in a row, like the first), so it gets its own alert rather than going unnoticed."""
        down = {i["what"] for i in h.snmp_items if i["level"] == "crit" and not i.get("acked") and not i.get("ignored") and i["what"].startswith(("VPN ", "RED "))}
        for what in sorted((down & h.vpn_down_prev) - h.vpn_alerted):
            msg = f"{h.name} ({h.ip or h.host}): {what} is down."
            tag = f"ping_monitor_{svc_key(h, s)}__{re.sub(r'[^a-z0-9]+', '_', what.lower())}"
            await self.notify(f"🟠 {h.name}: {what} down", msg, tag, critical=h.critical, cat="network")
            h.vpn_alerted.add(what)

    async def on_service_change(self, h: Host, s: Service, old: str, new: str) -> None:
        await self.ha.fire("ping_monitor_service_changed", {
            "name": h.name, "host": h.host, "ip": h.ip, "service": s.label, "target": s.desc,
            "old_status": old, "new_status": new, "detail": s.detail,
            "entity_id": svc_entity(h, s), "host_entity_id": h.entity_id,
        })
        tag = f"ping_monitor_{svc_key(h, s)}"
        cat = self._email_cat(s)
        if new == RED and s.kind == "cert":
            msg = f"{h.name} ({h.ip or h.host}) port {s.port}: certificate {s.detail}"
            await self.notify(f"🟠 {h.name}: certificate expiring", msg, tag, cat=cat)
            await self.persist(tag, f"Rollcall: {h.name} certificate", msg)
            return
        if old == RED and new == GREEN and s.kind == "cert":
            await self.dismiss(tag)
            if self.opts["notify_recovery"]:
                await self.notify(f"🟢 {h.name}: certificate renewed", f"{h.name} port {s.port}: {s.detail}.", tag, cat=cat)
            return
        if new == RED and s.kind == "syslog":
            msg = f"{h.name} ({h.ip or h.host}) logged {s.detail}"
            await self.notify(f"🟠 {h.name}: syslog alert", msg, tag, cat=cat)
            await self.persist(tag, f"Rollcall: {h.name} syslog", msg)
            return
        if old == RED and new == GREEN and s.kind == "syslog":
            await self.dismiss(tag)
            return
        if new == RED and s.kind in ("snmp", "ilo"):
            msg = f"{h.name} ({h.ip or h.host}): {s.detail}."
            await self.notify(f"🟠 {h.name}: {str(s.detail).split(';')[0]}", msg, tag, critical=h.critical, cat=cat)
            await self.persist(tag, f"Rollcall: {h.name} {'SNMP' if s.kind == 'snmp' else 'iLO'}", msg)
            return
        if old == RED and new == GREEN and s.kind in ("snmp", "ilo"):
            await self.dismiss(tag)
            if self.opts["notify_recovery"]:
                await self.notify(f"🟢 {h.name}: OK again", f"{h.name}: {s.detail}.", tag, cat=cat)
            return
        if new == RED and s.kind == "ha":
            msg = f"{s.label} on {h.name} is {s.detail} ({s.entity})."
            await self.notify(f"🟠 {h.name}: {s.label} {str(s.detail).split(' (')[0]}", msg, tag, critical=h.critical, cat=cat)
            await self.persist(tag, f"Rollcall: {h.name} {s.label}", msg)
        elif old == RED and new == GREEN and s.kind == "ha":
            await self.dismiss(tag)
            if self.opts["notify_recovery"]:
                await self.notify(f"🟢 {h.name}: {s.label} OK", f"{s.label} on {h.name} is back to {s.detail}.", tag, cat=cat)
        elif new == RED:
            msg = (f"{h.name} ({h.ip or h.host}) is up, but {s.label} ({s.desc}) "
                   f"is not responding: {s.detail}.")
            await self.notify(f"🟠 {h.name}: {s.label} is down", msg, tag, critical=h.critical, cat=cat)
            await self.persist(tag, f"Rollcall: {h.name} {s.label} is down", msg)
        elif old == RED and new == GREEN:
            await self.dismiss(tag)
            if self.opts["notify_recovery"]:
                await self.notify(f"🟢 {h.name}: {s.label} is back up",
                                  f"{s.label} ({s.desc}) on {h.name} is responding again.", tag, cat=cat)

    # -- The new Overview's charts (1.124) ------------------------------------------------------------------------------
    RED_LOG_MAX = 1000

    def note_red(self, level: str, tag: str | None) -> None:
        """Every red alert, and when the same thing came back, for the last 24 hours: the Overview's red alerts by
        hour. Only times and whether it cleared, kept whether or not email is set up (email_reds is the email's own)."""
        if level not in ("red", "ok") or not tag:
            return
        now = time.time()
        log_ = [r for r in (self.agent_settings.get("red_log") or []) if isinstance(r, dict) and r.get("t", 0) > now - DAY]
        if level == "red":
            log_.append({"t": round(now), "tag": tag})
        else:
            # Every open one for it (owner, 13 Dec: a syslog or acknowledged check could be red twice, unclosed)
            hit = [r for r in log_ if r.get("tag") == tag and not r.get("cleared")]
            if not hit:
                return
            for r in hit:
                r["cleared"] = round(now)
        self.agent_settings["red_log"] = log_[-self.RED_LOG_MAX:]
        self._save_agent_settings()

    def _red_settled(self, tag: str) -> bool:
        """A red alert in the log that's over without a 🟢 for it (owner, 13 Dec: "14 still red" with nothing red):
        its device deleted, paused, off its schedule or set never to alert; its check no longer red, acknowledged or
        gone; a firewall's other VPN tunnel once the firewall's check is back; a one-off notice (a Defender threat
        not removed) once nothing on the device is red. Unknown (just started) is never taken as over. A failed
        backup job is over at its next good run (_backup_alerts), not because its server is off for the day."""
        if not tag.startswith("ping_monitor_"):
            return False
        rest = tag[len("ping_monitor_"):]
        h = self.hosts.get(rest.split("__")[0])
        if h is None or h.removed or h.maint_until or h.no_alerts:
            return True
        if "__backup_" in rest:
            return False
        if h.off_schedule:
            return True
        if rest == h.key:
            return h.status not in (RED, UNKNOWN)
        svcs = list(h.services) + list(h.agent_checks)
        if "__note" in rest:
            return not any(s.status == RED and not s.acked for s in svcs) and h.status != RED
        for s in svcs:
            k = svc_key(h, s)
            if rest == k or rest.startswith(k + "__"):
                return s.acked or s.status not in (RED, UNKNOWN)
        return not (h.agent_id and h.agent_report is None)  # its check is gone (an agent's are back at its first report)

    def reds_24h(self, now: float | None = None) -> list[list]:
        now = now or time.time()
        log_ = [r for r in (self.agent_settings.get("red_log") or []) if isinstance(r, dict) and r.get("t", 0) > now - DAY]
        if getattr(self, "hosts", None) is not None:
            changed = False
            for r in log_:
                if not r.get("cleared") and self._red_settled(str(r.get("tag") or "")):
                    r["cleared"], changed = round(now), True
            if changed:
                self._save_agent_settings()
        return [[r["t"], r.get("cleared")] for r in log_]

    WEEK_CACHE = 900

    UPTIME_RANGES = {"24h": 1, "7d": 7, "30d": 30}   # each range and the days of history it needs

    def uptime_week(self, now: float | None = None) -> list[dict]:
        """The Overview's line for the last 7 days (see uptime_range)."""
        return Monitor.uptime_range(self, "7d", now)

    def overview_cards(self, detail: bool = True, now: float | None = None) -> dict:
        """The new Overview's extra cards (overview.py): disks filling up (worked out every 30 minutes), backups,
        certificates in the next 90 days and failed sign-ins. detail=False: sign-ins without names or addresses."""
        now = now or time.time()
        hit = (getattr(self, "_ov_cache", None) or {}).get(detail)
        if hit and 0 <= now - hit[0] < 30:   # every open dashboard asks every 10 seconds
            return hit[1]
        hosts = list(self.hosts.values())
        agent_hosts = [h for h in hosts if h.agent_id and h.agent_report]
        out: dict = {}
        if now - getattr(self, "_ov_disks_at", 0) > 1800 or getattr(self, "_ov_disks", None) is None:
            rows = []
            for h in agent_hosts:
                names = self.metrics.series(h.key)
                ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(self._host_settings(h).get("ignore") or []))
                for sname in names:
                    if not (sname.startswith("disk|") and sname.endswith("|used")):
                        continue
                    vol = sname[5:-5]
                    if ign.has("disk", vol):   # ignored drives stay out, as they do from the disk check (owner, 19 Dec)
                        continue
                    size = self.metrics.recent(h.key, f"disk|{vol}|size", now - 3 * DAY, now, 1)
                    if not size:
                        continue
                    daily = self.metrics.query(h.key, sname, now - ovlib.DISK_DAYS * DAY, now, DAY)
                    rows.append({"key": h.key, "name": h.name, "vol": vol, "forecast": ovlib.disk_forecast(daily, size[0], now)})
            self._ov_disks, self._ov_disks_at = ovlib.disks(rows), now
        out["disks"] = self._ov_disks
        jobs, have_backups = [], False
        for h in agent_hosts:
            bk = (h.agent_report.get("checks") or {}).get("backups")
            if not bk or not bk.get("jobs"):
                continue
            have_backups = True
            hs = self._host_settings(h)
            ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(hs.get("ignore") or []))
            for j in agentlib.backup_jobs_view(bk.get("jobs") or [], hs.get("backup_forgot"), hs.get("backup_ack"),
                                               hs.get("backup_manual"), self.unscheduled_policies()):
                if ign.has("backup", j.get("name")):
                    continue
                lvl, why = agentlib.backup_job_state(j, now)
                jobs.append({"key": h.key, "name": h.name, "job": {**j, "_finished": agentlib._ts(j.get("finished"))}, "level": lvl, "why": why})
        out["backups"] = ovlib.backups(jobs, self.bw.get("vms") or {}, now) if have_backups else None
        items = []
        for h in hosts:
            if h.agent_id and h.agent_report:
                cs = (h.agent_report.get("checks") or {}).get("certs")
                if cs and cs.get("certs"):
                    ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(self._host_settings(h).get("ignore") or []))
                    if not ign.has("cert", "certs"):
                        res = agentlib.cert_store_state(cs["certs"], now, int(self.opts.get("cert_warn_days", 30)),
                                                        int(self.opts.get("cert_crit_days", 7)), ign)
                        items += ovlib.agent_certs(h.key, h.name, cs["certs"], res[2]["states"] if res else {})
            for sv in h.services:
                if sv.kind == "cert" and sv.cert_until:
                    items.append({"key": h.key, "device": h.name, "name": sv.target or h.host, "expires": sv.cert_until,
                                  "source": "https", "used_by": [f"port {sv.port}"] if sv.port else []})
        items += self._licence_items(now)
        out["certs"] = ovlib.certs(items, now)
        win = [h for h in agent_hosts if (self.agents.agents.get(h.agent_id) or {}).get("os_family") != "linux"]
        out["signins"] = ovlib.signins([{"key": h.key, "name": h.name, "failed_logons": h.agent_history.get("failed_logons") or [],
                                         "security": h.agent_history.get("security") or []} for h in win], now, detail) if win else None
        self._ov_cache = {**(getattr(self, "_ov_cache", None) or {}), detail: (now, out)}
        return out

    def overview_summary(self, detail: bool = True, now: float | None = None) -> dict:
        """What the Overview's cards show (1.138.0-test.3, owner 20 Dec): a ring of counts for disks, backups and
        certificates (the full lists are fetched when their window opens: overview_cards), and failed sign-ins whole.
        From 1.139 only the cards ticked in Settings (overview_cards), in "order", and the others in overview.py."""
        want = ovlib.chosen(self.opts.get("overview_cards"))
        first = {"disks", "backups", "certs", "signins"}
        out = {"order": want}
        more = [k for k in want if k not in first]
        if more:
            out.update(self.more_cards(more, detail, now))
        if not first & set(want):
            return out
        c = self.overview_cards(detail, now)
        ring = lambda items, field: None if items is None else {"total": len(items), "counts": ovlib.counts(items, field),  # noqa: E731
                                                                "licences": sum(1 for i in items if i.get("source") == "licence")}
        # no card at all when there's nothing to show in it, e.g. every job ignored (owner, 20 Dec)
        old = {"disks": ring(c["disks"], "state"), "backups": ring(c["backups"] or None, "level"), "certs": ring(c["certs"], "state"),
               "signins": c["signins"]}
        out.update({k: v for k, v in old.items() if k in want})
        return out

    def _licence_items(self, now: float) -> list:
        """Sophos Firewall licences and subscriptions with an expiry date, for the certificates card (snmp.py)."""
        out = []
        for h in list(self.hosts.values()):
            for lic in ((getattr(h, "snmp_data", None) or {}).get("sophos") or {}).get("licences") or []:
                if lic.get("expires") and lic.get("status") in ("subscribed", "evaluating", "expired"):
                    out.append({"key": h.key, "device": h.name, "name": lic["name"], "expires": lic["expires"],
                                "source": "licence", "used_by": [lic["status"]]})
        return out

    # -- More Overview cards (1.139, owner 21 Dec): see overview.py's CARDS ------------------------------------------------
    TONE = {RED: "red", AMBER: "amber", GREEN: "green"}
    SLOW_CARDS = 900   # outages, vulnerabilities and software: worked out at most every 15 minutes

    @staticmethod
    def _chk(h: Host, key: str):
        return next((sv for sv in h.agent_checks or [] if sv.key == f"agent_{key}"), None)

    def _check_rows(self, keys: dict, now: float) -> tuple[list, list]:
        """Each device's agent checks of these keys ({check key: name for the card}) as card rows, problems first;
        and the devices that have any of them. An acknowledged check counts as fine, as everywhere else."""
        rows, hosts = [], []
        for h in self.hosts.values():
            if h.removed or not h.agent_id:
                continue
            got = False
            for k, what in keys.items():
                sv = self._chk(h, k)
                if not sv or sv.status not in (GREEN, AMBER, RED):
                    continue
                got = True
                bad = sv.status in (AMBER, RED) and not sv.acked
                rows.append({"key": h.key, "name": h.name, "small": f"{what}: {sv.detail or ''}".strip().rstrip(":")[:160],
                             "tag": ("problem" if sv.status == RED else "warning") if bad else "fine",
                             "tone": self.TONE[sv.status] if bad else "green", "state": sv.status if bad else GREEN, "check": k})
            if got:
                hosts.append(h)
        return ovlib.worst_first(rows), hosts

    def _slow_cards(self, now: float) -> dict:
        hit = getattr(self, "_ov_slow", None)
        if hit and 0 <= now - hit[0] < self.SLOW_CARDS:
            return hit[1]
        out = {"outages": [], "vulns": {}, "software": {}}
        since = now - 7 * DAY
        for h in list(self.hosts.values()):
            if h.removed:
                continue
            try:
                rows = self.store.rows(h.key, since - self.max_gap)
            except sqlite3.Error:
                continue
            for a, b in ovlib.outages(rows, now, since):
                out["outages"].append({"key": h.key, "name": h.name, "start": max(a, since), "end": b})
        for h in list(self.hosts.values()):
            if h.removed or not h.agent_id or not h.agent_report:
                continue
            try:
                found = list(self.vuln_findings(h) or []) + list(self.extra_findings(h))
            except Exception:  # noqa: BLE001 - one device's odd data mustn't stop the card
                found = []
            for f in found:
                x = out["vulns"].setdefault(f.get("what") or "?", {"devices": set(), "exploited": False, "worst": 0.0, "fixed": "", "per": {}})
                x["devices"].add(h.key)
                x["exploited"] = x["exploited"] or bool(f.get("exploited"))
                x["worst"] = max(x["worst"], float(f.get("score") or 0))
                x["fixed"] = x["fixed"] or str(f.get("fixed") or "")
                d = x["per"].setdefault(h.key, {"cves": set(), "installed": set(), "worst": 0.0, "exploited": False, "fixed": ""})  # for its window (1.146)
                d["cves"].add(f.get("cve") or "")
                if f.get("installed"):
                    d["installed"].add(str(f["installed"]))
                d["worst"] = max(d["worst"], float(f.get("score") or 0))
                d["exploited"] = d["exploited"] or bool(f.get("exploited"))
                d["fixed"] = max(d["fixed"], str(f.get("fixed") or ""), key=ovlib.vkey)
            try:
                sw, newer = self.software(h.agent_id), self.software_newer(h.agent_id)
            except Exception:  # noqa: BLE001
                continue
            apps = sw.get("apps") or []
            for i, n in newer.items():
                if not isinstance(i, int) or i >= len(apps):
                    continue
                a = apps[i]
                name = str(a.get("name") or "?")
                x = out["software"].setdefault(name.lower(), {"name": name, "devices": set(), "from": set(), "to": ""})
                x["devices"].add(h.key)
                x["from"].add(str(a.get("version") or ""))
                x["to"] = max(x["to"], str(n.get("version") or ""), key=ovlib.vkey)
            if newer:
                out["software"].setdefault("\0devices", {"devices": set()})["devices"].add(h.key)
        self._ov_slow = (now, out)
        return out

    def vuln_program_devices(self, prog: str, now: float | None = None) -> list:
        """The Known vulnerabilities card's line for one program (or Windows), opened: each device that has it, worst
        first, with the version installed, how many CVEs, the worst score and what fixes it (1.146)."""
        v = (self._slow_cards(now or time.time()).get("vulns") or {}).get(prog)
        if not v:
            return []
        items = []
        for key, d in (v.get("per") or {}).items():
            h = self.hosts.get(key)
            if not h or h.removed:
                continue
            sv = self._chk(h, "vulns")
            n = len(d["cves"] - {""}) or len(d["cves"])
            inst = ", ".join(sorted(d["installed"], key=ovlib.vkey))
            bits = [f"{'build' if prog == 'Windows' else 'version'} {inst}" if inst else "", f"{n} CVE{'s' if n != 1 else ''}",
                    f"fixed in {d['fixed']}" if d["fixed"] and prog != "Windows" else "",
                    "acknowledged" if sv and sv.acked else "not alerting here (excluded or quietened)" if sv and sv.status == GREEN else ""]
            items.append({"key": key, "name": h.name, "small": " · ".join(b for b in bits if b), "right": f"{d['worst']:.1f}" if d["worst"] else "",
                          "tag": "exploited" if d["exploited"] else "", "tone": "red" if d["exploited"] else "amber",
                          "state": "exploited" if d["exploited"] else "high", "check": "vulns", "_w": (not d["exploited"], -d["worst"], h.name.lower())})
        items.sort(key=lambda i: i.pop("_w"))
        return items

    def more_cards(self, want: list, detail: bool = True, now: float | None = None) -> dict:
        """The cards beyond the first four that are ticked in Settings: {key: card, or None with nothing to show}.
        Kept for 30 seconds: every open dashboard asks every 10."""
        now = now or time.time()
        ck = (detail, tuple(want))
        hit = (getattr(self, "_ov_more", None) or {}).get(ck)
        if hit and 0 <= now - hit[0] < 30:
            return hit[1]
        got = self._more_cards(want, detail, now)
        kept = {k: v for k, v in (getattr(self, "_ov_more", None) or {}).items() if 0 <= now - v[0] < 30}
        self._ov_more = {**kept, ck: (now, got)}
        return got

    def overview_choices(self, now: float | None = None) -> list:
        """Every card for Settings, with whether it has anything to show here now (greyed with what it needs if not)."""
        now = now or time.time()
        c = self.overview_cards(False, now)
        has = {"disks": bool(c["disks"]), "backups": bool(c["backups"]), "certs": bool(c["certs"]), "signins": c["signins"] is not None}
        more = self.more_cards([k for k in ovlib.CARDS if k not in has], False, now)
        has.update({k: v is not None for k, v in more.items()})
        return [{"key": k, "group": g, "title": t, "help": hp, "needs": nd, "has": has.get(k, False)}
                for k, (g, t, hp, nd) in ovlib.CARDS.items()]

    def _more_cards(self, want: list, detail: bool, now: float) -> dict:
        out: dict = {}
        hosts = [h for h in self.hosts.values() if not h.removed]
        agent_hosts = [h for h in hosts if h.agent_id and h.agent_report]
        win = [h for h in agent_hosts if (h.agent_report.get("os_family") or "windows") != "linux"]
        slow = self._slow_cards(now) if {"outages", "vulns", "software"} & set(want) else {}
        stale = max(float(self.opts.get("agent_stale_minutes", 15)), 12) * 60
        names = {h.key: h.name for h in hosts}

        if "outages" in want:
            evs = sorted(slow["outages"], key=lambda e: -((e["end"] or now) - e["start"]))
            fmt = lambda s: f"{int(s // 3600)}h {int(s % 3600 // 60)}m" if s >= 3600 else f"{max(1, int(s // 60))}m"  # noqa: E731
            per: dict = {}
            for e in evs:
                x = per.setdefault(e["key"], {"key": e["key"], "name": e["name"], "n": 0, "secs": 0, "last": 0, "open": False})
                x["n"] += 1
                x["secs"] += (e["end"] or now) - e["start"]
                x["last"] = max(x["last"], e["start"])
                x["open"] = x["open"] or e["end"] is None
            rows = [{"key": x["key"], "name": x["name"], "at": x["last"],
                     "small": ("down now" if x["open"] else f"down {x['n']} time{'s' if x['n'] != 1 else ''}"),
                     "right": fmt(x["secs"]), "tone": "red" if x["open"] else "", "tag": "down" if x["open"] else ""}
                    for x in sorted(per.values(), key=lambda x: (not x["open"], -x["secs"]))]
            days = ovlib.hours([e["start"] for e in evs], now, 7, DAY)
            out["outages"] = {"kind": "stats", "big": [[str(len(evs)), "outages", ""], [fmt(sum(x["secs"] for x in per.values())) if per else "0m", "down in all", ""]],
                              "bars": days, "rows": rows} if hosts else None

        if "restarts" in want:
            rows = []
            for h in win:
                r = h.agent_report
                if not r.get("pending_reboot"):
                    continue
                up = float(r.get("uptime_s") or 0) / DAY
                rows.append({"key": h.key, "name": h.name, "check": "updates", "small": "; ".join(str(x) for x in (r.get("reboot_reasons") or [])[:2]) or "restart waiting",
                             "right": f"up {int(up)} day{'s' if int(up) != 1 else ''}", "up": up})
            rows.sort(key=lambda x: -x["up"])
            out["restarts"] = {"kind": "stats", "big": [[str(len(rows)), "waiting", "amber" if rows else ""],
                                                        [f"{int(rows[0]['up'])} days" if rows else "–", "up longest", ""]],
                               "rows": rows} if win else None

        if "replication" in want:
            rows, has = self._check_rows({"ad": "Active Directory", "sysvol": "SYSVOL", "dfsr": "DFS Replication"}, now)
            if has:
                # Side by side, one column each, with its servers by name, any with a problem first (owner, 24 Dec:
                # make better use of the card's space)
                groups = []
                for k, what in (("ad", "Active Directory"), ("sysvol", "SYSVOL"), ("dfsr", "DFS Replication")):
                    n = [r for r in rows if r["check"] == k]
                    if not n:
                        continue
                    bad = [r for r in n if r["tone"] != "green"]
                    worst = "red" if any(r["tone"] == "red" for r in bad) else bad[0]["tone"] if bad else "green"
                    groups.append({"name": what, "check": k, "total": len(n), "bad": len(bad), "tone": worst,
                                   "tag": "no errors" if not bad else f"{len(bad)} with problems" if len(bad) > 1 else "1 with a problem",
                                   "servers": [{"key": r["key"], "name": r["name"], "tone": r["tone"], "small": r["small"]} for r in bad + [r for r in n if r["tone"] == "green"]]})
                out["replication"] = {"kind": "groups", "groups": groups, "rows": [r for r in rows if r["tone"] != "green"], "all": rows}
            else:
                out["replication"] = None

        if "agents" in want:
            items = []
            for h in [h for h in hosts if h.agent_id]:
                ver = self._chk(h, "version")
                if h.agent_seen and now - h.agent_seen > stale:
                    st, why = "gone", f"last report {self._ago(now - h.agent_seen)} ago"
                elif ver and ver.status == AMBER:
                    st, why = "behind", ver.detail or ""
                elif ver and str(ver.detail or "").startswith("Updating"):
                    st, why = "updating", ver.detail or ""
                else:
                    st, why = "ok", (ver.detail if ver else "") or ""
                items.append({"key": h.key, "name": h.name, "small": why[:160], "state": st, "check": "version",
                              "tone": {"gone": "red", "behind": "amber", "updating": "blue", "ok": "green"}[st]})
            out["agents"] = ovlib.ring([["gone", "Not reporting", "red"], ["behind", "Behind", "amber"], ["updating", "Updating", "blue"],
                                        ["ok", "Up to date", "green"]], ["ok"], items, "up to date", "agents",
                                       ovlib.worst_first([i for i in items if i["state"] != "ok"]))
            if out["agents"]:
                out["agents"]["all"] = ovlib.worst_first(items)

        if "vulns" in want:
            items = []
            for h in agent_hosts:
                sv = self._chk(h, "vulns")
                if not sv or sv.status not in (GREEN, AMBER, RED):
                    continue
                st = "exploited" if sv.status == RED else "high" if sv.status == AMBER else "none"
                items.append({"key": h.key, "name": h.name, "small": (sv.detail or "")[:400], "state": st, "check": "vulns",
                              "tone": {"exploited": "red", "high": "amber", "none": "green"}[st]})
            ms = float(self.opts.get("vuln_min_score", 9))
            top = sorted(((k, v) for k, v in (slow.get("vulns") or {}).items()), key=lambda kv: (not kv[1]["exploited"], -len(kv[1]["devices"]), -kv[1]["worst"]))
            rows = [{"name": k, "small": f"on {len(v['devices'])} device{'s' if len(v['devices']) != 1 else ''}" + (f" · fixed in {v['fixed']}" if v["fixed"] and k != "Windows" else ""),
                     "right": f"{v['worst']:.1f}" if v["worst"] else "", "tag": "exploited" if v["exploited"] else "", "tone": "red" if v["exploited"] else "",
                     "prog": k}   # opens a window of the devices that have it (1.146)
                    for k, v in top]
            out["vulns"] = ovlib.ring([["exploited", "Known to be exploited", "red"], ["high", f"Scoring {ms:g} or more", "amber"],
                                       ["none", "None found", "green"]], ["none"], items, "none found", "devices", rows)
            if out["vulns"]:
                out["vulns"]["all"] = ovlib.worst_first(items)

        if "software" in want:
            sw = slow.get("software") or {}
            behind = len((sw.get("\0devices") or {}).get("devices") or ())
            apps = sorted((v for k, v in sw.items() if k != "\0devices"), key=lambda v: (-len(v["devices"]), v["name"].lower()))
            rows = [{"name": v["name"], "small": f"{', '.join(sorted(x for x in v['from'] if x)[:2])} → {v['to']}",
                     "right": f"{len(v['devices'])} device{'s' if len(v['devices']) != 1 else ''}"} for v in apps]
            have = [h for h in agent_hosts if (self.software(h.agent_id).get("apps"))]
            out["software"] = {"kind": "stats", "big": [[str(len(apps)), "programs with a newer version", "amber" if apps else ""],
                                                        [str(behind), f"of {len(have)} devices", ""]],
                               "rows": rows} if have and self.opts.get("software_updates", True) and (apps or self.winget) else None

        if "patches" in want:
            items = []
            for h in win:
                r = h.agent_report
                lp = str(r.get("last_patch") or "")
                days = agentlib._days_since(lp if "T" in lp else (lp + "T00:00:00" if lp else None), now)
                st = ovlib.patch_state(days, bool(r.get("pending_reboot")))
                items.append({"key": h.key, "name": h.name, "state": st, "check": "updates", "right": f"{int(days)} days" if days is not None else "",
                              "small": (f"last updates {lp[:10]}" if lp else "not known") + (", restart waiting" if r.get("pending_reboot") else ""),
                              "tone": {"old": "red", "late": "amber", "restart": "blue", "ok": "green", "unknown": "grey"}[st], "days": days or 0})
            items.sort(key=lambda i: -i["days"])
            out["patches"] = ovlib.ring([["old", "Over 60 days", "red"], ["late", "30 to 60 days", "amber"], ["restart", "Restart waiting", "blue"],
                                         ["ok", "Within 30 days", "green"], ["unknown", "Not known", "grey"]], ["ok"], items, "patched", "devices")
            if out["patches"]:
                out["patches"]["all"] = items

        if "support" in want:
            items, rels = [], {}
            for h in agent_hosts:
                rel = oslife.group(h.agent_report)
                if not rel:
                    continue
                end = oslife.end(rel)
                st = ovlib.support_state(end, now)
                items.append({"key": h.key, "name": h.name, "state": st, "small": rel + (f" · support {'ended' if st == 'out' else 'ends'} {end}" if end else ""),
                              "tone": {"out": "red", "soon": "amber", "ok": "green", "unknown": "grey"}[st]})
                x = rels.setdefault(rel, {"n": 0, "end": end, "st": st})
                x["n"] += 1
            rows = [{"name": rel, "small": (f"support {'ended' if x['st'] == 'out' else 'ends'} {x['end']}" if x["end"] else "end of support not known"),
                     "right": f"{x['n']} device{'s' if x['n'] != 1 else ''}", "tag": {"out": "out of support", "soon": "ending soon"}.get(x["st"], ""),
                     "tone": {"out": "red", "soon": "amber"}.get(x["st"], "")}
                    for rel, x in sorted(rels.items(), key=lambda kv: ({"out": 0, "soon": 1, "ok": 2, "unknown": 3}[kv[1]["st"]], -kv[1]["n"]))
                    if x["st"] in ("out", "soon")]
            out["support"] = ovlib.ring([["out", "Out of support", "red"], ["soon", "Ends within 6 months", "amber"], ["ok", "Supported", "green"],
                                         ["unknown", "Not known", "grey"]], ["ok"], items, "supported", "devices", rows)
            if out["support"]:
                out["support"]["all"] = ovlib.worst_first(items)

        if "defender" in want:
            rows, has = self._check_rows({"defender": "Defender"}, now)
            if has:
                # A ring like the other cards, and what's true of every device underneath (owner, 24 Dec: "prettier")
                items = [{"state": {"red": "crit", "amber": "warn"}.get(r["tone"], "ok")} for r in rows]
                defs = [((self.hosts.get(r["key"]).agent_report or {}).get("checks") or {}).get("defender") or {}
                        for r in rows if self.hosts.get(r["key"])]
                ages = [d.get("signature_age_days") for d in defs if isinstance(d.get("signature_age_days"), int)]

                def scanned(d):
                    try:
                        t = datetime.fromisoformat(str(d.get("quick_scan_end") or d.get("full_scan_end") or "").replace("Z", "+00:00")).timestamp()
                    except ValueError:
                        return False
                    return now - t <= 7 * DAY
                total = len(defs)
                facts = [{"name": "Definitions updated today", "right": f"{sum(1 for a in ages if a == 0)} of {total}"},
                         {"name": "Definitions 1 to 7 days old", "right": str(sum(1 for a in ages if 1 <= a <= 7))},
                         {"name": "Quick scan in the last 7 days", "right": f"{sum(1 for d in defs if scanned(d))} of {total}"},
                         {"name": "Real-time protection on", "right": f"{sum(1 for d in defs if d.get('realtime') is not False)} of {total}",
                          "tone": "red" if any(d.get("realtime") is False for d in defs) else ""}]
                card = ovlib.ring([["crit", "Needs attention", "red"], ["warn", "Warnings", "amber"], ["ok", "Protected", "green"]],
                                  ["ok"], items, "protected", "devices", [r for r in rows if r["tone"] != "green"] + facts)
                card["all"] = rows
                out["defender"] = card
            else:
                out["defender"] = None

        if "email" in want or "firewall" in want:
            fws = [h.key for h in hosts if (self.fw.has(h.key) if getattr(self, "fw", None) else {})]
        if "email" in want:
            m = self.fw.last_day("mail", now, fws) if fws else None
            if m is not None and (m["total"] or any(self.fw.has(k).get("mail") for k in fws)):
                virus = sum(n for t, n in m["types"].items() if "virus" in t.lower())
                rows = [{"key": x["host"], "name": x["what"] if detail else "A sender",
                         "small": f"to {x['to']} {'person' if x['to'] == 1 else 'people'} · {'Virus' if 'virus' in x['type'].lower() else 'Spam'}"
                         + (f" · “{x['subjects'][0]}”" + (f" and {len(x['subjects']) - 1} more" if len(x["subjects"]) > 1 else "") if x.get("subjects") else ""),
                         "right": str(x["count"]), "tone": "red" if "virus" in x["type"].lower() else "",
                         # opens the firewall's Email log, searched for this sender (owner, 26 Dec), not its Overview
                         "logs": "mail", "q": x["what"] or ""} for x in m["top"]] if detail else []
                out["email"] = {"kind": "stats", "big": [[f"{m['total'] - virus:,}", "spam", ""], [str(virus), "viruses", "red" if virus else ""]],
                                "bars": ovlib.hours(m["times"], now), "rows": rows}
            else:
                out["email"] = None
        if "firewall" in want:
            a = self.fw.last_day("attack", now, fws) if fws else None
            if a is not None and (a["total"] or any(self.fw.has(k).get("attack") for k in fws)):
                rows = [{"key": x["host"], "name": x["what"] + (f" ({x['country']})" if x.get("country") else ""),
                         "small": f"{x['type']}: {x['msg']}"[:120] + (f" · to {x['dst']}" if x.get("dst") else ""), "right": str(x["count"]),
                         "logs": "attack", "q": x["what"] if x["what"] != "?" else ""}
                        for x in a["top"]] if detail else []
                out["firewall"] = {"kind": "stats", "big": [[f"{a['types'].get('IPS', 0):,}", "IPS", ""], [f"{a['types'].get('WAF', 0):,}", "web attacks", ""]],
                                   "bars": ovlib.hours(a["times"], now), "rows": rows}
            else:
                out["firewall"] = None

        if "power" in want:
            rows, has = [], False
            for h in hosts:
                for i in (getattr(h, "snmp_items", None) or []) + (getattr(h, "ilo_items", None) or []):
                    if not ovlib.HARDWARE.search(f"{i.get('what') or ''} {i.get('detail') or ''}"):
                        continue   # ports, VPN tunnels and printer supplies have cards of their own
                    has = True
                    if i.get("level") in ("crit", "warn") and not i.get("acked") and not i.get("ignored"):
                        rows.append({"key": h.key, "name": h.name, "small": f"{i.get('what') or ''} {i.get('detail') or ''}".strip()[:160],
                                     "tag": "fault" if i["level"] == "crit" else "warning", "tone": "red" if i["level"] == "crit" else "amber"})
                d = getattr(h, "snmp_data", None) or {}
                if (d.get("ups") or d.get("dell") or d.get("nas")) and not getattr(h, "snmp_items", None):
                    has = True
            crows, chosts = self._check_rows({"hardware": "Hardware", "temps": "Temperature", "storage": "Storage"}, now)
            has = has or bool(chosts)
            rows += [r for r in crows if r["tone"] != "green"]
            out["power"] = {"kind": "rows", "rows": ovlib.worst_first(rows),
                            "empty": "No hardware faults, and every UPS on mains"} if has else None

        if "printers" in want:
            rows = []
            for h in hosts:
                prn = (getattr(h, "snmp_data", None) or {}).get("printer") or {}
                for x in prn.get("supplies") or []:
                    if x.get("pct") is None or x.get("receptacle"):
                        continue
                    pct = x["pct"]
                    lim = int(self.opts.get("printer_supply_warn", 10))
                    rows.append({"key": h.key, "name": f"{h.name} {x.get('colour') or ''} {x.get('type') or x.get('name') or ''}".replace("  ", " ").strip(),
                                 "small": (x.get("name") or "")[:80], "meter": pct, "right": f"{pct}%",
                                 "tone": "red" if pct <= max(1, lim // 2) else "amber" if pct <= lim else "green"})
            rows.sort(key=lambda r: r["meter"])
            out["printers"] = {"kind": "rows", "rows": rows} if rows else None

        if "dhcp" in want:
            rows = []
            for h in agent_hosts:
                for sc in (h.agent_report.get("checks") or {}).get("dhcp") or []:
                    if not isinstance(sc, dict) or not sc.get("active", True) or sc.get("in_use_pct") is None:
                        continue
                    pct = round(float(sc["in_use_pct"]))
                    rows.append({"key": h.key, "name": f"{sc.get('scope') or ''} {sc.get('name') or ''}".strip(), "check": "dhcp",
                                 "small": f"{h.name} · {sc.get('free', 0)} free", "meter": pct, "right": f"{pct}%",
                                 "tone": "red" if pct >= 95 else "amber" if pct >= 85 else "blue" if pct >= 50 else "green"})
            rows.sort(key=lambda r: -r["meter"])
            out["dhcp"] = {"kind": "rows", "rows": rows} if rows else None

        if "vpn" in want:
            items = []
            for h in hosts:
                for v in ((getattr(h, "snmp_data", None) or {}).get("vpn") or {}).get("tunnels") or []:
                    if not v.get("active"):
                        continue
                    st = "up" if v.get("up") else "partial" if v.get("partial") else "down"
                    items.append({"key": h.key, "name": v.get("name") or "?", "small": f"{h.name} · {v.get('type') or 'VPN'} · {v.get('status') or ''}".strip(" ·"),
                                  "state": st, "tone": {"up": "green", "partial": "amber", "down": "red"}[st]})
            out["vpn"] = ovlib.ring([["down", "Down", "red"], ["partial", "Partly up", "amber"], ["up", "Up", "green"]], ["up"], items,
                                    "up", "tunnels", ovlib.worst_first([i for i in items if i["state"] != "up"]))
            if out["vpn"]:
                out["vpn"]["all"] = ovlib.worst_first(items)
        return {k: out.get(k) for k in want if k in out}

    @staticmethod
    def _ago(secs: float) -> str:
        secs = max(0, int(secs))
        return f"{secs // 86400} days" if secs >= 2 * 86400 else f"{secs // 3600} hours" if secs >= 7200 else f"{max(1, secs // 60)} min"

    def uptime_range(self, rng: str, now: float | None = None) -> list[dict]:
        """See _uptime_range: one at a time, so dashboards opening together share the work instead of each doing it."""
        with _UPTIME_LOCK:
            return Monitor._uptime_range(self, rng, now)

    def _uptime_range(self, rng: str, now: float | None = None) -> list[dict]:
        """Every device's uptime together, as the Overview's line: hour by hour for "24h" (this hour so far last), day
        by day for "7d" and "30d" (today so far last). Time up over time up or down, so a device that's often off
        doesn't count for more. Worked out at most every WEEK_CACHE seconds (5 minutes for 24 hours), from the same
        history as each device's 24-hour uptime. Each point: {"day": "YYYY-MM-DD", or "YYYY-MM-DDTHH:00" (UTC) for
        an hour, "pct": or None with no history then}."""
        now = now or time.time()
        caches = getattr(self, "_uptime_cache", None)
        if caches is None:
            caches = self._uptime_cache = {}
        hit = caches.get(rng)
        keep = 300 if rng == "24h" else self.WEEK_CACHE
        if hit and now - hit[0] < (keep if hit[1][-1]["pct"] is not None else 60):   # nothing yet this hour or day: soon again
            return hit[1]
        if rng == "24h":
            top = int(now // 3600) * 3600   # this hour (whole-hour time zones; hours are shown in the browser's own)
            bounds = [(top - i * 3600, min(now, top - i * 3600 + 3600), datetime.fromtimestamp(top - i * 3600, timezone.utc).strftime("%Y-%m-%dT%H:00"))
                      for i in range(23, -1, -1)]
        else:
            n = 30 if rng == "30d" else 7
            tz = TZ or ZoneInfo("UTC")
            today = datetime.fromtimestamp(now, tz).replace(hour=0, minute=0, second=0, microsecond=0)
            days = [(today - timedelta(days=i)) for i in range(n - 1, -1, -1)]
            bounds = [(d.timestamp(), min(now, (d + timedelta(days=1)).timestamp()), d.strftime("%Y-%m-%d")) for d in days]
        up = [0.0] * len(bounds)
        down = [0.0] * len(bounds)
        # Hours and days that are over don't change, so each device's are kept and only the rest worked out again
        # (1.134, owner 14 Dec: the dashboard took 10-15 s to open while this ran). Kept until History is cleared.
        done = getattr(self, "_uptime_done", None)
        gen = getattr(self.store, "cleared", 0)
        if done is None or getattr(self, "_uptime_gen", 0) != gen:
            done = self._uptime_done = {}
            self._uptime_gen = gen
        for key in list(self.hosts):
            kept = done.setdefault(key, {})
            first = next((i for i, (a, b, _d) in enumerate(bounds) if (a, b) not in kept), len(bounds))
            fresh = {}
            if first < len(bounds):
                rows = self.store.rows(key, bounds[first][0] - self.max_gap)
                for (a, b, _d), got in zip(bounds[first:], bucket_coverage(rows, bounds[first:], self.max_gap)):
                    fresh[(a, b)] = tuple(got)
                    if b <= now - 60:   # over (a minute's grace for the last checks to be saved): kept
                        kept[(a, b)] = tuple(got)
            for i, (a, b, _d) in enumerate(bounds):
                u, dn = kept.get((a, b)) or fresh.get((a, b)) or (0.0, 0.0)
                up[i] += u
                down[i] += dn
        oldest = now - 32 * 86400
        for key in list(done):
            if key not in self.hosts:
                del done[key]
            else:
                for k in [k for k in done[key] if k[1] < oldest]:
                    del done[key][k]
        out = [{"day": d, "pct": round(100.0 * up[i] / (up[i] + down[i]), 2) if up[i] + down[i] > 0 else None}
               for i, (_a, _b, d) in enumerate(bounds)]
        caches[rng] = (now, out)
        return out

    async def uptime_loop(self) -> None:
        """The Overview's uptime line worked out just after start and every few minutes after, so a dashboard opening
        finds it ready instead of waiting for it (1.134)."""
        await asyncio.sleep(20)
        while True:
            try:
                await asyncio.to_thread(self.uptime_all)
            except Exception as e:  # noqa: BLE001  (tried again next time)
                log.debug("Overview uptime: %s", e)
            await asyncio.sleep(240)

    def uptime_all(self, now: float | None = None) -> dict:
        """The Overview's uptime box: each range History keeps enough for (24 hours always), and its line."""
        hist = int(self.opts.get("history_days") or 7)
        ranges = [r for r, need in self.UPTIME_RANGES.items() if need <= max(1, hist)]
        return {"ranges": ranges, **{r: self.uptime_range(r, now) for r in ranges}}

    def _quiet(self, tag: str | None) -> bool:
        """Notifications for a device set to never alert are dropped here, in one place.
        Every per-computer tag is ping_monitor_<key> or ping_monitor_<key>__<what>."""
        if not tag or not tag.startswith("ping_monitor_"):
            return False
        h = self.hosts.get(tag[len("ping_monitor_"):].split("__")[0])
        return bool(h and h.no_alerts)

    @staticmethod
    def _email_cat(s: "Service") -> str:
        """Which email category (Settings, Email alerts) a check's alerts belong to."""
        if s.kind == "agent":
            k = s.key.removeprefix("agent_")
            return "backups" if k == "backups" else "security" if k in SECURITY_CHECKS else "agents"
        return "network" if s.kind in ("snmp", "syslog", "vpn", "ilo") else "services"

    async def notify(self, title: str, message: str, tag: str | None = None, critical: bool = False,
                     level: str | None = None, cat: str | None = None) -> None:
        """critical: sent to the Home Assistant app as a critical alert, which gets through a silenced
        phone (a device marked Critical, for problems only, never "back up").
        level, for email: red (emailed now), ok (back up), amber or event (in the daily summary), info.
        Left out, it's ok for a 🟢 title, info for ⬆️, else red."""
        if level is None:
            level = "ok" if title.startswith("🟢") else "info" if title.startswith("⬆") else "red"
        if self._quiet(tag):
            if level == "ok":
                self.note_red(level, tag)  # set never to alert since it went red: it's still over
            return
        self.note_red(level, tag)
        if tag and level == "red":
            self.alerts_open.raised(tag, title, message, critical)
        elif tag and level == "ok":
            self.alerts_open.closed(tag)
        self.email.alert(title, message, level, cat, tag)
        for svc in self.opts.get("notify_services") or []:
            svc = svc.strip().removeprefix("notify.")
            if not svc:
                continue
            payload = {"title": title, "message": message}
            # Companion app extras. Only sent to mobile_app_* services, since other
            # notify platforms (email, Telegram...) may reject unknown data keys.
            if svc.startswith("mobile_app_"):
                data = {"group": "Rollcall", "channel": "Rollcall"}
                if self.click_url:
                    data["clickAction"] = self.click_url  # Android
                    data["url"] = self.click_url          # iOS
                if tag:
                    data["tag"] = tag  # newer alert for the same thing replaces older
                    if level == "red":   # an Acknowledge button (1.144): stops it escalating, and shows who saw it
                        data["actions"] = [{"action": esclib.action_for(tag), "title": "Acknowledge"}]
                if critical:
                    # iPhone: a critical alert plays even when muted or on Do Not Disturb.
                    data["push"] = {"sound": {"name": "default", "critical": 1, "volume": 1.0}, "interruption-level": "critical"}
                    # Android: delivered at once and played on the alarm stream, so it sounds on silent.
                    data.update(ttl=0, priority="high", channel="alarm_stream")
                payload["data"] = data
            await self.ha.service("notify", svc, payload)
        self.voice_alert(title, tag, level)

    # -- Acknowledge and escalate (escalate.py, 1.144) ----------------------------------------------------------------
    def tag_red(self, tag: str) -> bool:
        """The alert behind a notification tag is still a problem: its device down, or (for a check's tag) its device
        degraded or down. Paused, back up, or removed: not."""
        rest = tag.removeprefix("ping_monitor_")   # <device>, or <device>__<check>[__<what>] (svc_key)
        h = self.hosts.get(rest.split("__")[0])
        if not h:
            return False
        if "__" not in rest:
            return h.status == RED
        if h.status in (MAINT, UNKNOWN) or h.maint_until:
            return False
        want = "__".join(rest.split("__")[:2])
        s = next((x for x in h.services + h.agent_checks if svc_key(h, x) == want), None)
        return s.status == RED if s else h.status in (RED, DEGRADED)

    async def escalate_due(self, now: float) -> None:
        for tag in [t for t in self.alerts_open.open if not self.tag_red(t)]:
            self.alerts_open.closed(tag)
        minutes, to = int(self.opts.get("escalate_minutes") or 0), [x.strip().removeprefix("notify.") for x in self.opts.get("escalate_services") or [] if x.strip()]
        if not to:
            return
        for tag, a in self.alerts_open.due(minutes, now):
            a["escalated"] = now
            self.alerts_open.save()
            log.info("Escalating (not acknowledged in %d min): %s", minutes, a["title"])
            for svc in to:
                payload = {"title": f"⏫ {a['title']}", "message": f"{a['message']}\n\nNobody has acknowledged this in {minutes} minutes."}
                if svc.startswith("mobile_app_"):
                    data = {"group": "Rollcall", "channel": "Rollcall", "tag": tag, "actions": [{"action": esclib.action_for(tag), "title": "Acknowledge"}]}
                    if self.click_url:
                        data["clickAction"] = self.click_url
                        data["url"] = self.click_url
                    if a.get("critical"):
                        data["push"] = {"sound": {"name": "default", "critical": 1, "volume": 1.0}, "interruption-level": "critical"}
                        data.update(ttl=0, priority="high", channel="alarm_stream")
                    payload["data"] = data
                await self.ha.service("notify", svc, payload)

    async def ack_alerts(self, tags: list[str], by: str) -> int:
        """Acknowledged (from the phone, or the dashboard): no escalation, and each phone's notification says who."""
        done = 0
        for tag in tags:
            a = self.alerts_open.ack(tag, by)
            if not a:
                continue
            done += 1
            log.info("%s acknowledged: %s", by, a["title"])
            when = time.strftime("%H:%M", time.localtime(a["acked_at"]))
            for svc in {x.strip().removeprefix("notify.") for x in list(self.opts.get("notify_services") or []) + (list(self.opts.get("escalate_services") or []) if a.get("escalated") else []) if x.strip()}:
                if svc.startswith("mobile_app_"):   # the same tag replaces the alert, without its button
                    await self.ha.service("notify", svc, {"title": f"✔ {a['title']}", "message": f"Acknowledged by {by} at {when}.",
                                                          "data": {"group": "Rollcall", "channel": "Rollcall", "tag": tag}})
        return done

    async def phone_actions_loop(self) -> None:
        """The Home Assistant app's notification buttons: Acknowledge comes back as a mobile_app_notification_action event."""
        if not self.ha.enabled:
            return
        wait = 5
        while True:
            try:
                async with self.ha.session.ws_connect(HA_WS, timeout=10, heartbeat=30, max_msg_size=4 * 1024 * 1024) as ws:
                    msg = await ws.receive_json(timeout=10)
                    if msg.get("type") == "auth_required":
                        await ws.send_json({"type": "auth", "access_token": SUPERVISOR_TOKEN})
                        msg = await ws.receive_json(timeout=10)
                    if msg.get("type") != "auth_ok":
                        raise RuntimeError(msg.get("message") or msg.get("type"))
                    await ws.send_json({"id": 1, "type": "subscribe_events", "event_type": "mobile_app_notification_action"})
                    wait = 5
                    async for m in ws:
                        if m.type != WSMsgType.TEXT:
                            continue
                        ev = (json.loads(m.data) or {}).get("event") or {}
                        tag = esclib.tag_from_action((ev.get("data") or {}).get("action"))
                        if not tag:
                            continue
                        uid = (ev.get("context") or {}).get("user_id") or ""
                        by = await self.ha_user_name(uid) or "someone on the Home Assistant app"
                        await self.ack_alerts([tag], by)
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                log.debug("Phone notification buttons: %s (trying again)", err)
            await asyncio.sleep(wait)
            wait = min(wait * 2, 300)

    async def ha_user_name(self, uid: str) -> str:
        if not uid:
            return ""
        users = await self.ha.list_users() or []
        u = next((x for x in users if x.get("id") == uid), None)
        return str((u or {}).get("name") or (u or {}).get("username") or "")

    # -- Voice announcements (voice.py) ------------------------------------
    def voice_alert(self, title: str, tag: str | None, level: str) -> None:
        """An alert to say on the speakers, if its device is one chosen for them, it's a problem (or a recovery, if
        chosen) and it's within the hours set. Gathered for a few seconds, so several at once are one announcement."""
        if not self.opts.get("voice_targets") or not tag or not tag.startswith("ping_monitor_"):
            return
        h = self.hosts.get(tag[len("ping_monitor_"):].split("__")[0])
        if not h or not h.voice or h.no_alerts:
            return
        ok = level == "ok" or title.startswith(("🟢", "✅"))
        if (ok and not self.opts.get("voice_recovery")) or (not ok and level != "red") or not voicelib.allowed(self.opts):
            return
        self.voice_q.append(voicelib.spoken(title, ok))
        if not self._voice_task or self._voice_task.done():
            self._voice_task = asyncio.create_task(self._voice_later())

    async def _voice_later(self) -> None:
        await asyncio.sleep(voicelib.GATHER)
        items, self.voice_q = self.voice_q, []
        text = voicelib.sentence(items)
        if text:
            await self.announce(text)

    async def announce(self, text: str, targets: list | None = None) -> dict:
        """Say something on each speaker: {target: None if it went, else why not}."""
        out = {}
        for t in targets if targets is not None else self.opts.get("voice_targets") or []:
            call = voicelib.call_for(t, text, str(self.opts.get("voice_tts") or "").strip())
            if not call:
                out[t] = "a media player needs the text-to-speech entity set" if str(t).startswith("media_player.") else "not a speaker Rollcall knows"
                continue
            out[t] = await self.ha.run_service(*call)
            if out[t]:
                log.warning("Couldn't announce on %s: %s", t, out[t])
        return out

    # -- Agents ------------------------------------------------------------
    LEVEL_STATUS = {agentlib.OK: GREEN, agentlib.WARN: AMBER, agentlib.CRIT: RED}

    # -- Built-in HTTPS for agents (agenttls.py) ----------------------------------
    def tls_builtin(self) -> bool:
        """Rollcall's own HTTPS is on (and the agent port isn't HTTPS with your own certificate instead)."""
        return AGENT_TLS.on and not self.opts.get("agent_ssl")

    def tls_hosts(self) -> set[str]:
        """The addresses agents reach Rollcall by over plain HTTP: the certificate lists them (for the router agent,
        which checks names; the others check the key)."""
        out = set()
        urls = list(self.agent_servers() or [])
        r = self.agent_route() or {}
        urls += [r.get("inside") or "", r.get("outside") or ""]
        urls += [a.get("sent_to") or "" for a in (self.agents.agents.values() if self.agents else [])]
        for u in urls:
            try:
                p = urlparse(str(u))
            except ValueError:
                continue
            if p.scheme == "http" and p.hostname:
                out.add(p.hostname.lower())
        return out

    async def tls_refresh(self) -> None:
        """New addresses turned up: remake the certificate (same key) and restart the HTTPS listener."""
        try:
            if self.tls_builtin() and await asyncio.to_thread(AGENT_TLS.ensure_cert, self.tls_hosts()) and getattr(self, "agent_listener", None):
                log.info("Agent HTTPS certificate now lists: %s", ", ".join(AGENT_TLS.names()))
                await self.agent_listener.set_builtin(True)
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't update the agent HTTPS certificate: %s", err)

    # -- Rollcall's authority with its own key (1.140, security review R6) ---------------------------------
    def ca_stale(self, agent: dict, report: dict | None = None, os_name: str | None = None) -> bool:
        """A router or firewall agent with Rollcall's authority built in, but not the authorities it should trust now."""
        report = report or {}
        if not AGENT_TLS.on or (os_name or agent_os_key(agent, report)) not in SH_SCRIPTS:
            return False
        has_ca = report.get("tls_ca") if "tls_ca" in report else agent.get("tls_ca")
        cid = report.get("tls_ca_id") if "tls_ca_id" in report else agent.get("tls_ca_id")
        return bool(has_ca) and (cid or "") != AGENT_TLS.ca_id()

    def ca_waiting(self) -> list[dict]:
        """Router and firewall agents that don't yet trust Rollcall's new authority (only while it's moving)."""
        if not AGENT_TLS.on or AGENT_TLS.ca_phase != "both":
            return []
        out = []
        for a in (self.agents.agents.values() if self.agents else []):
            if self.ca_stale(a):
                # Follows by itself only if it can check an update and updates are on for it (owner, 24 Dec: a
                # pfSense with firewall updates off was listed as able to, and was stranded by Move now)
                can = bool(a.get("usign") or a.get("sigcheck"))
                on = bool((self.agent_settings.get("auto_update") or {}).get(agent_os_key(a))) or a["id"] in set(self.agent_settings.get("update_now") or [])
                out.append({"id": a["id"], "name": a.get("hostname") or "?", "can_update": can and on, "updates_off": can and not on})
        return sorted(out, key=lambda x: x["name"].lower())

    async def ca_check(self, force: bool = False) -> bool:
        """Move to the new authority once no router or firewall agent is left trusting only the old one (or when an
        admin says so). Windows and Linux agents check the HTTPS key, which stays, so they notice nothing."""
        if not AGENT_TLS.on or AGENT_TLS.ca_phase != "both" or getattr(self, "_ca_switching", False):
            return False
        if not force and self.ca_waiting():
            return False
        self._ca_switching = True   # (several reports can ask at once)
        try:
            await asyncio.to_thread(AGENT_TLS.switch_ca)
        finally:
            self._ca_switching = False
        log.info("Agent HTTPS: Rollcall's certificate now comes from its authority with its own key%s",
                 " (an admin chose to switch now)" if force else "")
        await self.tls_refresh()
        return True

    TLS_ACTIVE_DAYS = 2      # an agent quiet for longer can't be judged: listed, but it doesn't hold the prompt back
    TLS_LOST_AFTER = 30 * 60  # after plain HTTP goes off, an agent that was reporting and hasn't since: say so

    def tls_readiness(self, now: float | None = None) -> dict:
        """Which agents have actually reported over Rollcall's own HTTPS (judged by the listener each report came in
        on, so one behind a reverse proxy that forwards to plain HTTP counts as plain HTTP), for the prompt to turn
        plain HTTP off and the warning before it's turned off. Active: reported in the last TLS_ACTIVE_DAYS days."""
        now = now or time.time()
        out = {"https": [], "http": [], "unknown": [], "quiet": [], "lost": [], "no_tls": []}
        off_at = float(AGENT_TLS.state.get("plain_off_at") or 0)
        for a in (self.agents.agents.values() if self.agents else []):
            name = a.get("hostname") or "?"
            last = float(a.get("last_report") or 0)
            # Not one whose last report already came over HTTPS: it's only switched off (owner, 11 Dec: servers that
            # are off in the day were listed as maybe still needing plain HTTP)
            if off_at and not AGENT_TLS.plain_http and last < off_at and last > off_at - self.TLS_ACTIVE_DAYS * 86400 \
                    and now > off_at + self.TLS_LOST_AFTER and a.get("via") not in ("https", "own_cert"):
                out["lost"].append(name)
            if now - last > self.TLS_ACTIVE_DAYS * 86400:
                out["quiet"].append(name)
                continue
            via = a.get("via")
            if a.get("tls_capable") is False and via not in ("https", "own_cert"):
                out["no_tls"].append(name)  # a router without TLS support: it can only ever use plain HTTP
                continue
            out["https" if via in ("https", "own_cert") else "http" if via == "http" else "unknown"].append(name)
        for k in out:
            out[k].sort(key=str.lower)
        out["ready"] = bool(out["https"]) and not out["http"] and not out["unknown"] and not out["no_tls"]
        return out

    def sig_serial(self, servers, route, tls) -> int:
        """A number that goes up whenever what agents are told (addresses, route, HTTPS) changes, and never down: the
        time of the change, kept with the HTTPS settings (so in backups)."""
        fp = hashlib.sha256(json.dumps([servers, route, tls], sort_keys=True, default=str).encode()).hexdigest()
        st = AGENT_TLS.state
        if st.get("serial_fp") != fp or not st.get("serial"):
            AGENT_TLS.set(serial=max(int(st.get("serial") or 0) + 1, int(time.time())), serial_fp=fp)
        return int(AGENT_TLS.state["serial"])

    def tls_reply(self, agent: dict) -> dict:
        """For the reply to a report: the HTTPS port and key, signed with the update key agents already trust, so
        it can't be changed on the way (the router agent, which can't check signatures, needs the authority built in)."""
        port = getattr(self, "tls_public_port", AGENT_HTTPS_PORT)
        if not self.tls_builtin() or not port:
            return {}  # off, or its port isn't mapped (Configuration → Network): agents stay as they are
        out = {"tls": {"port": int(port), "pin": AGENT_TLS.pin()}}
        try:
            out["tls_sig"] = SIGNER.sign(agenttls.tls_text(int(port), AGENT_TLS.pin()))
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign the agent HTTPS details: %s", err)
            return {}
        # The router agent got the certificate itself here until 1.132, and trusted the first it was sent; someone on
        # the way could send their own (security review F-04). It now moves to HTTPS only with the authority built in
        return out

    # -- Messages to users' screens (messages.py) ---------------------------------
    MSG_ACK_AFTER = float(os.environ.get("PM_MSG_ACK_AFTER") or agentlive.RUN_GAP + 5)   # then "shown" comes back

    async def messages_now(self, keys: list[str]) -> int:
        """A message just sent: ask each device's agent service to run now, so it's shown within a minute rather
        than at the next report (owner, 10 Dec). Returns how many were asked."""
        n = 0
        for key in keys:
            h = self.hosts.get(key)
            if h and await self.live_run(h, force=True):
                n += 1
        return n

    def messages_follow_up(self, agent: dict) -> None:
        """A message went out in this reply: a device with its agent service runs again a minute later, so its
        "shown" comes back then rather than with the next report, up to 5 minutes on."""
        h = self.hosts.get(agent.get("host_key") or "")
        if not h or agentlive.state(self.live.get(agent.get("id") or ""), time.time())[0] != "live":
            return
        # Once in 10 minutes at most: a message waiting for someone to sign in goes out with every report
        follow = self.__dict__.setdefault("_msg_follow", {})
        if time.time() - follow.get(agent.get("id"), 0) < 600:
            return
        follow[agent.get("id")] = time.time()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        loop.call_later(self.MSG_ACK_AFTER, lambda: asyncio.ensure_future(self.live_run(h, force=True)))

    def messages_for(self, agent: dict) -> list[dict]:
        """What this agent's device should show now, signed, for the reply to its report (empty unless the
        messages option is on and an admin has included the device)."""
        if not self.opts.get("messages") or agent.get("os_family") not in ("windows", "linux") or agent.get("agent_kind") == "sh":
            return []
        out = []
        for m in self.messages.pending(agent.get("host_key") or ""):
            try:
                out.append({"id": m["id"], "text": m["text"], "expires": int(m["expires"]), "sig": SIGNER.sign(msglib.signed_text(m))})
            except Exception as err:  # noqa: BLE001
                log.warning("Couldn't sign a message: %s", err)
        return out[:3]

    def fix_sent(self, key: str, seen: float | None = None) -> dict:
        """The latest Turn on for each fix on this device (1.135, owner 17 Dec: pressed it and nothing showed), for
        its row: {fix: {state, at, by, detail}}. Cancelled ones are left out. A done Undo after it clears it, and a done
        one that a report at least 15 minutes later (seen) still shows off is "off_again", e.g. after an in-place
        upgrade, so Turn on shows again (owner 18 Dec). Secure Boot is left as done: Windows takes restarts."""
        out, undone = {}, set()
        for a in self.actions.for_device(key):              # newest first
            f = a.get("fix")
            if not f or f in out or f in undone or a["state"] == "cancelled" or a["action"] not in actlib.FIX_ACTIONS:
                continue
            if a["action"] == "fix_undo":
                if a["state"] == "done":
                    undone.add(f)
                continue
            at = a.get("updated") or a.get("at")
            state = a["state"]
            if state == "done" and f != "secure_boot" and seen and at and seen - at > 900:
                state = "off_again"
            out[f] = {"state": state, "at": at, "by": a.get("by") or "", "detail": a.get("detail") or ""}
        return out

    def fixes_turned_on(self, key: str) -> list[dict]:
        """Fixes turned on from Rollcall on this device and not undone since (1.135): for its Undo buttons."""
        out = {}
        for a in reversed(self.actions.for_device(key)):     # oldest first
            if a["action"] in actlib.FIX_ACTIONS and a["state"] == "done" and a.get("fix") in patchfix.BY_KEY:
                if a["action"] == "fix_on":
                    out[a["fix"]] = {"fix": a["fix"], "title": patchfix.BY_KEY[a["fix"]]["title"], "by": a.get("by") or "",
                                     "at": a.get("updated") or a.get("at"), "detail": a.get("detail") or "",
                                     "undo": a["fix"] not in actlib.NO_UNDO}
                else:
                    out.pop(a["fix"], None)
        return list(out.values())

    def _dc_health_in(self, agent: dict, payload, rid: str, now: float) -> None:
        """A DC's health check results (1.138): kept with the outcome worked out, and the action's line set to it.
        The agent sends the output once; if Rollcall hasn't got a run it says it has, the reply asks for it again."""
        key = agent["host_key"]
        if isinstance(payload, dict) and payload.get("id") and payload.get("gz"):
            rid = str(payload["id"])[:32]
            try:
                raw = dchlib.unpack(payload)
            except (ValueError, OSError, EOFError) as err:
                log.warning("%s: couldn't read its DC health checks: %s", agent.get("hostname"), err)
                self.want_dch.add(agent.get("id") or "")
                return
            act = next((a for a in self.actions.items if a["id"] == rid), None)
            run = self.dch.add(key, rid, float(payload.get("at") or now), raw, by=(act or {}).get("by") or "")
            self.want_dch.discard(agent.get("id") or "")
            if act:
                act.update(state="done", detail=run["summary"][:300], updated=now)
                self.actions.save()
            log.info("%s: DC health checks: %s", agent.get("hostname"), run["summary"])
        elif rid and not self.dch.has(key, rid):
            self.want_dch.add(agent.get("id") or "")

    def deploy_props(self, a: dict) -> str | None:
        """A step's install options (1.146), read at the moment of sending: "" for none, None if they've gone."""
        ref = str(a.get("props_ref") or "")
        if not ref:
            return ""
        v = self.deploy_secrets.get(ref)
        return v or None

    def actions_for(self, agent: dict, via: str = "") -> dict:
        """For the reply to a report: the actions waiting for this device, each signed and bound to it, and the ids
        of any withdrawn (so an agent holding one it hasn't started drops it). Empty with the option off. Your own
        installers and install options (1.146) only go in a reply over Rollcall's HTTPS: until then they wait."""
        if not self.opts.get("agent_actions") or not actlib.agent_can(agent) or not agent.get("host_key"):
            return {}
        self.actions.expire()
        dev = actlib.device_tag(agent.get("token_hash"))
        out = []
        for a in self.actions.pending(agent["host_key"]):
            try:
                if a.get("props_ref") or a["action"] == "pkg_install":
                    if via not in ("https", "own_cert"):
                        continue   # not over plain HTTP: it waits for a report over HTTPS
                props = self.deploy_props(a)
                if props is None:
                    self.actions.cancel(a["id"])   # its install options were cleared: not sent without them
                    continue
                out.append({"id": a["id"], "action": a["action"], "mode": a["mode"], "warn": int(a.get("warn") or 0),
                            "expires": int(a["expires"]), "sig": SIGNER.sign(actlib.signed_text(a, dev, props)),
                            **({k: a.get(k) or "" for k in actlib.APP_FIELDS} if a["action"] in actlib.INSTALLS else {}),
                            **({"mst": a["mst"]} if a.get("mst") else {}), **({"props": props} if props else {}),
                            **({k: a.get(k) or "" for k in actlib.UNINSTALL_FIELDS} if a["action"] == "app_uninstall" else {}),
                            **({k: a.get(k) or "" for k in actlib.WP_FIELDS} if a["action"] == "wp_update" else {}),
                            **({"fix": a.get("fix") or ""} if a["action"] in actlib.FIX_ACTIONS else {}),
                            **({"tests": list(a.get("tests") or [])} if a["action"] == "dc_health" else {})})
            except Exception as err:  # noqa: BLE001
                log.warning("Couldn't sign an action: %s", err)
        res = {"actions": out} if out else {}
        gone = self.actions.cancelled_ids(agent["host_key"])
        if gone:
            res["actions_cancel"] = gone
        return res

    # -- Self Service (1.141, owner 22 Dec): selfservice.py has the rules --------------------------------------------
    SS_MIN_AGENT = "2.1.0"

    def ss_host(self, agent: dict):
        return self.hosts.get(agent.get("host_key") or "") if agent.get("host_key") else None

    def self_service_why(self, agent: dict) -> str:
        """'' when this agent's computer gets Self Service, else why not, in words."""
        h = self.ss_host(agent)
        if not h:
            return "not on the dashboard"
        if actlib.agent_os(agent) != "windows":
            return "only for Windows workstations"
        if actlib._ver(agent.get("agent_version")) < actlib._ver(self.SS_MIN_AGENT):
            return f"its agent needs {self.SS_MIN_AGENT} or later (it updates itself)"
        return sslib.why_not(self.ss.cfg, h.agent_report, h.key, h.name, h.group or "")

    def self_service_for(self, agent: dict) -> dict:
        """For the reply to a report from a Windows agent 2.1.0 on: on (signed), what its user can fix, its tools and
        software, and one signed, single-use offer per action allowed; or off, so the agent takes the tray program off."""
        if actlib.agent_os(agent) != "windows" or actlib._ver(agent.get("agent_version")) < actlib._ver(self.SS_MIN_AGENT):
            return {}
        h, why = self.ss_host(agent), self.self_service_why(agent)
        if why or not h:
            return {"self_service": {"on": False}}
        cfg, now, dev = self.ss.cfg, time.time(), actlib.device_tag(agent.get("token_hash"))
        allow = set(cfg.get("allow") or [])
        report = h.agent_report or {}
        latest = self.browser_latest()
        stuck = set(agentlib.browsers_stuck(report, now))
        old = [b["name"] for b in (report.get("checks") or {}).get("browsers") or []
               if isinstance(b, dict) and b.get("name") in latest
               and actlib._ver(b.get("version")) < actlib._ver((latest.get(b["name"]) or {}).get("version"))]
        found = (self.secret_findings(agent.get("id")) or {}).get("findings") or []
        presses = self.ss.presses.get(h.key) or []
        # Browsers whose own updates are off by policy: IT delivers them through Software Center (owner, 24 Dec)
        sc_browsers = {b.get("name") for b in (report.get("checks") or {}).get("browsers") or []
                       if isinstance(b, dict) and b.get("policy") == 0}
        items = sslib.issues(report, h.__dict__.get("ss_checks") or [], found, now, h.__dict__.get("reboot_since"),
                             sorted(stuck | set(old)), sc_browsers, sslib.kept_files(presses))
        checked = float(agent.get("apps_checked") or 0)
        offers = []

        def offer(kind, extra=None, issue=""):
            o = sslib.new_offer(kind, now, extra)
            o["sig"] = SIGNER.sign(actlib.signed_text(o, dev))
            if issue:
                o["issue"] = issue
            offers.append(o)
            return o["id"]
        try:
            for it in items:
                wait = sslib.waiting_check(presses, it["kind"], "", checked) if it.get("kind") in ("chrome", "edge", "updates") else ""
                if wait and it["kind"] in allow:   # asked for already: no button until a check after it confirms
                    it["waiting"] = wait
                elif it.get("kind") and it["kind"] in allow and not it.get("it_told"):
                    it["offer"] = offer(it["kind"], issue=it["id"])
                elif it.get("kind") and not it.get("it_told"):
                    it.update(kind="", it_told=True, text="IT has been told and will sort it out.")
            tools = []
            for kind, title, text in sslib.TOOLS:
                if kind in allow:
                    tools.append({"kind": kind, "title": title, "text": text, "offer": offer(kind)})
            soft = []
            if "software" in allow:
                sw = self.software(agent.get("id")) or {}
                ok = {str(x).casefold() for x in self.opts.get("app_update_allow") or appupdate.DEFAULT_ALLOW} if self.opts.get("app_updates") else set()
                for it in sslib.software(sw.get("apps") or [], self.software_newer(agent.get("id")), (report.get("checks") or {}).get("mecm"), cfg, ok):
                    wait = sslib.waiting_check(presses, "app_update", it["name"], checked) if it["how"] == "app" else ""
                    if wait:   # updated (or updating): no button until the next software check confirms it
                        it.update(how="checking" if wait == "done" else "busy")
                    elif it["how"] == "app":
                        spec = self.ss_apps.get(f"{it['pkg']}|{it['to']}|{it['arch']}|{it.get('from') or ''}")
                        if spec and spec.get("error"):   # couldn't be got ready: said, and tried again later
                            it.update(how="cant")
                            self._ss_resolve(it["pkg"], it["to"], it["arch"], it.get("from") or "")
                        elif spec:
                            it["offer"] = offer("app_update", {"action": "app_update", "mode": "warn",
                                                               **{k: str(spec.get(k) or "")[:500] for k in actlib.APP_FIELDS}})
                        else:   # being fetched: offered with a later reply
                            self._ss_resolve(it["pkg"], it["to"], it["arch"], it.get("from") or "")
                            it.update(how="soon")
                    soft.append(it)
            expires = int(now + sslib.OFFER_HOURS * 3600)
            return {"self_service": {"on": True, "limit": int(cfg.get("limit") or sslib.LIMIT_DEFAULT), "expires": expires,
                                     "sig": SIGNER.sign(sslib.policy_text(dev, cfg, expires)), "issues": items,
                                     "tools": tools, "software": soft, "offers": offers}}
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign Self Service for %s: %s", agent.get("hostname"), err)
            return {}

    SS_RETRY = 6 * 3600   # a failed fetch is said, and tried again after this (owner, 24 Dec: "getting ready" for ever)

    def _ss_resolve(self, pkg: str, version: str, arch: str = "x64", have: str = "") -> None:
        """Fetch an app's installer details, for its architecture, for a later offer (once at a time, never in the
        reply's way). A failure is kept as {"error", "at"}, so the window says so rather than "getting ready"."""
        k = f"{pkg}|{version}|{arch}|{have}"
        had = self.ss_apps.get(k)
        if (k in self.ss_apps and not (had and had.get("error") and time.time() - had["at"] > self.SS_RETRY)) or len(self.ss_apps) > 500:
            return
        if had:
            had["at"] = time.time()   # one retry at a time
        self.ss_apps[k] = had if had else None

        async def go():
            try:
                async with ClientSession() as session:
                    self.ss_apps[k] = await appupdate.resolve_usable(session, pkg, version, arch, have)
            except Exception as err:  # noqa: BLE001
                log.info("Self Service: couldn't get %s %s (%s) ready to offer: %s", pkg, version, arch, err)
                self.ss_apps[k] = {"error": str(err)[:200], "at": time.time()}
        try:
            asyncio.get_running_loop().create_task(go())
        except RuntimeError:
            self.ss_apps.pop(k, None)

    def self_service_in(self, agent: dict, payload: dict, now: float) -> None:
        """What an agent says of its Self Service: the tray program's version and the presses since it last said."""
        agent["ss_tray"] = str(payload.get("tray") or "")[:20]
        new = self.ss.record(agent["host_key"], sslib.clean_presses(payload.get("presses")))
        keep = [p for p in new if p.get("kind") == "keep_files" and p.get("what")]
        if keep:   # which files the user chose to keep: new ones ask again
            found = (self.secret_findings(agent.get("id")) or {}).get("findings") or []
            for p in keep:
                files = [f for prof, f in (sslib.profile_of(x.get("path")) or ("", "") for x in found) if prof == p["what"] and f]
                if files:
                    p["files"] = sslib.files_key(files)
            self.ss.save()
        for p in new:
            log.info("%s: %s %s (Self Service)", agent.get("hostname"), p.get("user") or "the user", sslib.press_words(p))

    def self_service_view(self, h) -> dict | None:
        """A computer's Self Service for its page: whether it gets it (or why not), the tray program, its presses."""
        a = self.agents.agents.get(h.agent_id) if self.agents and h.agent_id else None
        if not a or actlib.agent_os(a) != "windows" or not sslib.is_workstation(h.agent_report):
            return None
        why = self.self_service_why(a)
        return {"why": why, "tray": a.get("ss_tray") or "", "chosen": sslib.chosen(self.ss.cfg, h.key, h.name, h.group or ""),
                "presses": [{**p, "words": sslib.press_words(p)} for p in reversed((self.ss.presses.get(h.key) or [])[-10:])]}

    def self_service_page(self) -> dict:
        """IT's Self Service page: the settings, the computers it can go on, the update gap, and what users pressed."""
        cfg, now = self.ss.cfg, time.time()
        comps, groups, gap = [], set(), {}
        for h in self.hosts.values():
            a = self.agents.agents.get(h.agent_id) if self.agents and h.agent_id else None
            if not a or actlib.agent_os(a) != "windows":
                continue
            if h.group:
                groups.add(h.group)
            ws = sslib.is_workstation(h.agent_report)
            why = self.self_service_why(a) if ws else "a server: never offered"
            comps.append({"key": h.key, "name": h.name, "group": h.group or "", "workstation": ws,
                          "chosen": sslib.chosen(cfg, h.key, h.name, h.group or ""), "why": why, "tray": a.get("ss_tray") or ""})
            if not why:
                sw = self.software(a.get("id")) or {}
                newer = self.software_newer(a.get("id"))
                sc = {str(u.get("name") or "").casefold() for u in (((h.agent_report or {}).get("checks") or {}).get("mecm") or {}).get("updates") or []
                      if isinstance(u, dict)}
                for i, app in enumerate(sw.get("apps") or []):
                    if i in newer:
                        g = gap.setdefault(str(app.get("name") or "")[:80], {"to": newer[i].get("version"), "below": 0, "in_sc": 0,
                                                                            "how": (cfg.get("apps") or {}).get(str(app.get("name") or ""), "detect")})
                        g["below"] += 1
                        g["in_sc"] += any(str(app.get("name") or "").casefold() in x for x in sc)
        recent = self.ss.recent(n=50)
        names = {h.key: h.name for h in self.hosts.values()}
        week = [p for p in recent if (p.get("at") or 0) > now - 7 * 86400]
        return {"cfg": cfg, "allow": [{"key": k, "label": v} for k, v in sslib.ALLOW], "groups": sorted(groups, key=str.casefold),
                "computers": sorted(comps, key=lambda c: c["name"].casefold()),
                "on_count": sum(1 for c in comps if not c["why"]),
                "fixed_week": sum(1 for p in week if p.get("state") == "done"),
                "failed_week": sum(1 for p in week if p.get("state") in ("failed", "refused")),
                "gap": sorted([{"name": k, **v} for k, v in gap.items()], key=lambda g: -g["below"])[:100],
                "presses": [{**p, "name": names.get(p["key"], p["key"]), "words": sslib.press_words(p)} for p in recent],
                "min_agent": self.SS_MIN_AGENT}

    async def attach_agents(self, store: AgentStore) -> None:
        """Link approved agents to dashboard entries and restore their last reports."""
        self.agents = store
        for agent in list(store.agents.values()):
            h = self.hosts.get(agent.get("host_key") or "") or self._find_host_for(agent)
            h = await self._relink_if_better(agent, h)
            if not h:
                continue
            h.agent_id = agent["id"]
            if agent.get("host_key") != h.key:
                agent["host_key"] = h.key
                store.save()
            saved = store.load_report(agent["id"])
            if saved and saved.get("report"):
                h.agent_history = saved.get("history") or h.agent_history
                await self._apply(h, agent, agentlib.normalize_report(saved["report"]), saved.get("received") or time.time(), restoring=True,
                                  failures=saved.get("failures"))  # None: saved by an older version
        n = sum(1 for h in self.hosts.values() if h.agent_id)
        if store.agents or store.pending:
            log.info("Agents: %d approved (%d on the dashboard), %d waiting for approval",
                     len(store.agents), n, len(store.pending))

    @staticmethod
    def _name_match(h: Host, agent: dict) -> bool:
        hostname = (agent.get("hostname") or "").lower()
        fqdn = (agent.get("fqdn") or "").lower()
        names = {h.name.lower(), h.host.lower(), h.host.lower().split(".")[0]}
        return bool(hostname and hostname in names) or bool(fqdn and fqdn in names)

    def _find_host_for(self, agent: dict) -> Host | None:
        """The dashboard entry for an agent: by name first, then by IP.

        Name first because a server can hold extra addresses that have their own
        entry, e.g. a DAG or failover-cluster IP on whichever node owns it. Among
        IP matches, the agent's first (primary) address wins."""
        free = [h for h in self.hosts.values() if not h.agent_id or h.agent_id == agent.get("id")]
        for h in free:
            if self._name_match(h, agent):
                return h
        for ip in agent.get("ips") or []:
            same = [h for h in free if h.host == ip or h.ip == ip]
            if len(same) == 1:   # two devices with that address (the same private range at two sites): not by address
                return same[0]
        return None

    AGENT_CHECK_KEYS = ("agent", "disk", "services", "updates", "iis", "ad", "dhcp", "hyperv", "printers",
                        "defender", "security", "events", "immich", "storage", "hardware", "backups", "laps", "bitlocker", "macsec", "certs", "tasks", "sql", "gpo", "sysvol", "exchange", "domain", "nics", "secrets", "integrity", "machinekeys")

    async def _unlink(self, h: Host, report: dict | None = None) -> None:
        """Take an agent's checks and sensors off a dashboard entry it was wrongly linked to.

        At start-up its checks haven't been rebuilt yet, so the entities it could
        have made in Home Assistant are removed by name too."""
        base = f"sensor.ping_monitor_{h.key}"
        for k in self.AGENT_CHECK_KEYS:
            await self.dismiss(f"ping_monitor_{h.key}__agent_{k}")
            await self.ha.delete_state(f"{base}_agent_{k}")
        for s in h.agent_checks:
            await self.dismiss(f"ping_monitor_{svc_key(h, s)}")
            await self.ha.delete_state(svc_entity(h, s))
        if report and not h.agent_report:
            h.agent_report = report
        for eid in set(self._metric_entities(h)) | {f"{base}_cpu", f"{base}_memory"}:
            await self.ha.delete_state(eid)
        h.agent_id, h.agent_checks, h.agent_report, h.agent_seen = None, [], None, None
        h.agent_history = {"events": [], "security": [], "detections": [], "failed_logons": []}
        if h.status == DEGRADED and not any(s.status == RED for s in h.services):
            h.status = GREEN
        self.publish_soon(h)

    async def _relink_if_better(self, agent: dict, h: Host | None) -> Host | None:
        """Move an agent off an entry matched only by IP when one matches its name."""
        if h is None or self._name_match(h, agent):
            return h
        best = self._find_host_for(agent)
        if best and best is not h and self._name_match(best, agent):
            log.info("Moving the %s agent from %s (matched by IP) to %s (matches its name)",
                     agent.get("hostname"), h.name, best.name)
            saved = self.agents.load_report(agent["id"]) or {}
            await self._unlink(h, agentlib.normalize_report(saved["report"]) if saved.get("report") else None)
            agent["host_key"] = best.key
            self.agents.save()
            return best
        return h

    async def _link(self, agent: dict, create: bool) -> Host | None:
        h = self.hosts.get(agent.get("host_key") or "")
        if h and h.agent_id in (None, agent["id"]):
            h = await self._relink_if_better(agent, h)
            h.agent_id = agent["id"]
            return h
        h = self._find_host_for(agent)
        if not h and create and self.opts.get("agent_auto_add", True):
            # Prefer the IP: .local AD names often don't resolve from Home Assistant.
            addr = (agent.get("ips") or [None])[0] or agent.get("fqdn") or agent["hostname"]
            h = await self.add_host({"name": agent["hostname"], "host": addr, "checks": []})
            log.info("Added %s to the dashboard for its agent", h.name)
        if h:
            h.agent_id = agent["id"]
            agent["host_key"] = h.key
            self.agents.save()
        return h

    async def agent_pending_notice(self, rec: dict) -> None:
        where = ", ".join(rec.get("ips") or []) or rec.get("source_ip") or ""
        log.info("Agent on %s (%s) is asking to join; approve it under Agents", rec["hostname"], where)
        await self.pending_notice()
        # An email for each new request (a repeat ask from the same agent isn't new), under "Email about: agents"
        name = re.sub(r"[\x00-\x1f\x7f]", "", str(rec.get("hostname") or "?"))[:80]
        what = [f"Address: {where}" if where else "", f"System: {rec['os']}" if rec.get("os") else "",
                "It's replacing this device's existing agent." if rec.get("replaces") else ""]
        self.email.alert(f"New agent waiting for approval: {name}",
                         " ".join(x + ("" if x.endswith(".") else ".") for x in what if x)
                         + " Approve or reject it in Rollcall, under Agents.", "info", "agents", "agent_pending")

    async def pending_notice(self) -> None:
        """One notification for everything waiting, not one each (a flood of requests was a flood of them: review F6)."""
        waiting = sorted((self.agents.pending.values() if self.agents else []), key=lambda p: p["requested_at"])
        if not waiting:
            await self.dismiss("ping_monitor_pending")
            return
        names = ", ".join(f"{p['hostname']}{' (replacing its agent)' if p.get('replaces') else ''}" for p in waiting[:8])
        more = f" and {len(waiting) - 8} more" if len(waiting) > 8 else ""
        await self.persist("ping_monitor_pending",
                           f"Rollcall: {len(waiting)} agent{'s' if len(waiting) != 1 else ''} waiting for approval",
                           f"{names}{more}. Approve or reject them in Rollcall, under Agents.")

    def same_computer(self, h: Host) -> Host | None:
        """For an entry without an agent: another entry whose agent is on the same device
        (by name or address), e.g. one added for ping before the agent was installed."""
        if h.agent_id or not self.agents:
            return None
        for o in self.hosts.values():
            a = self.agents.agents.get(o.agent_id or "")
            if o is h or not a:
                continue
            ips = set(a.get("ips") or [])
            if self._name_match(h, a) or h.host in ips or (h.ip and h.ip in ips):
                return o
        return None

    async def merge_agent_into(self, h: Host, other: Host, who: str | None = None) -> None:
        """Move the agent from `other` onto `h`, the entry without one, then remove `other`.
        h keeps its name, address, history and Home Assistant entities; it gains other's checks
        and agent settings (ignores, filters, acknowledgements) and its graphs."""
        agent = self.agents.agents.get(other.agent_id or "")
        if h.agent_id or not agent:
            raise ValueError("only an entry without an agent can take one over")
        entry = self._entry(h)
        entry["checks"] = list(h.checks) + [c for c in other.checks if c not in h.checks]
        for k in ("schedule", "icon", "model", "group"):
            if not entry.get(k) and getattr(other, k):
                entry[k] = getattr(other, k)
        if not h.notes and other.notes:  # its notes come too (this entry's own are kept if it has some)
            entry.update(notes=other.notes, notes_by=other.notes_by, notes_at=other.notes_at)
        hs = self.agent_settings["hosts"]
        moved = hs.pop(other.key, None)
        if moved:
            hs[h.key] = {**moved, **hs.get(h.key, {})}
            self._save_agent_settings()
        saved = self.agents.load_report(agent["id"]) or {}
        was = {c.key: c for c in other.agent_checks}  # their state carries over: nothing re-alerts
        await self._unlink(other)
        try:
            self.metrics.rename(other.key, h.key)
        except sqlite3.Error as e:
            log.warning("Couldn't move the graphs from %s: %s", other.name, e)
        await self.update_host(h, entry)
        h.agent_id, agent["host_key"] = agent["id"], h.key
        self.agents.save()
        await self.delete_host(other)
        if saved.get("report"):
            h.agent_history = saved.get("history") or h.agent_history
            await self._apply(h, agent, agentlib.normalize_report(saved["report"]), saved.get("received") or time.time(),
                              restoring=True)
            for c in h.agent_checks:
                if c.key in was:
                    for f in ("status", "detail", "last_change", "last_check", "failures"):
                        setattr(c, f, getattr(was[c.key], f))
            await self._recompute(h, quiet=True)
        self._save_hosts()
        self.publish_soon(h)
        log.info("Merged %s into %s: its agent now reports to %s (by %s)", other.name, h.name, h.name, who or "someone")

    async def approve_agent(self, pid: str) -> dict:
        agent = self.agents.approve(pid)
        await self.dismiss(f"ping_monitor_pending_{pid}")  # from before 1.99
        await self.pending_notice()
        h = await self._link(agent, create=True)
        log.info("Approved the agent on %s%s", agent["hostname"], f" (dashboard: {h.name})" if h else "")
        return agent

    async def reject_agent(self, pid: str) -> dict:
        rec = self.agents.reject(pid)
        await self.dismiss(f"ping_monitor_pending_{pid}")  # from before 1.99
        await self.pending_notice()
        log.info("Rejected the agent request from %s", rec["hostname"])
        return rec

    async def revoke_agent(self, aid: str) -> dict:
        agent = self.agents.revoke(aid)
        await self.live_drop(aid)
        for h in list(self.hosts.values()):
            if h.agent_id == aid:
                for s in h.agent_checks:
                    await self.dismiss(f"ping_monitor_{svc_key(h, s)}")
                    await self.ha.delete_state(svc_entity(h, s))
                for eid in self._metric_entities(h):
                    await self.ha.delete_state(eid)
                h.agent_id, h.agent_checks, h.agent_report, h.agent_seen = None, [], None, None
                h.agent_history = {"events": [], "security": [], "detections": [], "failed_logons": []}
                await self._recompute(h)
                self.publish_soon(h)
        log.info("Revoked the agent on %s", agent["hostname"])
        return agent

    async def receive_report(self, agent: dict, report: dict, source_ip: str | None, forwarded_for: str | None = None,
                             via: str | None = None) -> None:
        now = time.time()
        if via:  # which of Rollcall's listeners the report came in on (not the address the agent says it used)
            agent["via"], agent["via_at"] = via, now
        if isinstance(report, dict) and isinstance(report.get("tls_capable"), bool):
            agent["tls_capable"] = report["tls_capable"]  # the router agent (1.0.4+): whether it can do HTTPS at all
        acks = report.pop("messages_shown", None) if isinstance(report, dict) else None  # which messages it showed
        if acks is not None and agent.get("host_key"):
            self.messages.record(agent["host_key"], acks, now)
        done = report.pop("actions_done", None) if isinstance(report, dict) else None  # how far each action got
        if done is not None and agent.get("host_key"):
            for a in self.actions.record(agent["host_key"], done, now):
                log.info("%s: %s (asked by %s) %s%s", agent.get("hostname"), actlib.ACTIONS[a["action"]][0], a.get("by") or "an admin",
                         a["state"], f": {a['detail']}" if a.get("detail") else "")
        media_in = report.pop("media", None) if isinstance(report, dict) else None   # apps read on localhost (1.143)
        if media_in is not None and agent.get("host_key"):
            self.media_in(agent, media_in, now)
        ss_in = report.pop("self_service", None) if isinstance(report, dict) else None   # Self Service (Windows agent 2.1.0)
        if isinstance(ss_in, dict) and agent.get("host_key"):
            self.self_service_in(agent, ss_in, now)
        dch = report.pop("dc_health", None) if isinstance(report, dict) else None   # DC health checks (Windows agent 1.0.107)
        dch_id = str(report.pop("dc_health_id", "") or "")[:32] if isinstance(report, dict) else ""
        if agent.get("host_key") and (dch or dch_id):
            self._dc_health_in(agent, dch, dch_id, now)
        ioc_raw = report.pop("ioc", None) if isinstance(report, dict) else None  # compromise check (Windows agent 1.0.89)
        if isinstance(ioc_raw, dict) and isinstance(ioc_raw.get("rdp"), bool):
            agent["rdp_on"] = ioc_raw["rdp"]   # Remote Desktop turned on, for its Remote Desktop button (1.135)
        rv = report.pop("ioc_rules_v", None) if isinstance(report, dict) else None  # which rules it has (1.0.92 on)
        if rv is not None:
            agent["ioc_rules_v"] = str(rv)[:20]
        ioc_hash = str(report.pop("ioc_hash", "") or "")[:64] if isinstance(report, dict) else ""
        if self.opts.get("compromise_check", True) and agent.get("id"):
            ioc = ioclib.normalize(ioc_raw)
            if ioc is not None:
                before = {k for k in (self.ioc.get(agent["id"]).get("new") or {})}
                d = self.ioc.update(agent["id"], ioc, ioc_hash, self.ioc_everywhere(), now)
                self.want_ioc.discard(agent["id"])
                fresh = [e for k, e in (d.get("new") or {}).items() if k not in before]
                if fresh:
                    log.warning("%s: compromise check: %d new: %s", agent.get("hostname"), len(fresh),
                                "; ".join(ioclib.describe(e)[0] + " " + e["name"] for e in fresh[:3]))
                hb = self.hosts.get(agent.get("host_key") or "")
                if hb:
                    self.bad_files(hb)   # its programs against the known-bad file lists (agent 1.0.94 sends their hashes)
            elif ioc_hash and self.ioc.get(agent["id"]).get("hash") != ioc_hash:
                self.want_ioc.add(agent["id"])
        conns = report.pop("conns", None) if isinstance(report, dict) else None  # public addresses it's connected to (1.0.91)
        if isinstance(conns, list) and self.opts.get("compromise_check", True) and self.__dict__.get("badlist"):
            h0 = self.hosts.get(agent.get("host_key") or "")
            for ip in [str(c) for c in conns[:500] if isinstance(c, str)]:
                if h0 and ip in self.badlist:
                    self.bad_seen(h0, ip, "connected to it from this device", datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        psr = report.pop("psrules", None) if isinstance(report, dict) else None  # suspicious PowerShell (Windows agent 1.0.91)
        if psr is not None and self.opts.get("compromise_check", True) and agent.get("id") and self.ioc.get(agent["id"]).get("baseline_at"):
            fresh = self.ioc.powershell(agent["id"], psr, self.ioc_everywhere(), now)
            if fresh:
                log.warning("%s: compromise check: %s", agent.get("hostname"), "; ".join(ioclib.describe(e)[0] for e in fresh[:3]))
        alogs = report.pop("agent_logs", None) if isinstance(report, dict) else None   # a Mac's logs, when asked (1.143)
        if isinstance(alogs, list) and agent.get("id") in self.logs_asked:
            files = [{"name": str(f.get("name") or "log")[:80], "text": str(f.get("text") or "")[-MAC_LOG_MAX:]}
                     for f in alogs[:3] if isinstance(f, dict)]
            self.agent_logs[agent["id"]] = {"at": now, "files": files}
        webfiles = report.pop("webfiles", None) if isinstance(report, dict) else None  # web shells (Windows agent 1.0.90)
        if webfiles is not None and self.opts.get("compromise_check", True) and agent.get("id"):
            fresh = self.ioc.web(agent["id"], webfiles, now)
            if fresh:
                log.warning("%s: compromise check: %d web page(s): %s", agent.get("hostname"), len(fresh),
                            "; ".join(ioclib.describe(e)[0] + " " + e["name"] for e in fresh[:3]))
        webhits = report.pop("webhits", None) if isinstance(report, dict) else None  # requests to flagged pages (1.0.94)
        if webhits is not None and self.opts.get("compromise_check", True) and agent.get("id"):
            if self.ioc.web_hits(agent["id"], webhits, self.__dict__.get("badlist") or {}):
                log.info("%s: compromise check: requests to flagged web pages, from the site's logs", agent.get("hostname"))
        elog = report.pop("event_logs", None) if isinstance(report, dict) else None  # other event logs: kept apart
        raw_sec = report.get("secrets") if isinstance(report, dict) else None
        findings = raw_sec.get("findings") if isinstance(raw_sec, dict) else None  # kept apart: the tidy-up below drops them
        report = agentlib.normalize_report(report)
        self.bw_merge(agent, report, now)
        sent_to = str(report.get("sent_to") or "")[:200]
        if sent_to.startswith("http://") and self.tls_builtin():
            host = (urlparse(sent_to).hostname or "").lower()
            if host and host not in AGENT_TLS.names():
                asyncio.create_task(self.tls_refresh())
        if sent_to and sent_to != agent.get("sent_to") and agent.get("sent_to"):
            log.info("%s now reports via %s (was %s)", agent.get("hostname"), sent_to, agent.get("sent_to"))
        agent.update(last_report=now, source_ip=source_ip, sent_to=sent_to or agent.get("sent_to"),
                     forwarded_for=(forwarded_for or "")[:60] or None,
                     agent_version=str(report.get("agent_version") or "")[:20],
                     os=str(report.get("os") or "")[:120], os_family=report.get("os_family"), agent_kind=report.get("agent_kind"),
                     ips=[str(i) for i in (report.get("ips") or [])][:8] or agent.get("ips"),
                     roles=[str(r) for r in (report.get("roles") or [])][:30])
        if report.get("agent_kind") == "sh":
            agent["usign"] = report.get("usign") is True   # router agent 1.0.7 on: can check an update itself
            agent["sigcheck"] = report.get("sigcheck") is True   # firewall agent 1.0.2 on: the same, with openssl
            agent["tls_ca"] = report.get("tls_ca") is True   # it has Rollcall's authority built in
            cid = str(report.get("tls_ca_id") or "")   # which authorities (2.0.1 on; 1.140, review R6)
            agent["tls_ca_id"] = cid[:16] if re.fullmatch(r"[0-9a-f]{0,16}", cid) else ""
            if AGENT_TLS.on and AGENT_TLS.ca_phase == "both" and not self.ca_stale(agent):
                asyncio.create_task(self.ca_check())   # maybe the last one to move
        apps, ahash = report.pop("apps", None), str(report.pop("apps_hash", "") or "")[:64]
        if ahash:
            agent["apps_checked"] = now   # a software check: Self Service's "updated" buttons wait for one (1.142)
        sec = report.get("secrets") if isinstance(report.get("secrets"), dict) else None
        if sec is not None:
            if not sec.get("on"):
                self._clear_secrets(agent)
            elif findings is not None:
                self._store_secrets(agent, findings, str(sec.get("hash") or "")[:64], now)
            elif sec.get("hash") and self.secret_findings(agent["id"]).get("hash") != str(sec["hash"])[:64]:
                self.want_secrets.add(agent["id"])  # Rollcall hasn't got these findings: the reply asks for them
        if apps is not None:
            self._store_apps(agent, apps, ahash, now)
        elif ahash and self.software(agent["id"]).get("hash") != ahash:
            self.want_apps.add(agent["id"])  # Rollcall hasn't got this list: the reply asks for it
        svl, svh = report.pop("svc_list", None), str(report.pop("svc_hash", "") or "")[:64]
        if svl is not None:
            self._store_services(agent, svl, svh, now)
        elif svh and self.service_list(agent["id"]).get("hash") != svh:
            self.want_svc.add(agent["id"])
        hws, hwh = report.pop("hardware", None), str(report.pop("hw_hash", "") or "")[:64]
        if hws is not None:
            self._store_hardware(agent, hws, hwh, now)
        elif hwh and self.hardware(agent["id"]).get("hash") != hwh:
            self.want_hw.add(agent["id"])  # Rollcall hasn't got these: the reply asks for them
        wps, wph = report.pop("wordpress", None), str(report.pop("wp_hash", "") or "")[:64]
        if wps is not None:
            self._store_wordpress(agent, wps, wph, now)
        elif wph and self.wordpress(agent["id"]).get("hash") != wph:
            self.want_wp.add(agent["id"])
        h = await self._link(agent, create=True)
        self.agents.save()
        if not h:
            self.agents.save_report(agent["id"], {"report": report, "received": now})
            return
        if isinstance(elog, dict):
            self._store_event_logs(h, elog)
            report["elog_alerts"] = eventlogs.alerting(elog.get("_kept") or [], self.opts)  # shown and alerted like watched events
        await self._apply(h, agent, report, now)
        await self.ip_change_notice(h)
        self.agents.save_report(agent["id"], {"report": report, "received": now, "history": h.agent_history,
                                              "failures": {c.key: c.failures for c in h.agent_checks if c.failures}})

    def _store_event_logs(self, h: Host, elog: dict) -> None:
        """The logs a Windows computer has (daily), and events from the ones chosen in Settings."""
        if isinstance(elog.get("list"), list):
            n = self.elogs.set_list(h.key, elog["list"])
            self.want_elog_list.discard(h.key)
            log.debug("%s has %d event logs with something in them", h.name, n)
        if isinstance(elog.get("events"), list):
            drops = self.log_drop_rules()
            evs = [e for e in elog["events"] if not (drops and isinstance(e, dict) and any(logsearch.rule_hits(r, logsearch.row_for(
                "eventlogs", h.key, str(e.get("log") or ""), int(e.get("id") or 0) if str(e.get("id") or "0").isdigit() else 0,
                str(e.get("message") or ""), e.get("fields") if isinstance(e.get("fields"), dict) else {})) for r in drops))]
            elog["_kept"] = self.elogs.add(h.key, evs)
            self.elogs.flush()
        if isinstance(elog.get("more"), dict) and elog["more"]:
            log.info("%s: more events than one report carries from %s; only the newest were kept", h.name,
                     ", ".join(f"{eventlogs.short(str(k))} (+{v})" for k, v in list(elog["more"].items())[:5]))

    def event_logs_reply(self, agent: dict, serial: int | None) -> dict:
        """For a Windows agent's reply: the logs to read, signed with the serial; and whether to list its logs."""
        if agent.get("os_family") not in (None, "windows") or agent.get("agent_kind") == "sh" or serial is None:
            return {}
        conf = eventlogs.agent_conf(self.opts)
        out = {"event_logs": conf, "event_logs_sig": SIGNER.sign(eventlogs.sign_text(conf) + f"serial={serial}\n".encode())}
        hk = agent.get("host_key")
        if hk and not self.elogs.has_list(hk) and hk not in self.want_elog_list:
            self.want_elog_list.add(hk)
            out["send_log_list"] = True
        return out

    # -- password exposure scan -------------------------------------------
    # Agents send only where a password is (file, line, setting name, length), never the password;
    # clean_secret_finding keeps just those fields whatever arrives.
    def _sec_path(self, agent_id: str) -> Path:
        return SECRETS_DIR / (re.sub(r"[^A-Za-z0-9_-]", "", str(agent_id))[:64] + ".json")

    def secret_findings(self, agent_id: str | None) -> dict:
        """{hash, updated, findings: [{path, line, rule, key, len, first}]} ({} if none)."""
        if not agent_id:
            return {}
        if agent_id not in self._sec:
            try:
                self._sec[agent_id] = json.loads(self._sec_path(agent_id).read_text())
            except (OSError, ValueError):
                self._sec[agent_id] = {}
        return self._sec[agent_id]

    def _store_secrets(self, agent: dict, findings, fhash: str, now: float) -> None:
        clean = []
        for f in findings if isinstance(findings, list) else []:
            c = agentlib.clean_secret_finding(f)
            if c:
                clean.append(c)
            if len(clean) >= 500:
                break
        # When each was first found (what "Ignore all" goes by). A finding keeps its date if it's on the
        # same line as before, or if it has only moved because lines were added or removed above it.
        prev = list(self.secret_findings(agent["id"]).get("findings") or [])
        exact = {}
        for i, f in enumerate(prev):
            exact.setdefault((agentlib.secret_key(f), f.get("line")), []).append(i)
        used, rest = set(), []
        for c in clean:
            hit = next((i for i in exact.get((agentlib.secret_key(c), c["line"]), []) if i not in used), None)
            if hit is None:
                rest.append(c)
            else:
                used.add(hit)
                c["first"] = prev[hit].get("first") or int(now)
        for c in rest:
            hit = next((i for i, f in enumerate(prev) if i not in used and agentlib.secret_key(f) == agentlib.secret_key(c)), None)
            if hit is not None:
                used.add(hit)
            c["first"] = (prev[hit].get("first") if hit is not None else None) or int(now)
        before = len(self.secret_findings(agent["id"]).get("findings") or [])
        self._sec[agent["id"]] = {"hash": fhash, "updated": int(now), "findings": clean}
        self.want_secrets.discard(agent["id"])
        try:
            SECRETS_DIR.mkdir(parents=True, exist_ok=True)
            privfile.write(self._sec_path(agent["id"]), json.dumps(self._sec[agent["id"]], separators=(",", ":")))
        except OSError as err:
            log.warning("Couldn't save the password scan findings for %s: %s", agent.get("hostname"), err)
        if len(clean) != before:
            log.info("%s: password scan found %d place%s with a password", agent.get("hostname"), len(clean), "" if len(clean) == 1 else "s")

    def _clear_secrets(self, agent: dict) -> None:
        if self.secret_findings(agent["id"]):
            self._sec[agent["id"]] = {}
            try:
                self._sec_path(agent["id"]).unlink()
            except OSError:
                pass
            log.info("%s: password scan turned off; its findings were removed", agent.get("hostname"))
        self.want_secrets.discard(agent["id"])

    def secret_scan_config(self, agent: dict) -> dict:
        """What the agent is told: scan or not, extra folders, how often. The add-on option picks
        which devices scan by default; each device's details can turn it on or off."""
        h = self.hosts.get(agent.get("host_key") or "")
        hs = (self.agent_settings["hosts"].get(h.key) or {}).get("secret_scan") or {} if h else {}
        mode = hs.get("mode") or "default"
        if mode == "default":
            dflt = str(self.opts.get("agent_secret_scan", "off"))
            ws = ((h.agent_report or {}) if h else {}).get("workstation") is True
            on = dflt == "all" or (dflt == "servers" and not ws) or (dflt == "workstations" and ws)
        else:
            on = mode == "on"
        sh = agent.get("agent_kind") == "sh"  # the OpenWrt agent doesn't scan files
        return {"on": bool(on and h and not sh), "paths": list(hs.get("paths") or []), "hours": int(hs.get("hours") or 24)}

    SFC_DAYS = ("sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday")

    def sfc_config(self, agent: dict) -> dict:
        """What a Windows agent is told about the system file check: whether it's on, when it runs each week
        (day 0 = Sunday, in the device's own time), whether DISM runs after it, and a Run now request (a time:
        the agent runs it once if it hasn't started one since). The add-on option picks the devices; each
        device's details can turn it on or off."""
        h = self.hosts.get(agent.get("host_key") or "")
        if not h or agent.get("os_family") not in (None, "windows") or agent.get("agent_kind") == "sh":
            return {"on": False}
        hs = (self.agent_settings["hosts"].get(h.key) or {}).get("sfc") or {}
        mode = hs.get("mode") or "default"
        if mode == "default":
            dflt = str(self.opts.get("agent_sfc", "off"))
            ws = (h.agent_report or {}).get("workstation") is True
            on = dflt == "all" or (dflt == "servers" and not ws) or (dflt == "workstations" and ws)
        else:
            on = mode == "on"
        day = str(self.opts.get("agent_sfc_day", "sunday")).lower()
        return {"on": bool(on), "day": self.SFC_DAYS.index(day) if day in self.SFC_DAYS else 0,
                "hour": max(0, min(23, int(self.opts.get("agent_sfc_hour", 3) or 0))),
                "dism": bool(hs["dism"]) if isinstance(hs.get("dism"), bool) else bool(self.opts.get("agent_sfc_dism")),
                "run_now": int(hs.get("run_now") or 0), "repair": int(hs.get("repair") or 0),
                # Agent 1.0.74 on: the weekly check waits for Rollcall's go, so devices take turns (sfcqueue.py)
                "queued": True, "go": int(hs.get("go") or 0)}

    def sfc_group(self, h: Host, vmh: dict[str, str] | None = None) -> str | None:
        """Who a device takes turns with: the Hyper-V host it's on (or is), if Rollcall sees it."""
        vmh = self.vm_hosts() if vmh is None else vmh
        on = vmh.get(h.name.strip().lower().split(".")[0])
        if on:
            return on
        if ((h.agent_report or {}).get("checks") or {}).get("hyperv"):
            return h.name  # a Hyper-V host itself: with its VMs
        return None

    async def sfc_queue_tick(self, now: float) -> None:
        """Once a minute: give the weekly system file check's go to whoever's turn it is (sfcqueue.py)."""
        day = str(self.opts.get("agent_sfc_day", "sunday")).lower()
        start = sfcqueue.slot(now, self.SFC_DAYS.index(day) if day in self.SFC_DAYS else 0,
                              max(0, min(23, int(self.opts.get("agent_sfc_hour", 3) or 0))))
        if now < start or now - start > 7 * 86400:
            return
        vmh = self.vm_hosts()
        devices = []
        for h in list(self.hosts.values()):
            agent = self.agents.agents.get(h.agent_id) if h.agent_id and self.agents else None
            if not agent or not h.agent_report or not actlib.agent_can({**agent, "agent_version": h.agent_report.get("agent_version")}):
                continue   # agent 2.0 or later (1.140)
            if not self.sfc_config({**agent, "host_key": h.key}).get("on"):
                continue
            sf = ((h.agent_report.get("checks") or {}).get("sfc")) or {}
            hs = (self.agent_settings["hosts"].get(h.key) or {}).get("sfc") or {}
            devices.append({"key": h.key, "name": h.name, "group": self.sfc_group(h, vmh),
                            "reachable": bool(h.agent_seen and now - h.agent_seen < 15 * 60),
                            "started": sf.get("started"), "state": sf.get("state"), "go": hs.get("go") or 0})
        spread = max(0, int(self.opts.get("agent_sfc_spread", 120) or 0)) * 60
        for key in sfcqueue.plan(devices, start, now, spread):
            h = self.hosts.get(key)
            if not h:
                continue
            self.agent_settings["hosts"].setdefault(key, {}).setdefault("sfc", {})["go"] = int(now)
            self._save_agent_settings()
            group = self.sfc_group(h, vmh)
            log.info("%s: its turn for the weekly system file check%s", h.name, f" (one at a time on {group})" if group else "")
            await self.live_run(h)  # with its agent service connected: straight away, not at its next report

    async def set_sfc(self, h: Host, mode: str | None, dism: bool | None, run_now: bool, who: str | None,
                      repair: bool = False, ignore: str | None = None, unignore: str | None = None) -> None:
        """repair (agent 1.0.68): someone asked for DISM /RestoreHealth then sfc /scannow, once, on this device.
        ignore / unignore: a file name that doesn't count on this device (or does again)."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        cf = dict(hs.get("sfc") or {})
        if ignore or unignore:
            self.exc_note(f"sfc|{h.key}|{ignore or unignore}", who, bool(ignore))
            lst = [x for x in cf.get("ignore") or [] if x.lower() != (ignore or unignore).lower()]
            cf["ignore"] = lst + ([ignore] if ignore else [])
            if not cf["ignore"]:
                cf.pop("ignore")
        if mode is not None:
            cf["mode"] = mode
        if dism is not None:
            cf["dism"] = dism
        if run_now:
            cf["run_now"] = int(time.time())
        if repair:
            cf["repair"] = int(time.time())
        cf = {k: v for k, v in cf.items() if not (k == "mode" and v == "default")}
        if cf:
            hs["sfc"] = cf
        else:
            hs.pop("sfc", None)
        self._save_agent_settings()
        if ignore or unignore:
            log.info("%s: system file %s %s by %s", h.name, ignore or unignore, "ignored" if ignore else "counts again", who or "someone")
            await self.reevaluate(h)
            return
        log.info("%s: system file check %s by %s", h.name, "asked to repair" if repair else "asked to run now" if run_now else f"set to {mode or 'as before'}"
                 + ("" if dism is None else f", DISM {'on' if dism else 'off'}"), who or "someone")

    # -- the agent service (Windows agent 1.0.72 on; agentlive.py) -------------------------------------------------
    def service_config(self, agent: dict) -> dict:
        """Whether a Windows or Linux agent runs the agent service: the add-on option picks the devices (like the
        system file check), and each device's details can turn it on or off. The service's code comes inside the agent
        script, which is signed, so this only says whether to install it. (Linux agent 1.0.29 on.)"""
        h = self.hosts.get(agent.get("host_key") or "")
        mac = agent_os_key(agent) == "macos"   # macOS agent 1.1.0 on (1.143): status and Check now only
        if not h or (not mac and (agent.get("os_family") not in (None, "windows", "linux") or agent.get("agent_kind") == "sh")):
            return {"on": False}
        mode = ((self.agent_settings["hosts"].get(h.key) or {}).get("service") or {}).get("mode") or "default"
        if mode == "default":
            dflt = str(self.opts.get("agent_service", "off"))
            ws = (h.agent_report or {}).get("workstation") is True
            on = dflt == "all" or (dflt == "servers" and not ws) or (dflt == "workstations" and ws)
        else:
            on = mode == "on"
        if not on:
            return {"on": False}
        if mac:
            return {"on": True}
        # What it listens for in the event logs (agent 1.0.73 on): what Rollcall alerts on
        return {"on": True, "watch": agentlive.watch(self.opts.get("agent_security_alert_ids", agentlib.DEFAULT_SECURITY_ALERT_IDS),
                                                      self.opts.get("agent_event_watch", agentlib.DEFAULT_EVENT_WATCH),
                                                      eventlogs.chosen(self.opts), int(self.opts.get("agent_failed_logons", 20)),
                                                      self._watch_display(agent)),
                # A relay for devices on its network (agent 1.0.74 on): it checks them when Rollcall asks, and passes
                # on their syslog if any of them has a syslog check
                "relay": self._relay_conf(h)}

    def answers_probes(self, h: Host) -> bool:
        """Its agent service does checks for Rollcall: a relay for some device, or Tools allowed there."""
        return self.tools_allowed(h) or any(x.relay == h.key for x in self.hosts.values())

    def tools_allowed(self, h: Host) -> bool:
        """An admin has let Tools run from this device's agent service (1.131): it then answers Rollcall's checks
        like a relay does, with SNMP and HTTPS's port open to it."""
        return bool((self.agent_settings["hosts"].get(h.key) or {}).get("tools"))

    def _relay_conf(self, h: Host) -> dict:
        mine = [x for x in self.hosts.values() if x.relay == h.key]
        tools = self.tools_allowed(h)
        snmp_port = int(os.environ.get("PM_SNMP_PORT", "161"))
        return {"on": bool(mine) or tools, "syslog": any(s.kind == "syslog" for x in mine for s in x.services),
                # UDP it may send for Rollcall: SNMP only, to its port (agent service 1.4.0)
                "udp_ports": [snmp_port] if tools or any(s.kind == "snmp" for x in mine for s in x.services) else [],
                # TCP it may open for Rollcall (1.121): its devices' certificate ports, and an iLO's HTTPS
                "tcp_ports": sorted(set(self._relay_tcp_ports(mine)) | ({443} if tools else set()))[:16]}

    def _relay_tcp_ports(self, mine: list) -> list[int]:
        ports = {int(s.port) for x in mine for s in x.services if s.kind == "cert" and s.port}
        if any(s.kind == "ilo" for x in mine for s in x.services):
            ports.add(int(os.environ.get("PM_ILO_PORT", "443")))
        return sorted(ports)[:16]

    def relayed_tls(self, h: Host):
        """TLS and raw TCP from h's relay (1.121), for certificate checks, the weak TLS scan and an iLO."""
        host = h.ip or h.host

        async def tls(port: int, sni: str | None, timeout: float, data: bytes = b""):
            r = await self.relay_probe(h, {"kind": "tlsx", "host": host, "port": port, "sni": sni or "",
                                           "data": base64.b64encode(data).decode()}, max(timeout, 30 if data else timeout))
            if r is None:
                return None
            if not r["ok"]:
                return r.get("detail") or "no answer"
            try:
                return base64.b64decode(r["data"] if data else r.get("cert") or "", validate=True) or (r.get("detail") or "no certificate")
            except ValueError:
                return "not understood"

        async def tcp(port: int, data: bytes, timeout: float):
            r = await self.relay_probe(h, {"kind": "tcpx", "host": host, "port": port, "data": base64.b64encode(data).decode()}, timeout)
            if r is None or not r["ok"]:
                return None
            try:
                return base64.b64decode(r.get("data") or "", validate=True)
            except ValueError:
                return None
        return tls, tcp

    def _watch_display(self, agent: dict) -> list[str]:
        """A device's watched services by the name Windows logs their changes under (display name, where known);
        a Linux agent's by their unit names, as systemd logs them."""
        if agent.get("os_family") == "linux":
            return self.watch_for(agent)
        names = {x["n"].lower(): x["d"] or x["n"] for x in self.service_list(agent.get("id")).get("list") or []}
        return [names.get(n.lower(), n) for n in self.watch_for(agent)]

    def set_service(self, h: Host, mode: str, who: str | None) -> None:
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        if mode == "default":
            hs.pop("service", None)
        else:
            hs["service"] = {"mode": mode}
        self._save_agent_settings()
        log.info("%s: agent service set to %s by %s", h.name, {"default": "as the add-on option says"}.get(mode, mode), who or "someone")

    def _live_host(self, agent: dict) -> Host | None:
        return self.hosts.get(agent.get("host_key") or "")

    def _live_recheck(self, agent: dict) -> None:
        """Something changed on the connection: look at the device again now, not at its next check."""
        h = self._live_host(agent)
        if h and not h.checking:
            h.next_due = 0

    async def live_open(self, agent: dict, ws: web.WebSocketResponse) -> None:
        old = self.live_ws.get(agent["id"])
        if old is not None and old is not ws:
            await old.close(code=4000, message=b"replaced by a newer connection")
        now = time.time()
        prev = self.live.get(agent["id"]) or {}
        self.live_ws[agent["id"]] = ws
        self.live[agent["id"]] = {"via": "ws", "connected": True, "since": now, "seen": now, "status": prev.get("status") or {}}
        if agentlive.state(prev, now)[0] != "live":
            log.info("%s: agent service connected%s", agent.get("hostname"),
                     " again" if prev else "")
        self._live_recheck(agent)

    async def live_message(self, agent: dict, ws: web.WebSocketResponse, msg: dict) -> None:
        rec = self.live.get(agent["id"])
        if not rec or self.live_ws.get(agent["id"]) is not ws:
            return
        now = time.time()
        rec["seen"] = now
        kind = msg.get("type")
        if kind in ("hello", "status"):
            rec["status"] = agentlive.clean_status(msg)
            rec["acc"] = agentlive.add_sample(rec.get("acc"), rec["status"])
            rec["recent"] = agentlive.add_recent(rec.get("recent"), rec["status"], now)
        elif kind == "bye":
            self._live_bye(agent, rec, msg, now)
        elif kind == "probe_result":   # a relay's answer to a check Rollcall asked it for (relay below)
            w = self.probe_wait.get(msg.get("id") if isinstance(msg.get("id"), int) else -1)
            if w and w[0] == agent["id"] and not w[1].done():
                w[1].set_result(agentlive.clean_probe(msg))
        elif kind == "syslog":         # syslog a relay received on its network, passed on
            self.relay_syslog(agent, msg)

    def _live_bye(self, agent: dict, rec: dict, msg: dict, now: float) -> None:
        reason = agentlive.bye_reason(msg)
        rec["bye"] = {"reason": reason, "at": now}
        log.info("%s: agent service %s", agent.get("hostname"), {"shutdown": "says the computer is shutting down or restarting",
                 "sleep": "says the computer is going to sleep"}.get(reason, "was stopped"))
        self._live_recheck(agent)

    async def live_closed(self, agent: dict, ws: web.WebSocketResponse) -> None:
        if self.live_ws.get(agent["id"]) is not ws:
            return  # replaced by a newer connection
        del self.live_ws[agent["id"]]
        rec = self.live.get(agent["id"])
        if not rec:
            return
        rec["connected"] = False
        if not rec.get("bye"):
            rec["lost_at"] = time.time()
            log.info("%s: agent service connection lost", agent.get("hostname"))
            h = self._live_host(agent)
            if h:  # look again once it has been gone long enough to count
                h.next_due = min(h.next_due, rec["lost_at"] + agentlive.LOST_AMBER + 1)

    def live_post(self, agent: dict, msg: dict) -> dict:
        """A service that can't keep a WebSocket open posts its status every minute instead."""
        now = time.time()
        prev = self.live.get(agent["id"]) or {}
        if self.live_ws.get(agent["id"]):
            rec = prev  # it has a WebSocket too (an old post arriving late): the WebSocket is what counts
        else:
            fresh = agentlive.state(prev, now)[0] != "live" or prev.get("via") != "post"
            # Keep what's built up between posts: the live graph's readings, the next report's average, when a run
            # was last asked for. 1.130 kept only the status, so the Live graph never had more than one point.
            rec = {"via": "post", "connected": False, "since": now if fresh else prev.get("since", now), "seen": now,
                   "status": prev.get("status") or {},
                   **{k: prev[k] for k in ("acc", "recent", "run_at") if k in prev}}
            self.live[agent["id"]] = rec
            if fresh:
                log.info("%s: agent service reporting by post (no WebSocket)", agent.get("hostname"))
                self._live_recheck(agent)
        if msg.get("type") == "bye":
            self._live_bye(agent, rec, msg, now)
        else:
            rec["status"] = agentlive.clean_status(msg)
            rec["acc"] = agentlive.add_sample(rec.get("acc"), rec["status"])
            rec["recent"] = agentlive.add_recent(rec.get("recent"), rec["status"], now)
        asked = self.live_run_asked.pop(agent["id"], 0)
        out = {"ok": True, "run": bool(asked and now - asked < 300)}
        if self.mac_logs_wanted(agent["id"], now):
            out["logs"] = True   # a Mac's service (1.2.0): send the logs with a report now
        return out

    def mac_logs_wanted(self, agent_id: str, now: float) -> bool:
        """An admin asked for this Mac's logs in the last few minutes, and they haven't come since."""
        asked = self.logs_asked.get(agent_id) or 0
        return now - asked < MAC_LOG_WAIT and (self.agent_logs.get(agent_id) or {}).get("at", 0) < asked

    async def live_run(self, h: Host, force: bool = False) -> str | None:
        """Check now: ask the device's agent service to run the checks (at most once a minute, unless `force`: a
        message just sent, which a run a moment ago didn't have). "asked" when sent over its WebSocket, "queued"
        when it'll get it with its next post, None without a connection."""
        aid = h.agent_id
        rec = self.live.get(aid or "")
        if not aid or agentlive.state(rec, time.time())[0] != "live":
            return None
        now = time.time()
        if not force and now - float(rec.get("run_at") or 0) < agentlive.RUN_GAP:
            return "asked"
        ws = self.live_ws.get(aid)
        if ws is not None and not ws.closed:
            try:
                await ws.send_json({"type": "run"})
            except (ConnectionError, RuntimeError) as err:
                log.debug("%s: couldn't ask the agent service to run: %s", h.name, err)
                return None
            rec["run_at"] = now
            log.info("%s: asked its agent service to run the checks now", h.name)
            return "asked"
        self.live_run_asked[aid] = now
        rec["run_at"] = now
        return "queued"

    async def live_drop(self, aid: str) -> None:
        """An agent that has been revoked: close its service's connection."""
        ws = self.live_ws.pop(aid, None)
        self.live.pop(aid, None)
        if ws is not None:
            await ws.close(code=4001, message=b"revoked")

    # -- relays: devices checked from another device's agent service, on its network --------------------------------
    def relay_for(self, h: Host) -> tuple[Host | None, web.WebSocketResponse | None]:
        rh = self.hosts.get(h.relay) if h.relay else None
        aid = rh.agent_id if rh else None
        ws = self.live_ws.get(aid or "")
        if not ws or ws.closed or agentlive.state(self.live.get(aid or ""), time.time())[0] != "live":
            return rh, None
        return rh, ws

    async def relay_probe(self, h: Host, msg: dict, timeout: float) -> dict | None:
        """One check done by h's relay: {"kind": "ping"|"tcp"|"http", ...}. Its answer (agentlive.clean_probe), or
        None when the relay isn't connected or didn't answer in time."""
        rh, ws = self.relay_for(h)
        if ws is None or rh is None:
            return None
        return await self.probe_via(rh, ws, msg, timeout)

    def live_ws_for(self, rh: Host):
        """rh's agent service connection, if it's live now (Tools, Wake)."""
        aid = rh.agent_id or ""
        ws = self.live_ws.get(aid)
        if not ws or ws.closed or agentlive.state(self.live.get(aid), time.time())[0] != "live":
            return None
        return ws

    def signed_probe(self, rh: Host, msg: dict) -> dict:
        """A check asked of rh's agent service, signed for that one device with a short expiry (1.132, security review
        R2): services from Windows 1.7.0 / Linux agent 1.0.35 do only what's signed; older ones read the plain fields."""
        agent = (getattr(self, "agents", None) and self.agents.agents.get(rh.agent_id or "")) or {}
        body = {**msg, "device": actlib.device_tag(agent.get("token_hash")),
                "expires": int(time.time() + float(msg.get("timeout_ms") or 0) / 1000 + 60)}
        p = json.dumps(body, separators=(",", ":"), sort_keys=True)
        try:
            return {**msg, "p": p, "sig": SIGNER.sign(b"rollcall-probe/1\n" + p.encode("utf-8"))}
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign a check for %s's relay: %s", rh.name, err)
            return msg

    async def probe_via(self, rh: Host, ws, msg: dict, timeout: float) -> dict | None:
        self._probe_n += 1
        pid = self._probe_n
        fut = asyncio.get_running_loop().create_future()
        self.probe_wait[pid] = (rh.agent_id or "", fut)
        try:
            await ws.send_json(self.signed_probe(rh, {**msg, "type": "probe", "id": pid, "timeout_ms": int(timeout * 1000)}))
            return await asyncio.wait_for(fut, timeout + 10)
        except (asyncio.TimeoutError, ConnectionError, RuntimeError):
            return None
        finally:
            self.probe_wait.pop(pid, None)

    def _snmp_relay(self, h: Host):
        """SNMP through h's relay: each request sent there, as UDP to the device's SNMP port, and its reply back."""
        port = int(os.environ.get("PM_SNMP_PORT", "161"))

        async def send(packet: bytes, timeout: float) -> bytes | None:
            r = await self.relay_probe(h, {"kind": "udp", "host": h.ip or h.host, "port": port,
                                           "data": base64.b64encode(packet).decode()}, timeout)
            if r is None:
                raise snmplib.SnmpError("its relay isn't connected just now")
            if not r["ok"] or not r.get("data"):
                return None
            try:
                return base64.b64decode(r["data"], validate=True)
            except ValueError:
                return None
        return send

    # -- Tools and Wake (1.131) ---------------------------------------------------------------------------------------
    def tool_sources(self) -> list[dict]:
        """Devices Tools can run from: each with an agent service connection (live now or not)."""
        out = []
        for h in self.hosts.values():
            if h.removed or not h.agent_id or h.agent_id not in self.live:
                continue
            out.append({"key": h.key, "name": h.name, "live": self.live_ws_for(h) is not None, "allowed": self.tools_allowed(h),
                        "relay": any(x.relay == h.key for x in self.hosts.values()),
                        "os": ((h.agent_report or {}).get("os_family") or ""), "networks": self.agent_networks(h)})
        return sorted(out, key=lambda x: x["name"].lower())

    @staticmethod
    def nic_list(h: Host) -> list:
        """h's agent's network adapters: checks.nics is {"adapters": [...]} (a plain list in older saved reports)."""
        n = ((h.agent_report or {}).get("checks") or {}).get("nics")
        n = n.get("adapters") if isinstance(n, dict) else n
        return [a for a in n or [] if isinstance(a, dict)]

    @staticmethod
    def agent_networks(h: Host) -> list[str]:
        """The networks h's agent says it's on ("10.0.1.0/24"), from its network adapters."""
        nets = []
        for n in Monitor.nic_list(h):
            for a in n.get("ips") or []:
                try:
                    i = ipaddress.ip_interface(str(a))
                except ValueError:
                    continue
                if i.version == 4 and not i.ip.is_loopback and not i.ip.is_link_local and i.network.prefixlen < 32:
                    nets.append(str(i.network))
        return sorted(set(nets))

    @staticmethod
    def is_vm(h: Host) -> bool:
        """A virtual machine (its agent says so, e.g. Hyper-V or VMware): woken by its host, not by Wake-on-LAN."""
        return bool((h.agent_report or {}).get("virtual"))

    def rdp_target(self, h: Host) -> str | None:
        """Where a Remote Desktop button for it connects (1.135, owner 14 Dec), or None for no button: a Windows
        device whose agent says Remote Desktop is on, or with a port 3389 check that's up; not turned off for it or
        everywhere. The name it's known by first (Kerberos wants a name), else its address."""
        if h.no_rdp or not self.opts.get("rdp_links", True):
            return None
        rep_ = h.agent_report or {}
        ag = (self.agents.agents.get(h.agent_id) if h.agent_id and getattr(self, "agents", None) else None) or {}
        on = ag.get("rdp_on") is True and rep_.get("os_kind", "windows") != "linux"
        if not on:
            on = any(s.kind == "tcp" and str(s.port) == "3389" and s.status == GREEN for s in h.services)
        if not on:
            return None
        return str(rep_.get("fqdn") or h.host or h.ip or "")[:253] or None

    def wake_macs(self, h: Host) -> list[str]:
        """h's MAC address(es) to wake it with: one set by hand, else its agent's wired adapters (the one with its
        address first). Wi-Fi and virtual adapters are left out (they don't wake)."""
        hs = self.agent_settings["hosts"].get(h.key) or {}
        if hs.get("wol_mac"):
            return [hs["wol_mac"]]
        ip = h.ip or h.host
        first, rest = [], []
        for n in self.nic_list(h):
            if n.get("virtual") or re.search(r"wi-?fi|wireless|wlan|bluetooth|vpn|virtual|hyper-v|vmware|loopback",
                                                                         f"{n.get('name')} {n.get('desc')}", re.I):
                continue
            try:
                mac = toolslib.clean_mac(n.get("mac"))
            except ValueError:
                continue
            ips = [str(a).split("/")[0] for a in n.get("ips") or []]
            (first if ip in ips else rest).append(mac)
        return list(dict.fromkeys(first + rest))[:4]

    WAKE_AGENTS = 2   # computers on the target's network a wake is also sent from, besides Rollcall

    async def wake_routes(self, ip: str, skip: str | None = None) -> list[dict] | dict:
        """Every way a magic packet reaches ip's network: from Rollcall when Home Assistant is on it, and from up to
        WAKE_AGENTS devices there whose agent service is live and runs Tools (or is a relay), the closest network
        first, never the device being woken (skip). 1.134, owner 14 Dec: a wake from Rollcall didn't wake one
        computer but the same from another computer on that network did, so both are sent.
        [{"via": "rollcall"|key, "name", "broadcast"}, ...] or {"error": why}."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return {"error": "it has no address Rollcall can work out a network from"}
        out: list[dict] = []
        for i in await self.interfaces():
            for cidr in i.get("addresses") or []:
                try:
                    n = ipaddress.ip_interface(cidr).network
                except ValueError:
                    continue
                if n.version == 4 and a in n and not out:
                    out.append({"via": "rollcall", "name": "Rollcall", "broadcast": str(n.broadcast_address)})
        found = []
        for h in self.hosts.values():
            if h.key == skip or h.removed or not h.agent_id or self.live_ws_for(h) is None or not self.answers_probes(h):
                continue
            nets = [ipaddress.ip_network(net) for net in self.agent_networks(h)]
            nets = [n for n in nets if a in n]
            if nets:
                n = max(nets, key=lambda x: x.prefixlen)
                found.append((-n.prefixlen, h.name.lower(), h, n))
        for _p, _n, h, n in sorted(found, key=lambda x: x[:2])[:self.WAKE_AGENTS]:
            out.append({"via": h.key, "name": h.name, "broadcast": str(n.broadcast_address)})
        if out:
            return out
        return {"error": "neither Home Assistant nor a device whose agent service runs Tools (or is a relay) is on its network; "
                         "allow Tools on one there, under Manage → Tools"}

    async def wake_route(self, ip: str) -> dict:
        """The first of wake_routes: one way a magic packet reaches ip's network, or {"error": why}."""
        r = await self.wake_routes(ip)
        return r[0] if isinstance(r, list) else r

    async def wake(self, mac: str, route: dict) -> dict:
        if route.get("via") == "rollcall":
            return await toolslib.wake(mac, route["broadcast"])
        rh = self.hosts.get(route.get("via") or "")
        ws = self.live_ws_for(rh) if rh else None
        if ws is None:
            return {"ok": False, "detail": f"{route.get('name') or 'that device'}'s agent service isn't connected just now"}
        r = await self.probe_via(rh, ws, {"kind": "wol", "mac": toolslib.clean_mac(mac), "to": route["broadcast"]}, 10)
        if r is None:
            return {"ok": False, "detail": f"{rh.name} didn't answer"}
        return {**r, "detail": tool_relay_detail(r, rh.name)}

    def relay_syslog(self, agent: dict, msg: dict) -> None:
        """Syslog a relay passed on: as if it had arrived here from that device's address."""
        rh = self._live_host(agent)
        if not rh or not any(x.relay == rh.key for x in self.hosts.values()):
            return  # only a device that is a relay for something
        for ln in (msg.get("lines") or [])[:500]:
            if not isinstance(ln, dict):
                continue
            ip, text = str(ln.get("from") or ""), ln.get("text")
            if not _is_ip(ip) or not isinstance(text, str) or not text:
                continue
            try:
                m = sysloglib.parse(text.encode("utf-8", "replace")[:8192])
            except Exception:  # noqa: BLE001
                continue
            st = self.relay_syslog_stats.setdefault(rh.key, {"in": 0, "filed": 0, "unmatched": {}})
            st["in"] += 1
            st["last_from"], st["last_at"] = ip, time.time()
            h = self._syslog_target(ip, rh.key)
            if h and any(s.kind == "syslog" for s in h.services):
                st["filed"] += 1
            else:
                # Nothing to file it under: say so (once an hour for each address), so it isn't lost without a word
                u = st["unmatched"].setdefault(ip, {"count": 0, "told": 0})
                u["count"] += 1
                u["last"] = time.time()
                if time.time() - u["told"] > 3600:
                    u["told"] = time.time()
                    log.info("%s (relay): syslog from %s, but %s", rh.name, ip,
                             f"Syslog isn't ticked for {h.name}" if h else
                             "no device checked from this relay has that address (its address in Rollcall is the one the relay pings)")
                if len(st["unmatched"]) > 50:
                    st["unmatched"].pop(min(st["unmatched"], key=lambda k: st["unmatched"][k].get("last", 0)))
            self.on_syslog(ip, m, rh.key)

    def _relay_syslog_view(self, key: str) -> dict | None:
        st = self.relay_syslog_stats.get(key)
        if not st:
            return None
        return {"in": st["in"], "filed": st["filed"], "last_from": st.get("last_from"), "last_at": st.get("last_at"),
                "unmatched": sorted(({"ip": ip, "count": u["count"]} for ip, u in st["unmatched"].items()), key=lambda x: -x["count"])[:10]}

    def relays(self) -> list[dict]:
        """Devices that can be a relay: those whose agent service is on (for the device form's Checked from)."""
        out = []
        for h in self.hosts.values():
            ag = self.agents.agents.get(h.agent_id) if h.agent_id and self.agents else None
            if ag and agent_os_key(ag) != "macos" and self.service_config({**ag, "host_key": h.key}).get("on"):
                out.append({"key": h.key, "name": h.name, "live": agentlive.state(self.live.get(h.agent_id), time.time())[0] == "live",
                            "for": sorted(x.name for x in self.hosts.values() if x.relay == h.key)})
        return sorted(out, key=lambda x: x["name"].lower())

    def live_view(self, h: Host) -> dict | None:
        return agentlive.view(self.live.get(h.agent_id or ""), time.time()) if h.agent_id else None

    async def set_secret_scan(self, h: Host, mode: str, paths: list, hours: int, who: str | None) -> None:
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        if mode == "default" and not paths and hours == 24:
            hs.pop("secret_scan", None)
        else:
            hs["secret_scan"] = {"mode": mode, "paths": paths, "hours": hours}
        self._save_agent_settings()
        log.info("%s: password scan set to %s%s by %s", h.name, mode, f" (+{len(paths)} folder{'s' if len(paths) != 1 else ''})" if paths else "",
                 who or "someone")
        ag = self.agents.agents.get(h.agent_id) if h.agent_id else None
        if ag and not self.secret_scan_config({**ag, "host_key": h.key})["on"]:
            self._clear_secrets(ag)  # gone now, not after the agent's next reports
        await self.reevaluate(h)

    # -- installed software ----------------------------------------------
    def _sw_path(self, agent_id: str) -> Path:
        return SOFTWARE_DIR / (re.sub(r"[^A-Za-z0-9_-]", "", str(agent_id))[:64] + ".json")

    def wordpress(self, agent_id: str | None) -> dict:
        """An agent's WordPress sites as last sent: {hash, updated, sites} ({} if none). Cached in memory."""
        if not agent_id:
            return {}
        if agent_id not in self._wp:
            try:
                self._wp[agent_id] = json.loads(self._sw_path(agent_id).with_suffix(".wordpress.json").read_text())
            except (OSError, ValueError):
                self._wp[agent_id] = {}
        return self._wp[agent_id]

    def service_list(self, agent_id: str | None) -> dict:
        """Every service an agent's computer has, as last sent: {hash, updated, list: [{n, d, m}]} ({} if none)."""
        if not agent_id:
            return {}
        if agent_id not in self._svc:
            try:
                self._svc[agent_id] = json.loads(self._sw_path(agent_id).with_suffix(".services.json").read_text())
            except (OSError, ValueError):
                self._svc[agent_id] = {}
        return self._svc[agent_id]

    def _store_services(self, agent: dict, raw, shash: str, now: float) -> None:
        if not isinstance(raw, list):
            return
        clean = []
        for x in raw[:1500]:
            if isinstance(x, dict) and str(x.get("n") or "").strip():
                clean.append({"n": str(x["n"]).strip()[:120], "d": str(x.get("d") or "").strip()[:160],
                              "m": str(x.get("m") or "")[:12] if str(x.get("m") or "") in ("Auto", "Manual", "Disabled", "Boot", "System") else ""})
        self._svc[agent["id"]] = rec = {"hash": shash, "updated": int(now), "list": clean}
        self.want_svc.discard(agent["id"])
        try:
            SOFTWARE_DIR.mkdir(parents=True, exist_ok=True)
            p = self._sw_path(agent["id"]).with_suffix(".services.json")
            privfile.write(p, json.dumps(rec, separators=(",", ":")))
        except OSError as err:
            log.warning("Couldn't save the service list for %s: %s", agent.get("hostname"), err)

    def services_seen(self) -> list[dict]:
        """The services the agents' computers have, to pick from in Settings: [{name, display, os, devices}],
        commonest first (Windows and Linux separately: the same name can mean different things)."""
        seen: dict = {}
        for aid, a in (self.agents.agents.items() if self.agents else []):
            os_ = "linux" if a.get("os_family") == "linux" else "windows"
            for x in self.service_list(aid).get("list") or []:
                k = (os_, x["n"].lower())
                e = seen.setdefault(k, {"name": x["n"], "display": x["d"] or x["n"], "os": os_, "devices": 0})
                e["devices"] += 1
        return sorted(seen.values(), key=lambda e: (-e["devices"], e["display"].lower()))[:1500]

    def watch_for(self, agent: dict) -> list[str]:
        """The extra services an agent watches: Settings' list for every server, then its own device's."""
        out = [str(x).strip() for x in self.opts.get("agent_watch_services") or [] if str(x).strip()]
        h = self.hosts.get(agent.get("host_key") or "")
        own = ((self.agent_settings["hosts"].get(h.key) or {}).get("watch") or []) if h else []
        low = {x.lower() for x in out}
        return out + [x for x in own if x.lower() not in low]

    async def set_watch(self, h: Host, name: str, on: bool, who: str | None) -> None:
        """Watch a service on just this device (or stop)."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        lst = [x for x in hs.get("watch") or [] if x.lower() != name.lower()]
        if on:
            lst.append(name)
        if lst:
            hs["watch"] = lst
        else:
            hs.pop("watch", None)
        if not on:
            self._unwatch(h, [name])
        else:
            (hs.get("unwatched") or {}).pop(name.lower(), None)
        self._save_agent_settings()
        log.info("%s: %s %s by %s", h.name, "watching" if on else "no longer watching", name, who or "someone")
        if h.agent_id and h.agent_report:
            await self.reevaluate(h)   # a service no longer watched stops alerting now, not at the next report

    def _unwatch(self, h: Host, names) -> None:
        """Services Rollcall has stopped asking this device's agent to watch. The agent only hears so in the reply to
        its next report, so that report still has them: they're left out of it, and the entry goes once a later
        report arrives (anything still "Requested" then was asked for on the computer itself, at install)."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        still = {x.lower() for x in self.watch_for({"host_key": h.key})}
        un = hs.setdefault("unwatched", {})
        for n in names:
            if n.lower() not in still:
                un[n.lower()] = {"at": time.time()}
        if not un:
            hs.pop("unwatched", None)

    def _unwatched_now(self, h: Host, received: float | None = None) -> set:
        """The names to leave out of this device's report; with `received` (a new report), move each entry on."""
        hs = self.agent_settings["hosts"].get(h.key) or {}
        un = hs.get("unwatched") or {}
        if received is not None and un:
            for n, e in list(un.items()):
                if e.get("told") is None:
                    if received > e.get("at", 0):
                        e["told"] = received      # the reply to this report tells the agent
                elif received > e["told"]:
                    del un[n]                     # the agent knows now
            if not un:
                hs.pop("unwatched", None)
            self._save_agent_settings()
        return set(un)

    @staticmethod
    def _without(report: dict, names: set) -> dict:
        """The report with services Rollcall no longer asks for taken out of its watched list."""
        svc = report.get("services") if names else None
        if not isinstance(svc, dict) or not svc.get("watched"):
            return report
        keep = [x for x in svc["watched"] if not (x.get("role") == "Requested" and str(x.get("name") or "").lower() in names)]
        return report if len(keep) == len(svc["watched"]) else {**report, "services": {**svc, "watched": keep}}

    def hardware(self, agent_id: str | None) -> dict:
        """An agent's hardware specs as last sent: {hash, updated, hw} ({} if none). Cached in memory."""
        if not agent_id:
            return {}
        if agent_id not in self._hw:
            try:
                self._hw[agent_id] = json.loads(self._sw_path(agent_id).with_suffix(".hardware.json").read_text())
            except (OSError, ValueError):
                self._hw[agent_id] = {}
        return self._hw[agent_id]

    def _store_hardware(self, agent: dict, raw, hhash: str, now: float) -> None:
        hw = agentlib.clean_hardware(raw)
        if hw is None:
            return
        old = (self.hardware(agent["id"]).get("hw") or {})
        self._hw[agent["id"]] = rec = {"hash": hhash, "updated": int(now), "hw": hw}
        self.want_hw.discard(agent["id"])
        try:
            SOFTWARE_DIR.mkdir(parents=True, exist_ok=True)
            p = self._sw_path(agent["id"]).with_suffix(".hardware.json")
            privfile.write(p, json.dumps(rec, separators=(",", ":")))
        except OSError as err:
            log.warning("Couldn't save the hardware specs for %s: %s", agent.get("hostname"), err)
        if old and (old.get("memory") or {}).get("modules") != hw["memory"]["modules"]:
            log.info("%s: its memory changed (%d MB in %d module%s)", agent.get("hostname"), sum(x["size_mb"] for x in hw["memory"]["modules"]),
                     len(hw["memory"]["modules"]), "" if len(hw["memory"]["modules"]) == 1 else "s")

    def _store_wordpress(self, agent: dict, sites, whash: str, now: float) -> None:
        clean = wplib.clean(sites)
        old = self.wordpress(agent["id"])
        wp = {"hash": whash, "updated": int(now), "sites": clean}
        self._wp[agent["id"]] = wp
        self.want_wp.discard(agent["id"])
        try:
            SOFTWARE_DIR.mkdir(parents=True, exist_ok=True)
            p = self._sw_path(agent["id"]).with_suffix(".wordpress.json")
            privfile.write(p, json.dumps(wp, separators=(",", ":")))
        except OSError as err:
            log.warning("Couldn't save the WordPress list for %s: %s", agent.get("hostname"), err)
        if [(w["site"], w["path"]) for w in clean] != [(w["site"], w["path"]) for w in old.get("sites") or []]:
            log.info("%s: %d WordPress site%s", agent.get("hostname"), len(clean), "" if len(clean) == 1 else "s")
        if wplib.wanted(clean) - set(self.wpdata.info) and self.opts.get("wordpress_checks", True):
            task = getattr(self, "_wp_task", None)
            if task:  # new plugins: ask wordpress.org about them now rather than within the hour
                task.cancel()
                self._wp_task = asyncio.create_task(self.wp_loop(first_wait=5))

    def wordpress_check(self, h: Host) -> dict | None:
        """The WordPress agent check: amber when updates are waiting or a plugin has been closed on wordpress.org."""
        if not self.opts.get("wordpress_checks", True) or not h.agent_id:
            return None
        sites = self.wordpress(h.agent_id).get("sites")
        if not sites:
            return None
        upd = wplib.updates(sites, self.wpdata)
        if not self.wpdata.core.get("at") and not self.offline():
            return {"key": "wordpress", "label": "WordPress", "level": agentlib.OK,
                    "detail": f"{len(sites)} site{'s' if len(sites) != 1 else ''}; checking wordpress.org for updates"}
        level, detail = wplib.check(sites, upd)
        return {"key": "wordpress", "label": "WordPress", "detail": detail, "level": agentlib.WARN if level == "warn" else agentlib.OK,
                "ids": wplib.issue_ids(sites, upd)}

    def wordpress_view(self, h: Host) -> dict | None:
        """For the WordPress tab."""
        wp = self.wordpress(h.agent_id) if h.agent_id else {}
        if not wp.get("sites"):
            return None
        upd = wplib.updates(wp["sites"], self.wpdata)
        vul = {}
        if self.opts.get("vuln_checks", True):
            for f in self.wp_findings(h):
                vul.setdefault(f["what"], []).append({k: f[k] for k in ("cve", "score", "exploited", "fixed", "title", "ref")})
        return {"sites": wp["sites"], "updates": upd, "updated": wp.get("updated"), "vulns": vul,
                "on": bool(self.opts.get("wordpress_checks", True)), "offline": self.offline(),
                "wordfence": bool(self.opts.get("wordfence_api_key")), "data": self.wpdata.status(),
                "linux": ((self.agents.agents.get(h.agent_id) or {}).get("os_family") == "linux") if self.agents else False}

    def wp_findings(self, h: Host) -> list:
        sites = self.wordpress(h.agent_id).get("sites") if h.agent_id else None
        if not sites or not self.wpdata.wf or not self.opts.get("wordpress_checks", True):
            return []
        wp = self.wordpress(h.agent_id)
        key = (wp.get("hash"), wp.get("updated"), self.wpdata.version, len(self.vulnfeeds.kev), self.vulnfeeds.version)
        hit = self._wpf.get(h.agent_id)
        if not hit or hit[0] != key:
            hit = (key, wplib.findings(sites, self.wpdata.wf, self.vulnfeeds.kev))
            self._wpf[h.agent_id] = hit
        return hit[1]

    def a1_on(self) -> bool:
        o = self.opts
        return o.get("action1_region", "off") in a1lib.REGIONS and bool(o.get("action1_client_id")) and bool(o.get("action1_client_secret"))

    def _a1_hosts(self) -> list:
        """Rollcall's devices to match to Action1's endpoints: [(key, name, address, agent hostname)]."""
        ags = self.agents.agents if self.agents else {}
        return [(h.key, h.name, h.ip or h.host, (ags.get(h.agent_id) or {}).get("hostname") or "") for h in list(self.hosts.values())]

    def a1_matches(self) -> dict:
        """{host key: its Action1 endpoint}, worked out again only when the endpoints or the devices change."""
        d = self.a1.get("data") if self.a1_on() else None
        if not d:
            return {}
        hosts = self._a1_hosts()
        key = (d.get("read"), tuple(hosts))
        if not self._a1m or self._a1m[0] != key:
            self._a1m = (key, a1lib.match(d.get("endpoints") or [], hosts))
        return self._a1m[1]

    # ---- Backup windows (backupwin.py) ----
    def bw_merge(self, agent: dict, report: dict, now: float) -> None:
        """A Veeam server's backup windows, from its agent's report: kept (8 days) and saved when they change."""
        data = ((report.get("checks") or {}).get("backups") or {}).get("windows")
        if not isinstance(data, dict) or not bwlib.merge(self.bw, str(agent.get("id")), data, now):
            return
        self._bwi = None
        try:
            privfile.write(BW_PATH, json.dumps(self.bw))
        except OSError as e:
            log.warning("Couldn't save the backup windows: %s", e)

    def _bw_vm(self, h: Host) -> str | None:
        """The VM (as Veeam names it) that's this device: by its name, its agent's computer name or its host name."""
        if not self.bw["vms"]:
            return None
        if self._bwi is None:
            self._bwi = bwlib.index(self.bw)
        ag = (self.agents.agents.get(h.agent_id) or {}) if self.agents and h.agent_id else {}
        for n in (h.name, ag.get("hostname"), h.host):
            k = self._bwi.get(bwlib.short(n or ""))
            if k:
                return k
        return None

    def bw_windows(self, h: Host, now: float | None = None) -> tuple[list, dict | None]:
        """A device's backup windows (oldest first) and its usual one."""
        vk = self._bw_vm(h)
        if not vk:
            return [], None
        now = now or time.time()
        wins = bwlib.windows(self.bw, vk, now)
        return wins, bwlib.usual(wins, now)

    def backup_label(self, h: Host, t: float, now: float | None = None) -> str | None:
        """Why a device was being backed up at time t ("File servers backup"), or None."""
        now = now or time.time()
        wins, u = self.bw_windows(h, now)
        return bwlib.label_at(wins, u, t, now) if wins else None

    def backup_view(self, h: Host) -> dict | None:
        """For the device's details: its last backup, the one running now and its usual time."""
        now = time.time()
        wins, u = self.bw_windows(h, now)
        if not wins:
            return None
        return {**bwlib.describe(wins, u, now), "vm": (self.bw["vms"].get(self._bw_vm(h) or "") or {}).get("name")}

    def bw_settings(self, h: Host, now: float, report: dict | None = None) -> dict:
        """For evaluate(): the device's backup windows, and (a Hyper-V host) each VM's."""
        wins, u = self.bw_windows(h, now)
        out = {"windows": wins, "usual": u, "now": now} if wins else {"now": now}
        vms = (((report or h.agent_report) or {}).get("checks") or {}).get("hyperv")
        if isinstance(vms, list) and self.bw["vms"]:
            idx = self._bwi if self._bwi is not None else bwlib.index(self.bw)
            out["vms"] = {}
            for v in vms:
                k = idx.get(bwlib.short(v.get("name") or "")) if isinstance(v, dict) else None
                if k:
                    w = bwlib.windows(self.bw, k, now)
                    out["vms"][bwlib.vm_key(v.get("name"))] = {"windows": w, "usual": bwlib.usual(w, now)}
        return out

    def a1_automations(self, h: Host) -> list:
        """The Action1 automations that cover a device, with their last runs (1.121)."""
        e = self.a1_matches().get(h.key)
        d = self.a1.get("data") or {}
        return a1lib.for_endpoint(e, d.get("schedules") or [], d.get("runs") or [], time.time()) if e else []

    def a1_restart_label(self, h: Host, t: float) -> str | None:
        e = self.a1_matches().get(h.key)
        d = self.a1.get("data") or {}
        return a1lib.restart_label(e, d.get("schedules") or [], d.get("runs") or [], t) if e else None

    SOFT_FAIL_DAYS = 7

    def software_change_check(self, h: Host) -> dict | None:
        """Amber while an install, uninstall or WordPress update from Rollcall failed in the last week (owner, 26 Dec:
        "Uninstall failed ... blocked by group policy" showed only on the Software list). Acknowledging it covers those
        failures; another one alerts again. One that later worked for the same app clears."""
        if not getattr(self, "actions", None):
            return None
        now, fails, later_ok = time.time(), [], set()
        tgt = lambda a: (a["action"], a.get("app") or "", a.get("code") or "", a.get("arch") or "",   # noqa: E731
                         str(a.get("dir") or "").lower(), a.get("kind") or "", a.get("slug") or "")
        for a in self.actions.for_device(h.key):   # newest first
            if a["action"] not in actlib.SOFTWARE_ONLY:
                continue
            t = tgt(a)
            if a["state"] == "done":
                later_ok.add(t)
            elif a["state"] == "failed" and t not in later_ok and now - float(a.get("updated") or a.get("at") or 0) < self.SOFT_FAIL_DAYS * 86400:
                later_ok.add(t)   # one failure per app: the newest
                what = {"app_uninstall": "Uninstall", "app_install": "Install", "pkg_install": "Install", "wp_update": "WordPress update"}[a["action"]]
                name = (a.get("name") if a["action"] == "wp_update" else a.get("app")) or ""
                if a["action"] == "app_install":
                    name = (appupdate.catalog_entry(name) or (0, name))[1]
                fails.append((a["id"], f"{what} of {name}{' (32-bit)' if a.get('arch') == 'x86' else ''} failed: {a.get('detail') or 'no reason given'}"))
        if not fails:
            return None
        return {"key": "softchanges", "label": "Software changes", "level": agentlib.WARN, "ids": sorted(i for i, _ in fails),
                "detail": "; ".join(t for _, t in fails)[:600]}

    def bitlocker_keys_in_ad(self) -> dict | None:
        """{computer: {recovery password ID: when}} from the newest domain report that lists them (a PDC emulator's
        agent, Windows 2.1.18), or None when none has yet."""
        best = None
        for o in self.hosts.values():
            dm = ((o.agent_report or {}).get("checks") or {}).get("domain") or {}
            if "bitlocker_keys" in dm and (best is None or str(dm.get("checked") or "") > str(best.get("checked") or "")):
                best = dm
        if best is None:
            return None
        hit = getattr(self, "_bl_ad", None)
        if hit and hit[0] is best:
            return hit[1]
        idx: dict = {}
        for k in best["bitlocker_keys"]:
            idx.setdefault(k["c"], {})[k["id"]] = k.get("at") or ""
        self._bl_ad = (best, idx)
        return idx

    def bitlocker_key_check(self, h: Host) -> dict | None:
        """The "BitLocker key in AD" check (1.146): amber while a protected drive's current recovery key isn't in AD."""
        r = h.agent_report or {}
        bl = (r.get("checks") or {}).get("bitlocker")
        if r.get("os_family") == "linux" or not bl:
            return None
        res = agentlib.bitlocker_key_state(bl, r.get("hostname") or h.name, self.bitlocker_keys_in_ad(), r.get("part_of_domain") is True)
        if not res:
            return None
        return {"key": "blkey", "label": "BitLocker key in AD", "level": res[0], "detail": res[1]}

    def action1_check(self, h: Host) -> dict | None:
        """The "Updates (Action1)" agent check, for a device Action1 manages."""
        e = self.a1_matches().get(h.key)
        return a1lib.check(e, time.time()) if e else None

    def action1_status(self) -> dict:
        """For Settings: whether Rollcall can read Action1, and the gaps either way: devices with Rollcall's agent
        that Action1 doesn't know, and Action1 endpoints that aren't in Rollcall."""
        d = self.a1.get("data") or {}
        eps = d.get("endpoints") or [] if self.a1_on() else []
        m = self.a1_matches()
        matched = {id(e) for e in m.values()}
        ags = self.agents.agents if self.agents else {}
        missing = sorted((h.name for h in self.hosts.values() if h.agent_id and h.key not in m
                          and (ags.get(h.agent_id) or {}).get("os_family") == "windows"), key=str.lower)
        unknown = sorted((e["name"] for e in eps if id(e) not in matched), key=str.lower)
        return {"on": self.a1_on(), "read": d.get("read") if self.a1_on() else None, "tried": self.a1.get("tried"),
                "error": self.a1.get("error") or "", "endpoints": len(eps), "matched": len(m),
                "critical": sum(1 for e in m.values() if e["critical"]), "not_in_action1": missing, "not_in_rollcall": unknown,
                # Automations (1.121): how many, and the runs of the last week that didn't succeed
                "automations": len(d.get("schedules") or []) if self.a1_on() else 0, "auto_error": d.get("auto_error") or "",
                "failed_runs": [{"name": (next((x["name"] for x in d.get("schedules") or [] if x["id"] == r["schedule"]), r["name"] or r["schedule"])),
                                 "start": r.get("start"), "status": r.get("status")}
                                for r in (d.get("runs") or []) if self.a1_on() and a1lib.run_state(r) == "bad"
                                and (r.get("start") or 0) > time.time() - 7 * 86400][:20]}

    async def a1_read(self) -> bool:
        """Read Action1 now; True if what it says changed."""
        o = self.opts
        self.a1["tried"] = time.time()
        try:
            async with ClientSession(timeout=ClientTimeout(total=300, sock_connect=30, sock_read=120)) as session:
                d = await a1lib.read(session, o["action1_region"], str(o["action1_client_id"]).strip(),
                                     str(o["action1_client_secret"]).strip(), str(o.get("action1_org") or "").strip())
        except a1lib.Action1Error as err:
            self.a1["error"] = str(err)
            log.warning("Action1: %s", err)
            return False
        except (ClientError, asyncio.TimeoutError, ValueError) as err:
            self.a1["error"] = f"couldn't reach Action1 ({err or type(err).__name__})"
            log.warning("Action1: %s", self.a1["error"])
            return False
        old = self.a1.get("data") or {}
        self.a1.update(data=d, error="")
        try:
            VULN_DIR.mkdir(parents=True, exist_ok=True)
            privfile.write(VULN_DIR / "action1.json", json.dumps(d, separators=(",", ":")))
        except OSError as err:
            log.warning("Couldn't save the Action1 endpoints: %s", err)
        if not old:
            log.info("Action1: %d endpoint%s in %d organization%s", len(d["endpoints"]), "" if len(d["endpoints"]) == 1 else "s",
                     d["orgs"], "" if d["orgs"] == 1 else "s")
        now = time.time()  # changed: anything a check shows (not just when each endpoint was last seen)
        def shown(x):
            return [(e["id"], e["name"], e["address"], a1lib.check(e, now)) for e in x.get("endpoints") or []]
        return shown(old) != shown(d)

    async def a1_loop(self, first_wait: float = 30) -> None:
        """Read Action1 every half hour (when it's set up), then judge the devices it manages again if anything changed."""
        await asyncio.sleep(first_wait)
        while True:
            try:
                if not self.a1_on():
                    self.a1.update(error="", data=None)
                    self._a1m = None
                    for h in list(self.hosts.values()):
                        if h.agent_id and h.agent_report and any(s.key == "agent_action1" for s in h.agent_checks):
                            await self.reevaluate(h)
                elif not self.offline() and await self.a1_read():
                    for h in list(self.hosts.values()):
                        if h.agent_id and h.agent_report:
                            await self.reevaluate(h)
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                log.warning("Action1: read failed (%s); trying again in half an hour", err)
            await asyncio.sleep(a1lib.EVERY)

    async def wp_loop(self, first_wait: float = 60) -> None:
        """Ask wordpress.org about the plugins and themes in use (daily) and fetch the Wordfence feed (when there's a
        key), then judge the devices with WordPress sites again if anything changed."""
        await asyncio.sleep(first_wait)
        while True:
            try:
                slugs = set()
                hosts = [h for h in list(self.hosts.values()) if h.agent_id and self.wordpress(h.agent_id).get("sites")]
                for h in hosts:
                    slugs |= wplib.wanted(self.wordpress(h.agent_id)["sites"])
                if hosts and self.opts.get("wordpress_checks", True) and not self.offline():
                    async with ClientSession(timeout=ClientTimeout(total=1800, sock_connect=30, sock_read=300)) as session:
                        changed = await self.wpdata.refresh(session, time.time(), slugs, str(self.opts.get("wordfence_api_key") or ""))
                    if changed:
                        self._vf.clear()
                        for h in hosts:
                            await self.reevaluate(h)
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                log.warning("WordPress: update failed (%s); trying again in an hour", err)
            await asyncio.sleep(3600)

    def software(self, agent_id: str | None) -> dict:
        """An agent's last software list: {hash, updated, apps, changes} ({} if none yet). Cached in memory."""
        if not agent_id:
            return {}
        if agent_id not in self._sw:
            try:
                self._sw[agent_id] = json.loads(self._sw_path(agent_id).read_text())
            except (OSError, ValueError):
                self._sw[agent_id] = {}
        return self._sw[agent_id]

    def _store_apps(self, agent: dict, apps, ahash: str, now: float) -> None:
        """Keep the new list, and log what was installed, removed or updated since the last one."""
        clean = []
        for a in apps if isinstance(apps, list) else []:
            if not isinstance(a, dict) or not str(a.get("name") or "").strip():
                continue
            clean.append({"name": str(a["name"]).strip()[:150], "version": str(a.get("version") or "")[:60],
                          "publisher": str(a.get("publisher") or "")[:100], "installed": str(a.get("installed") or "")[:10],
                          "size_mb": a["size_mb"] if isinstance(a.get("size_mb"), (int, float)) and a["size_mb"] >= 0 else 0,
                          "arch": str(a.get("arch") or "")[:12], "scope": "user" if a.get("scope") == "user" else "machine",
                          **({"code": str(a["code"])[:100]} if a.get("code") else {}),
                          **({"src": str(a["src"])[:150], "srcver": str(a.get("srcver") or "")[:60]} if a.get("src") else {}),
                          **({"available": str(a["available"])[:60]} if a.get("available") else {}),
                          # Windows agent 1.0.62: whose per-user list it's in, and the program's own file (its real
                          # version, or gone: an entry left behind when the program was removed)
                          **({"user": str(a["user"])[:60]} if a.get("user") else {}),
                          **({"file": str(a["file"])[:260]} if a.get("file") else {}),
                          **({"file_ver": re.sub(r"\s*,\s*", ".", str(a["file_ver"]))[:60]} if a.get("file_ver") else {}),  # VLC: 3,0,21,0
                          **({"gone": True} if a.get("gone") is True else {}),
                          **({"orphan": True} if a.get("orphan") is True else {})})
            if len(clean) >= 5000:
                break
        old = self.software(agent["id"])
        changes = list(old.get("changes") or [])
        if old.get("apps") is not None:
            key = lambda a: (a["name"].lower(), a["arch"], a["scope"])  # noqa: E731
            before, after = {}, {}
            for a in old["apps"]:
                before.setdefault(key(a), []).append(a["version"])
            for a in clean:
                after.setdefault(key(a), []).append(a["version"])
            at = int(now)
            for k in after.keys() - before.keys():
                changes.append({"at": at, "change": "installed", "name": next(a["name"] for a in clean if key(a) == k), "version": ", ".join(after[k])})
            for k in before.keys() - after.keys():
                changes.append({"at": at, "change": "removed", "name": next(a["name"] for a in old["apps"] if key(a) == k), "version": ", ".join(before[k])})
            for k in after.keys() & before.keys():
                if sorted(after[k]) != sorted(before[k]):
                    vk = lambda v: [int(x) if x.isdigit() else x for x in re.split(r"[.\-+_ ]", v)]  # noqa: E731
                    try:
                        down = max(map(vk, after[k])) < max(map(vk, before[k]))
                    except TypeError:  # versions that don't compare (mixed text and numbers)
                        down = False
                    changes.append({"at": at, "change": "downgraded" if down else "updated", "name": next(a["name"] for a in clean if key(a) == k),
                                    "version": ", ".join(after[k]), "was": ", ".join(before[k])})
        changes = [c for c in changes if c.get("at", 0) >= now - 180 * DAY][-500:]
        sw = {"hash": ahash, "updated": int(now), "apps": clean, "changes": changes, "first": old.get("first") or int(now)}
        self._sw[agent["id"]] = sw
        self.want_apps.discard(agent["id"])
        try:
            SOFTWARE_DIR.mkdir(parents=True, exist_ok=True)
            privfile.write(self._sw_path(agent["id"]), json.dumps(sw, separators=(",", ":")))
        except OSError as err:
            log.warning("Couldn't save the software list for %s: %s", agent.get("hostname"), err)
        n = len(changes) - len(old.get("changes") or [])
        log.info("%s: software list %s (%d programs%s)", agent.get("hostname"), "updated" if old else "received", len(clean),
                 f", {n} change{'s' if n != 1 else ''}" if old and n > 0 else "")

    BROWSER_IDS = {"Google Chrome": "Google.Chrome", "Microsoft Edge": "Microsoft.Edge"}

    def browser_latest(self) -> dict:
        """Chrome's and Edge's newest versions for the Browser updates box: {name: {"version", "from"}}. From Google's
        and Microsoft's release feeds when online, else the winget catalogue (whose Edge can lag by months: owner,
        11 Dec), and never older than the newest installed on any device here."""
        wg = {}
        if self.winget:
            for name, pid in self.BROWSER_IDS.items():
                try:
                    v = self.winget.latest(pid)
                except Exception:  # noqa: BLE001
                    v = None
                if v:
                    wg[name] = v
        seen: dict = {}
        for h in list(self.hosts.values()):
            for b in ((h.agent_report or {}).get("checks") or {}).get("browsers") or []:
                if isinstance(b, dict) and b.get("name") in self.BROWSER_IDS:
                    seen[b["name"]] = browserver.newest(seen.get(b["name"]), b.get("version"), b.get("staged"))
        fd = {k: v for k, v in (self.__dict__.get("browser_feed") or {}).items() if isinstance(v, dict)}
        out = browserver.latest({k: v.get("version") for k, v in fd.items()}, wg, {k: v for k, v in seen.items() if v})
        for k, v in out.items():
            if v["from"] == "feed" and fd.get(k, {}).get("rolling"):
                v["rolling"] = fd[k]["rolling"]  # newer, but only going out to some users so far
        return out

    async def io_loop(self) -> None:
        """Once a minute: what Rollcall read from and wrote to disk, and a line in the log for a heavy minute."""
        while True:
            try:
                row = self.io.sample()
                if row and row["read"] >= rcio.WARN_BPS:
                    log.warning("Rollcall read %.0f MB/s from disk over the last minute%s", row["read"] / 1048576,
                                f", while {', '.join(row['what'])}" if row["what"] else " (nothing big under way: ordinary work)")
            except Exception as err:  # noqa: BLE001
                log.debug("Disk reads: %s", err)
            await asyncio.sleep(60)

    async def badlist_loop(self) -> None:
        """Every 6 hours when online, with the compromise check on: known-bad addresses from abuse.ch (Feodo Tracker,
        free; ThreatFox too with a key). Saved, so a restart or a spell offline keeps the last lists."""
        self.load_badlist()
        await asyncio.sleep(40)
        while True:
            if self.opts.get("compromise_check", True) and not self.offline():
                got, info = {}, {}
                try:
                    async with ClientSession(timeout=ClientTimeout(total=120)) as session:
                        async with session.get(badlib.FEODO_URL) as r:
                            if r.status != 200:
                                raise RuntimeError(f"HTTP {r.status}")
                            f = badlib.from_feodo(await r.json(content_type=None))
                        got.update(f)
                        info["feodo"] = {"n": len(f), "at": int(time.time())}
                        key = str(self.opts.get("threatfox_api_key") or "").strip()
                        fresh_h: dict = {}
                        if key:
                            async with session.post(badlib.THREATFOX_URL, json={"query": "get_iocs", "days": 7}, headers={"Auth-Key": key}) as r:
                                if r.status != 200:
                                    raise RuntimeError(f"ThreatFox: HTTP {r.status}")
                                doc = await r.json(content_type=None)
                            t = badlib.from_threatfox(doc)
                            for ip, v in t.items():
                                got.setdefault(ip, v)
                            info["threatfox"] = {"n": len(t), "at": int(time.time())}
                            fresh_h.update(badlib.hashes_from_threatfox(doc))
                            # MalwareBazaar's recent additions (the same abuse.ch key): file hashes, kept 30 days here
                            try:
                                async with session.get(badlib.BAZAAR_URL.format(key=quote(key, safe=""))) as r:
                                    if r.status == 200:
                                        body = await r.read()
                                        text = body.decode("utf-8", "replace")
                                        if body[:2] == b"PK":   # sometimes zipped
                                            import io
                                            import zipfile
                                            with zipfile.ZipFile(io.BytesIO(body)) as z:
                                                text = z.read(z.namelist()[0]).decode("utf-8", "replace")
                                        b = badlib.hashes_from_bazaar(text)
                                        fresh_h.update({h: v for h, v in b.items() if h not in fresh_h})
                                        info["malwarebazaar"] = {"n": len(b), "at": int(time.time())}
                                    else:
                                        log.info("Compromise check: MalwareBazaar answered HTTP %s; its file list is skipped this time", r.status)
                            except Exception as err:  # noqa: BLE001
                                log.info("Compromise check: couldn't fetch MalwareBazaar's recent files (%s)", err)
                        hashes = badlib.keep_hashes(self.__dict__.get("badhashes") or {}, fresh_h, time.time())
                        if hashes:
                            info["hashes"] = {"n": len(hashes), "at": int(time.time())}
                    self.badlist, self.badhashes, self.badlist_info = got, hashes, info
                    BADLIST_PATH.write_text(json.dumps({"ips": got, "hashes": hashes, "info": info}))
                    log.info("Compromise check: %d known-bad addresses, %d known-bad files (%s)", len(got), len(hashes),
                             ", ".join(f"{k} {v['n']}" for k, v in info.items()))
                    self.recheck_bad_files()
                except Exception as err:  # noqa: BLE001
                    log.warning("Compromise check: couldn't download the known-bad addresses (%s); keeping the last list", err)
                    self.badlist_info = {**self.badlist_info, "error": str(err)[:200]}
            await asyncio.sleep(6 * 3600)

    def load_badlist(self) -> None:
        try:
            saved = json.loads(BADLIST_PATH.read_text())
            self.badlist, self.badhashes, self.badlist_info = saved.get("ips") or {}, saved.get("hashes") or {}, saved.get("info") or {}
        except (OSError, ValueError):
            self.badlist, self.badhashes, self.badlist_info = {}, {}, {}

    def bad_files(self, h: Host) -> int:
        """The programs h starts by itself (agent 1.0.94 sends their SHA-256) that are on a known-bad file list:
        each a red finding. Returns how many new."""
        bad = self.__dict__.get("badhashes") or {}
        if not bad or not h.agent_id:
            return 0
        d = self.ioc.get(h.agent_id)
        if not d.get("baseline_at"):
            return 0
        n = 0
        for i in (d.get("hashes") or {}).values():
            info = bad.get(i.get("h") or "")
            if info and self.ioc.badfile(h.agent_id, i, info):
                n += 1
                log.warning("%s: %s starts %s, a known-bad file (%s, %s)", h.name, i.get("n"), i.get("p"), info.get("what"), info.get("src"))
        if n:
            self.publish_soon(h)
        return n

    def recheck_bad_files(self) -> None:
        """A new list: every device's programs looked at again (a file can turn out bad after it's been seen)."""
        for h in list(self.hosts.values()):
            try:
                self.bad_files(h)
            except Exception as err:  # noqa: BLE001
                log.debug("%s: bad files: %s", h.name, err)

    def bad_seen(self, h: Host, ip: str, how: str, when: str) -> None:
        """One device talking to a known-bad address: a red finding on it (devices with an agent), or the log."""
        info = (self.__dict__.get("badlist") or {}).get(ip)
        if not info:
            return
        if h.agent_id and self.ioc.get(h.agent_id).get("baseline_at"):
            e = self.ioc.badip(h.agent_id, ip, info, how, when)
            if e:
                log.warning("%s: talking to %s, a known-bad address (%s, %s): %s", h.name, ip, info.get("what"), info.get("src"), how)
                self.publish_soon(h)
        else:
            log.warning("%s: talking to %s, a known-bad address (%s, %s): %s (no agent here, so it's only in the log)", h.name, ip, info.get("what"), info.get("src"), how)

    def _bad_in_syslog(self, fw: Host, ts: float, msg: str) -> None:
        """A firewall's log line naming a known-bad address. A device on your side of it with an agent: a red finding on
        it, as before. Otherwise it's counted on the firewall's page, and anything that got through to an address on
        your side is a finding there (1.134, owner 14 Dec: one warning in Rollcall's own log for every scanner the
        firewall dropped was noise, and Rollcall's log is for Rollcall)."""
        bad = self.__dict__.get("badlist") or {}
        hits = badlib.in_line(msg, bad)
        if not hits:
            return
        how = knownbad.verdict(msg)
        when = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        inside = badlib.inside(msg)
        dev, local = None, inside[0] if inside else None
        for addr in inside:
            dev = next((o for o in self.hosts.values() if addr in (o.ip, o.host) and o is not fw), None)
            if dev:
                local = addr
                break
        if dev and dev.agent_id and self.ioc.get(dev.agent_id).get("baseline_at"):
            for ip in hits:
                self.bad_seen(dev, ip, f"in {fw.name}'s log ({how})", when)
        for ip in hits:
            x = self.fwbad.add(fw.key, ts, ip, bad[ip], how, inside=local, device=dev.name if dev else None)
            if x and x["lines"] == 1:
                log.debug("%s's log: %s (%s) %s %s", fw.name, ip, bad[ip].get("what"), how, local)
                self.publish_soon(fw)
        self.fwbad.save()

    async def browser_feed_loop(self) -> None:
        """Every 6 hours when online: the newest stable Chrome and Edge for Windows from Google and Microsoft."""
        try:
            self.browser_feed = json.loads(BROWSER_FEED_PATH.read_text())
        except (OSError, ValueError):
            self.browser_feed = {}
        await asyncio.sleep(30)
        while True:
            if not self.offline():
                got = dict(self.browser_feed)
                for name, url, parse in (("Google Chrome", browserver.CHROME_URL, browserver.chrome_from),
                                         ("Microsoft Edge", browserver.EDGE_URL, browserver.edge_from)):
                    try:
                        async with ClientSession(timeout=ClientTimeout(total=60)) as session:
                            async with session.get(url) as r:
                                if r.status != 200:
                                    raise RuntimeError(f"HTTP {r.status}")
                                doc = await r.json(content_type=None)
                                v = parse(doc)
                        if v:
                            got[name] = {"version": v, "at": int(time.time())}
                            rolling = browserver.chrome_rolling(doc) if name == "Google Chrome" else None
                            if rolling:
                                got[name]["rolling"] = rolling
                    except Exception as err:  # noqa: BLE001
                        log.info("Browser versions: couldn't read %s's release feed (%s)", name, err)
                if got != self.browser_feed:
                    self.browser_feed = got
                    try:
                        BROWSER_FEED_PATH.write_text(json.dumps(got))
                    except OSError:
                        pass
                if self._rdweb_servers():   # only asked for when a server here has the web client
                    await self._read_rdweb_catalog()
                if self._cp_servers():      # likewise CyberPanel's latest version (GitHub issue #28)
                    await self._read_cp_latest()
            await asyncio.sleep(6 * 3600)

    def _rdweb_servers(self) -> list:
        return [h for h in self.hosts.values() if isinstance(((h.agent_report or {}).get("checks") or {}).get("rdweb"), dict)]

    async def _read_rdweb_catalog(self) -> None:
        """Microsoft's catalogue of Remote Desktop web client packages, the one Install-RDWebClientPackage uses."""
        try:
            async with ClientSession(timeout=ClientTimeout(total=60)) as session:
                async with session.get(rdweblib.CATALOG_URL) as r:
                    if r.status != 200:
                        raise RuntimeError(f"HTTP {r.status}")
                    got = rdweblib.from_catalog(await r.json(content_type=None))
        except Exception as err:  # noqa: BLE001
            log.info("RD web client: couldn't read Microsoft's catalogue (%s)", err)
            return
        if got and got != self.__dict__.get("rdweb_feed"):
            self.rdweb_feed = {**got, "at": int(time.time())}
            try:
                RDWEB_FEED_PATH.write_text(json.dumps(self.rdweb_feed))
            except OSError:
                pass
            for h in self._rdweb_servers():
                asyncio.create_task(self.reevaluate(h))

    # The Immich API key, set on the dashboard (1.141; owner, 23 Dec): it used to be given only when the Linux agent was
    # installed. Admins set it on the device; Rollcall sends it in that agent's reply, signed with the reply's serial,
    # only over HTTPS and only when the agent's own differs (the agent says which it has by a fingerprint, never the key).
    IMMICH_KEY_MIN = "2.0.2"

    def immich_key_view(self, h: Host) -> dict:
        r = h.agent_report or {}
        ag = (self.agents.agents.get(h.agent_id) or {}) if h.agent_id and self.agents else {}   # the header's version: newer than a report
        fp = r.get("immich_key_id")                                           # sent just before the agent updated itself
        return {"set": bool(h.im_key), "managed": h.im_key_managed, "found": isinstance((r.get("checks") or {}).get("immich"), dict),
                "agent_has": None if not isinstance(fp, str) else bool(fp),
                "in_step": None if not h.im_key_managed or not isinstance(fp, str) else fp == agentlib.immich_key_id(h.im_key),
                "agent_can": bool(h.agent_id) and "linux" in (r.get("os_family"), ag.get("os_family"))
                and any(agentlib.version_at_least(v, self.IMMICH_KEY_MIN) for v in (r.get("agent_version"), ag.get("agent_version")))}

    def immich_key_reply(self, agent: dict, body: dict, via: str, serial) -> dict:
        """{"immich_key": {"key", "sig"}} when this agent's key should change, else {}."""
        h = self.hosts.get(agent.get("host_key") or "")
        if not h or not h.im_key_managed or agent.get("os_family") != "linux" or not isinstance(serial, int):
            return {}
        if not agentlib.version_at_least(body.get("agent_version") or agent.get("agent_version"), self.IMMICH_KEY_MIN):
            return {}
        if body.get("immich_key_id") == agentlib.immich_key_id(h.im_key):
            return {}
        if via not in ("https", "own_cert"):
            if not h.__dict__.get("_im_http_said"):
                h.__dict__["_im_http_said"] = True
                log.warning("%s: the Immich API key wasn't sent, as this agent reports over plain HTTP; it's sent once the agent uses HTTPS", h.name)
            return {}
        return {"immich_key": {"key": h.im_key, "sig": SIGNER.sign(agentlib.immich_key_text(h.im_key) + f"serial={serial}\n".encode())}}

    def _cp_servers(self) -> list:
        return [h for h in self.hosts.values() if isinstance(((h.agent_report or {}).get("checks") or {}).get("cyberpanel"), dict)]

    async def _read_cp_latest(self) -> None:
        """The CyberPanel version its own upgrade installs (cyberpanel.net/version.txt)."""
        try:
            async with ClientSession(timeout=ClientTimeout(total=60)) as session:
                async with session.get(cplib.LATEST_URL) as r:
                    if r.status != 200:
                        raise RuntimeError(f"HTTP {r.status}")
                    got = cplib.from_feed(await r.text())
        except Exception as err:  # noqa: BLE001
            log.info("CyberPanel: couldn't read the latest version (%s)", err)
            return
        if got and got != (self.__dict__.get("cp_feed") or {}).get("version"):
            self.cp_feed = {"version": got, "at": int(time.time())}
            try:
                CP_FEED_PATH.write_text(json.dumps(self.cp_feed))
            except OSError:
                pass
            for h in self._cp_servers():
                asyncio.create_task(self.reevaluate(h))

    def cp_latest(self, also: dict | None = None) -> dict | None:
        """The newest CyberPanel: CyberPanel's own when it could be read, never older than any installed here."""
        fd = self.__dict__.get("cp_feed")
        if fd is None:
            try:
                fd = self.cp_feed = json.loads(CP_FEED_PATH.read_text())
            except (OSError, ValueError):
                fd = self.cp_feed = {}
        seen = [(((h.agent_report or {}).get("checks") or {}).get("cyberpanel") or {}).get("version") for h in self._cp_servers()]
        seen.append((also or {}).get("version"))
        v = cplib.newest(fd.get("version"), *seen)
        if not v:
            return None
        return {"version": v, "from": "CyberPanel" if v == fd.get("version") else "your servers"}

    def rdweb_latest(self, also: dict | None = None) -> dict | None:
        """The newest RD web client: Microsoft's catalogue when it could be read, and never older than the newest
        installed on any server here."""
        fd = self.__dict__.get("rdweb_feed")
        if fd is None:
            try:
                fd = self.rdweb_feed = json.loads(RDWEB_FEED_PATH.read_text())
            except (OSError, ValueError):
                fd = self.rdweb_feed = {}
        seen = [p.get("version") for h in self._rdweb_servers()
                for p in (((h.agent_report or {}).get("checks") or {}).get("rdweb") or {}).get("packages") or []]
        seen += [p.get("version") for p in (also or {}).get("packages") or [] if isinstance(p, dict)]
        v = rdweblib.newest(fd.get("version"), *seen)
        if not v:
            return None
        out = {"version": v, "from": "Microsoft" if v == fd.get("version") else "your servers"}
        if fd.get("min_module") and v == fd.get("version"):
            out["min_module"] = fd["min_module"]
        return out

    def search_all(self, q: str) -> dict:
        """Every device with each word of q somewhere in what Rollcall knows about it: {key: [where it was found]}."""
        q = " ".join(str(q or "").split())[:100]
        if len(q) < 2:
            return {}
        cache = self.__dict__.setdefault("_search_cache", {})
        out = {}
        for h in list(self.hosts.values()):
            if h.removed:
                continue
            agent = (self.agents.agents.get(h.agent_id) if self.agents and h.agent_id else None) or None
            sw, hw = self.software(h.agent_id), self.hardware(h.agent_id)
            ck = (h.name, h.host, h.ip, h.notes, len(h.services), id(h.agent_report), hw.get("hash"), sw.get("hash"), sw.get("updated"))
            got = cache.get(h.key)
            if not got or got[0] != ck:
                got = (ck, searchlib.fields(h, agent, h.agent_report, hw, sw, self.wifi_of(h)))
                cache[h.key] = got
            m = searchlib.match(got[1], q)
            if m:
                out[h.key] = m
        return out

    def winget_found(self) -> list:
        """Every program on the Windows agents' software lists that the winget catalogue knows (one clear match), with
        how many devices have it and how many of those are behind: for Settings' tick boxes (owner, 26 Dec: "enable
        updates for software found on devices if they exist in Winget, maybe tick box options")."""
        if not self.winget or not self.agents:
            return []
        key = (id(self.winget), tuple(sorted((k, self.software(k).get("hash")) for k, a in self.agents.agents.items()
                                             if a.get("os_family") != "linux")))
        if getattr(self, "_wg_found", None) and self._wg_found[0] == key:
            return self._wg_found[1]
        found: dict[str, dict] = {}
        for aid, ag in self.agents.agents.items():
            if ag.get("os_family") == "linux":
                continue
            seen = set()
            for a in self.software(aid).get("apps") or []:
                if a.get("scope") == "user":
                    continue   # installed for one person: not something the agent updates
                try:
                    pkg = self.winget.match(a)
                except Exception:  # noqa: BLE001 - one odd name mustn't stop the rest
                    pkg = None
                if not pkg or pkg[0].casefold() in seen:
                    continue
                seen.add(pkg[0].casefold())
                f = found.setdefault(pkg[0].casefold(), {"id": pkg[0], "name": pkg[1] or a.get("name") or pkg[0], "devices": 0, "behind": 0,
                                                         "latest": pkg[2] or ""})
                f["devices"] += 1
                if pkg[2] and wingetidx.version_lt(str(a.get("version") or ""), pkg[4] or pkg[2]):
                    f["behind"] += 1
        out = sorted(found.values(), key=lambda f: (-f["behind"], -f["devices"], f["name"].casefold()))[:500]
        self._wg_found = (key, out)
        return out

    def software_newer(self, agent_id: str | None) -> dict:
        """{index into the agent's list: {"version", "id"?}} for programs with a newer version available:
        from the package manager on Linux, from the winget catalogue on Windows. Only highlighted, never alerted."""
        sw = self.software(agent_id)
        apps = sw.get("apps") or []
        key = (agent_id, sw.get("hash"), sw.get("updated"), id(self.winget))
        if key in self._newer:
            return self._newer[key]
        linux = (self.agents.agents.get(agent_id) or {}).get("os_family") == "linux" if self.agents else False
        out = {}
        for i, a in enumerate(apps):
            if a.get("available") and a["available"] != a.get("version"):
                out[i] = {"version": a["available"]}
            elif self.winget and not linux:
                try:
                    n = self.winget.newer(a)
                except Exception:  # noqa: BLE001 - one odd name mustn't stop the rest
                    n = None
                if n:
                    out[i] = n
        self._newer = {k: v for k, v in self._newer.items() if k[0] != agent_id}
        self._newer[key] = out
        return out

    # ---- Deployment groups (1.146) ----
    def _agent_for(self, key: str) -> dict | None:
        return next((x for x in (self.agents.agents.values() if self.agents else []) if x.get("host_key") == key), None)

    DEPLOY_OPS = {"install": "app_install", "update": "app_update", "uninstall": "app_uninstall"}

    def deploy_grid(self, g: dict, now: float | None = None) -> dict:
        """A group's devices against its apps: one cell each (deploy.status), and its totals."""
        now = time.time() if now is None else now
        match = self.winget.match if self.winget else None
        items = self.actions.items
        rows, due_by_app = [], {}
        for key in g["devices"]:
            h = self.hosts.get(key)
            if not h or h.removed:
                continue
            ag = self._agent_for(key)
            sw = self.software(ag.get("id")) if ag else {}
            apps = sw.get("apps") or []
            cells = []
            for app in g["apps"]:
                pkg = self.deploy.package(app["id"]) if app["id"].startswith("pkg:") else None
                if pkg:   # one of your own installers: found by its product code or its name in Apps & features
                    have, latest = deploylib.copies(apps, app["id"], pkg.get("detect"), None, pkg.get("code")), pkg["version"]
                elif app["id"].startswith("pkg:"):
                    have, latest = [], None
                else:
                    have = deploylib.copies(apps, app["id"], app.get("name"), match)
                    latest = self.winget.latest(app["id"]) if self.winget else None
                op = deploylib.need(app, have, latest)[0]
                act = "pkg_install" if pkg and op in ("install", "update") else self.DEPLOY_OPS.get(op, "")
                why = ("" if not op else "no agent" if not ag else "not Windows" if actlib.agent_os(ag) != "windows"
                       else actlib.why_not(ag, act) or ("its software list hasn't come yet" if sw.get("apps") is None else ""))
                if not why and op and app["id"].startswith("pkg:") and not pkg:
                    why = "that installer has gone from Your installers"
                if not why and op and pkg and "installer" not in (pkg.get("files") or {}):
                    why = "its file isn't on this Rollcall (upload it again)"
                secret = op in ("install", "update") and (app.get("props") or (pkg and pkg.get("props")))
                if not why and secret and not self.deploy_secrets.get(f"p:{pkg['id']}" if pkg and pkg.get("props") else f"g:{g['id']}:{app['id']}"):
                    why = "its install options aren't on this Rollcall (they're never exported): enter them again"
                if not why and op and (pkg or secret) and op != "uninstall":
                    if not actlib.agent_can_props(ag):
                        why = f"its agent needs {actlib.PROPS_MIN} or later for this"
                    elif ag.get("via") not in ("https", "own_cert"):
                        why = "it reports over plain HTTP: your own installers and install options only go over Rollcall's HTTPS"
                if op == "uninstall" and not why:
                    c = deploylib.need(app, have, latest)[2] or {}
                    why = "" if c.get("code") else "Windows lists no uninstall key for it"
                cells.append(deploylib.status(g, key, app, have, latest, items, float(sw.get("updated") or 0), now, why))
                if cells[-1]["state"] == "due":
                    due_by_app.setdefault(app["id"], []).append((h.name.lower(), key))
            rows.append({"key": key, "name": h.name, "cells": cells})
        # Try one device first: hold the rest back (a second pass, now the devices that need each are known)
        if g.get("pilot"):
            for r in rows:
                for app, c in zip(g["apps"], r["cells"]):
                    if c["state"] == "due":
                        order = [k for _n, k in sorted(due_by_app.get(app["id"], []))]
                        if not deploylib.pilot_ok(g, r["key"], app, c["op"], c["version"], items, order, now):
                            c.update(state="waiting", detail="Waiting for the first device to finish")
        rows.sort(key=lambda r: (not any(c["state"] == "failed" for c in r["cells"]), not any(c["state"] in ("due", "sending", "waiting", "cant") for c in r["cells"]), r["name"].lower()))
        count = {}
        for r in rows:
            worst = next((s for s in ("failed", "cant", "sending", "due", "waiting", "done") if any(c["state"] == s for c in r["cells"])), "done")
            r["state"] = worst
            count[worst] = count.get(worst, 0) + 1
        per_app = [{"done": sum(1 for r in rows if r["cells"][i]["state"] == "done"), "of": len(rows),
                    "failed": sum(1 for r in rows if r["cells"][i]["state"] in ("failed", "cant"))} for i in range(len(g["apps"]))]
        return {"rows": rows, "count": count, "apps": per_app}

    def deploy_view(self) -> dict:
        now = time.time()
        out = []
        for g in self.deploy.groups:
            grid = self.deploy_grid(g, now)
            out.append({**{k: v for k, v in g.items() if k != "retry"}, "grid": grid})
        pk = [{**{k: v for k, v in p.items() if k != "files"}, "files": {k: {"name": f.get("name"), "size": f.get("size"), "sha256": f.get("sha256")}
                                                                          for k, f in (p.get("files") or {}).items()},
               "uses": self.deploy.uses(p["id"])} for p in self.deploy.packages]
        return {"groups": out, "packages": pk, "enabled": bool(self.opts.get("agent_actions")), "wants": deploylib.WANTS, "whens": deploylib.WHENS,
                "opens": deploylib.OPENS, "kinds": deploylib.KINDS, "catalogue": bool(self.winget), "props_min": actlib.PROPS_MIN}

    async def _deploy_installer(self, pid: str, ver: str, arch: str, install: bool, have: str = "") -> dict:
        """The one installer for a step, from the app's winget manifest: kept a day (a reason it can't, an hour).
        have: the version on the device, for an update (its newest may have no installer the agent runs: 1.147)."""
        k = (pid.casefold(), ver, arch if not install else "", have)
        hit = self._deploy_inst.get(k)
        if hit and time.time() - hit[0] < (86400 if isinstance(hit[1], dict) else 3600):
            if isinstance(hit[1], str):
                raise ValueError(hit[1])
            return hit[1]
        try:
            async with ClientSession() as session:
                got = await appupdate.resolve_usable(session, pid, ver, arch, have, install=install)
        except (ValueError, OSError, asyncio.TimeoutError) as err:
            self._deploy_inst[k] = (time.time(), str(err) or "Its winget manifest couldn't be read")
            raise ValueError(self._deploy_inst[k][1]) from err
        self._deploy_inst[k] = (time.time(), got)
        return got

    DEPLOY_PER_PASS = 50

    async def deploy_tick(self, now: float | None = None) -> int:
        """Send each device in each group the next step it needs: one at a time per device. Returns how many sent."""
        now = time.time() if now is None else now
        if not self.opts.get("agent_actions") or not self.deploy.groups:
            return 0
        self.actions.expire(now)
        busy = {a["key"] for a in self.actions.items if a.get("deploy") and a["state"] not in actlib.FINAL}
        sent, keys = 0, []
        for g in list(self.deploy.groups):
            if g.get("paused"):
                continue
            grid = self.deploy_grid(g, now)
            for r in grid["rows"]:
                if r["key"] in busy or sent >= self.DEPLOY_PER_PASS:
                    continue
                for app, c in zip(g["apps"], r["cells"]):
                    if c["state"] != "due":
                        continue
                    try:
                        step = await self._deploy_step(g, r["key"], app, c)
                    except ValueError as err:
                        self.deploy_note(g, r["key"], app, str(err), now, c["op"], c.get("version") or "")
                        continue
                    if step:
                        busy.add(r["key"])
                        keys.append(r["key"])
                        sent += 1
                        break   # one step at a time on each device
        if keys:
            await self.messages_now(keys)   # the agent service starts it within a minute; otherwise at the next report
        await self._deploy_alerts(now)
        return sent

    async def _deploy_step(self, g: dict, key: str, app: dict, c: dict) -> dict | None:
        op, ver = c["op"], c.get("version") or ""
        pkg = self.deploy.package(app["id"]) if app["id"].startswith("pkg:") else None
        if pkg and op in ("install", "update"):
            files = pkg.get("files") or {}
            inst = {"app": pkg["name"], "version": pkg["version"], "url": f"rollcall:{pkg['id']}", "sha256": files["installer"]["sha256"],
                    "itype": pkg["kind"], "args": pkg.get("args") or "", "proc": "",
                    **({"mst": files["transform"]["sha256"]} if files.get("transform") else {}),
                    **({"props_ref": f"p:{pkg['id']}"} if pkg.get("props") else {})}
            mode = "now" if op == "install" else (g.get("open") or "idle")
            return self._deploy_add(g, key, app, "pkg_install", mode, inst, op, ver)
        if op == "install":
            inst = await self._deploy_installer(app["id"], ver, "", True)
        elif op == "update":
            cp = c.get("copy") or {}
            inst = await self._deploy_installer(app["id"], ver, "x86" if cp.get("arch") == "x86" else "x64", False, str(cp.get("version") or "")[:60])
        else:
            ag = self._agent_for(key)
            cp = c.get("copy") or {}
            inst = actlib.uninstall_entry(self.software(ag.get("id") if ag else None).get("apps") or [], str(cp.get("name") or ""),
                                          str(cp.get("code") or ""), str(cp.get("arch") or ""))
        if app.get("props") and op in ("install", "update"):
            inst = {**inst, "props_ref": f"g:{g['id']}:{app['id']}"}
        mode = "now" if op == "install" else (g.get("open") or "idle")
        return self._deploy_add(g, key, app, self.DEPLOY_OPS[op], mode, inst, op, ver)

    def _deploy_add(self, g: dict, key: str, app: dict, action: str, mode: str, inst: dict, op: str, ver: str) -> dict | None:
        try:
            item = self.actions.add(key, action, mode, deploylib.WARN_MIN if mode == "warn" else 0, 24,
                                    f"Deployment group: {g['name']}"[:80], app=inst, save=False)
        except ValueError as err:
            if "already" in str(err) or "actions waiting" in str(err):
                return None   # an admin sent the same by hand, or the device is busy: next time
            raise
        item.update(deploy=g["id"], pkg=app["id"], op=op, version=ver if op != "uninstall" else "")
        self.actions.save()
        h = self.hosts.get(key)
        log.info("Deployment group %s: %s %s on %s", g["name"], {"install": "installing", "update": "updating", "uninstall": "uninstalling"}[op],
                 f"{app['name']} {ver}".strip(), h.name if h else key)
        return item

    def deploy_note(self, g: dict, key: str, app: dict, why: str, now: float, op: str = "install", ver: str = "") -> None:
        """A step Rollcall couldn't even send (no usable installer): kept as a failed step, so it's shown and retried later."""
        pf = app["id"].casefold()
        if any(a.get("deploy") == g["id"] and a["key"] == key and str(a.get("pkg") or "").casefold() == pf and a["state"] == "failed"
               and a.get("detail") == f"Can't send it: {why}"[:300] and now - a.get("updated", 0) < deploylib.RETRY_AFTER for a in self.actions.items):
            return
        self.actions.items.append({"id": secrets.token_hex(8), "key": key, "action": "app_install", "mode": "now", "warn": 0,
                                   "by": f"Deployment group: {g['name']}"[:80], "at": now, "expires": now, "state": "failed",
                                   "detail": f"Can't send it: {why}"[:300], "updated": now, "deploy": g["id"], "pkg": app["id"],
                                   "op": op, "version": ver if op != "uninstall" else "", "app": app["id"]})
        self.actions.save()

    async def _deploy_alerts(self, now: float) -> None:
        groups = {g["id"]: g for g in self.deploy.groups}
        changed = False
        for a in self.actions.items:
            g = groups.get(a.get("deploy") or "")
            if not g or a["state"] != "failed" or a.get("alerted"):
                continue
            a["alerted"] = True
            changed = True
            if not g.get("alert") or now - a.get("updated", 0) > DAY:
                continue
            h = self.hosts.get(a["key"])
            name = next((x["name"] for x in g["apps"] if x["id"].casefold() == str(a.get("pkg") or "").casefold()), a.get("pkg") or "an app")
            await self.notify(f"🟠 {h.name if h else a['key']}: {name} wasn't {'removed' if a.get('op') == 'uninstall' else 'installed'}",
                              f"Deployment group {g['name']}: {a.get('detail') or 'failed'}", f"ping_monitor_deploy_{g['id']}_{a['key']}")
        if changed:
            self.actions.save()

    def _deploy_soon(self) -> None:
        """After a change: a pass in a few seconds, not at the next two minutes."""
        try:
            asyncio.get_running_loop().call_later(3, lambda: asyncio.ensure_future(self.deploy_tick()))
        except RuntimeError:
            pass

    async def deploy_loop(self) -> None:
        await asyncio.sleep(90)
        while True:
            try:
                await self.deploy_tick()
            except Exception as err:  # noqa: BLE001 - keep going
                log.warning("Deployment groups: %s", err)
            await asyncio.sleep(120)

    def deploy_package(self, pid: str):
        """The winget catalogue's package (id, name, latest, ...) for an id, any case, or one of your own installers
        ("pkg:p..."), or None."""
        if str(pid or "").startswith("pkg:"):
            p = self.deploy.package(pid)
            return (f"pkg:{p['id']}", p["name"], p["version"], "", "") if p else None
        if not self.winget:
            return None
        ids = getattr(self, "_deploy_ids", None)
        if not ids or ids[0] is not self.winget.packages:
            ids = self._deploy_ids = (self.winget.packages, {str(p[0]).casefold(): p for p in self.winget.packages.values()})
        return ids[1].get(str(pid or "").casefold())

    def deploy_catalogue(self, q: str, limit: int = 60) -> list:
        """The winget catalogue for the app picker: the programs on your devices that it knows, until you search; then
        packages whose name or ID has every word. Nothing is suggested."""
        words = [w for w in str(q or "").casefold().split() if w][:6]
        own = [{"id": f"pkg:{p['id']}", "name": p["name"], "latest": p["version"], "devices": 0, "own": True, "kind": p["kind"],
                "transform": "transform" in (p.get("files") or {})}
               for p in self.deploy.packages if all(w in f"{p['name']} {p['detect']}".casefold() for w in words)]
        if not self.winget:
            return own
        found = {f["id"].casefold(): f for f in self.winget_found()}
        if not words:
            return own + [{"id": f["id"], "name": f["name"], "latest": f["latest"], "devices": f["devices"]} for f in list(found.values())[:limit]]
        out = []
        for pid, name, latest, _a, _b in self.winget.packages.values():
            text = f"{pid} {name}".casefold()
            if all(w in text for w in words):
                out.append({"id": pid, "name": name or pid, "latest": latest or "", "devices": (found.get(str(pid).casefold()) or {}).get("devices", 0)})
        out.sort(key=lambda x: (-x["devices"], not x["name"].casefold().startswith(words[0]), len(x["name"]), x["name"].casefold()))
        return own + out[:limit]

    async def winget_loop(self) -> None:
        """Keep the winget catalogue about a day old: download it when Microsoft has a newer copy."""
        await asyncio.sleep(20)
        meta_path, loaded = WINGET_PATH.with_suffix(".json"), None
        while True:
            try:
                if not self.opts.get("software_updates", True) or wingetidx.re is None:
                    self.winget, self.winget_info = None, {"off": True}
                    await asyncio.sleep(3600)
                    continue
                try:
                    meta = json.loads(meta_path.read_text())
                except (OSError, ValueError):
                    meta = {}
                # The copy already here first, so a failed download (or no internet at all) still has a catalogue
                if WINGET_PATH.exists() and (self.winget is None or loaded != WINGET_PATH.stat().st_mtime):
                    stamp = WINGET_PATH.stat().st_mtime
                    try:
                        idx = await asyncio.get_running_loop().run_in_executor(None, lambda: wingetidx.Index.from_msix(WINGET_PATH.read_bytes()))
                        self.winget, loaded = idx, stamp
                        self._newer.clear()
                        log.info("Software updates: the winget catalogue has %d packages", len(idx.packages))
                    except Exception as err:  # noqa: BLE001 - damaged: downloaded again below (when online)
                        log.warning("Software updates: the saved winget catalogue couldn't be read (%s)", err)
                        meta = {}
                if self.offline():
                    self.winget_info = {"offline": True, "fetched": meta.get("fetched"), "imported": meta.get("imported"),
                                        "packages": len(self.winget.packages) if self.winget else 0}
                    await asyncio.sleep(300)  # an imported catalogue is picked up within 5 minutes
                    continue
                if not WINGET_PATH.exists() or time.time() - (meta.get("fetched") or 0) > 20 * 3600:
                    hdrs = {"If-None-Match": meta["etag"]} if WINGET_PATH.exists() and meta.get("etag") else {}
                    async with ClientSession(timeout=ClientTimeout(total=900)) as session:
                        async with session.get(wingetidx.INDEX_URL, headers=hdrs) as r:
                            if r.status == 200:
                                data = await r.read()
                                tmp = WINGET_PATH.with_suffix(".tmp")
                                tmp.write_bytes(data)
                                tmp.replace(WINGET_PATH)
                                meta = {"etag": r.headers.get("ETag"), "size": len(data)}
                                log.info("Software updates: downloaded the winget catalogue (%.1f MB)", len(data) / 1e6)
                            elif r.status != 304:
                                raise RuntimeError(f"HTTP {r.status}")
                    meta["fetched"] = int(time.time())
                    meta_path.write_text(json.dumps(meta))
                stamp = WINGET_PATH.stat().st_mtime
                if self.winget is None or loaded != stamp:
                    idx = await asyncio.get_running_loop().run_in_executor(None, lambda: wingetidx.Index.from_msix(WINGET_PATH.read_bytes()))
                    self.winget, loaded = idx, stamp
                    self._newer.clear()
                    log.info("Software updates: the winget catalogue has %d packages", len(idx.packages))
                self.winget_info = {"fetched": meta.get("fetched"), "packages": len(self.winget.packages)}
            except Exception as err:  # noqa: BLE001
                log.warning("Software updates: couldn't get the winget catalogue (%s); trying again in an hour", err)
                self.winget_info = {**self.winget_info, "error": str(err)[:200]}
            await asyncio.sleep(3600)

    # -- known vulnerabilities (vulns.py) --------------------------------------
    def _vuln_key(self, h: Host) -> str | None:
        r = h.agent_report or {}
        return vulnlib.os_key(r.get("os_id"), r.get("os_version_id")) if r.get("os_family") == "linux" else None

    def vuln_findings(self, h: Host) -> list | None:
        """This device's known vulnerabilities at or above the score (or known to be exploited), or
        None when it can't be checked (turned off, an older agent, a distro that isn't covered, no data)."""
        r = h.agent_report or {}
        if not self.opts.get("vuln_checks", True) or not h.agent_id or not r:
            return None
        f, ms, mode = self.vulnfeeds, float(self.opts.get("vuln_min_score", 9)), str(self.opts.get("vuln_linux_source") or "local")
        sw = self.software(h.agent_id)
        key = (r.get("os_family"), r.get("os"), r.get("os_build"), r.get("os_id"), r.get("os_version_id"), sw.get("hash"), sw.get("updated"), f.version, ms, mode)
        hit = self._vf.get(h.agent_id)
        if hit and hit[0] == key:
            return hit[1]
        out = None
        if r.get("os_family") == "linux":
            k = self._vuln_key(h)
            if k and mode != "off" and (k in f.osv or k in f.covered) and any(a.get("src") for a in sw.get("apps") or []):
                out = vulnlib.linux_findings(sw["apps"], k, f.osv, f.kev, ms)
        else:
            b = str(r.get("os_build") or "")
            server = self._vuln_server(h)
            if f.msrc and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", b) and vulnlib.msrc_key(b.rsplit(".", 1)[0], "server" if server else "client") in f.msrc:
                out = vulnlib.windows_findings(b, f.msrc, f.kev, ms, server=server)
        self._vf[h.agent_id] = (key, out)
        return out

    def extra_findings(self, h: Host) -> list:
        """Vulnerabilities beyond the operating system's: WordPress sites (Wordfence) and third-party programs (NVD)."""
        if not self.opts.get("vuln_checks", True) or not h.agent_id:
            return []
        ms = float(self.opts.get("vuln_min_score", 9))  # as for Windows and Linux: at or above the score, or exploited
        return [f for f in self.wp_findings(h) + self.tp_findings(h) + self.exchange_findings(h) if f["exploited"] or (f["score"] or 0) >= ms]

    def ioc_everywhere(self) -> list:
        """Compromise check: what's expected on every device ("service:Veeam*"), from Settings."""
        return [str(x) for x in self.agent_settings.get("ioc_everywhere") or [] if str(x).strip()]

    async def compromise_expect(self, h: Host, keys: list, everywhere: bool, who: str | None) -> int:
        """Expected: on this device (part of its normal from now on) or, for its kind and name, on every device."""
        d = self.ioc.get(h.agent_id)
        new = d.get("new") or {}
        if everywhere:
            pats = list(self.agent_settings.get("ioc_everywhere") or [])
            for k in keys:
                e = new.get(k)
                if e and e["kind"] not in ("wdigest", "access", "state"):
                    p = f"{e['kind']}:{ioclib.loose_pattern(e['name'])}"   # still matches after an update (1.135)
                    if p.lower() not in {x.lower() for x in pats}:
                        pats.append(p)
            self.agent_settings["ioc_everywhere"] = pats[-500:]
            self._save_agent_settings()
        n = self.ioc.expect(h.agent_id, keys)
        log.info("%s: compromise check: %d marked expected%s%s", h.name, n, " everywhere" if everywhere else "", f" by {who}" if who else "")
        if h.agent_report:
            await self.reevaluate(h)
        if everywhere:
            for o in list(self.hosts.values()):
                if o is not h and o.agent_id and o.agent_report and (self.ioc.get(o.agent_id).get("new")):
                    await self.reevaluate(o)
                    self.publish_soon(o)
        self.publish_soon(h)
        return n

    def compromise_check(self, h: Host) -> dict | None:
        if not h.agent_id or not self.opts.get("compromise_check", True):
            return None
        return ioclib.check(self.ioc.get(h.agent_id), self.ioc_everywhere())

    def compromise_together(self) -> list:
        """The same finding on several devices within a day (owner, 11 Dec: "Seen together" on the Overview)."""
        if not self.opts.get("compromise_check", True):
            return []
        per = [(h.key, h.name, self.ioc.get(h.agent_id)) for h in self.hosts.values() if h.agent_id and not h.removed]
        return ioclib.seen_together([p for p in per if p[2].get("baseline_at")], self.ioc_everywhere())

    def compromise_view(self, h: Host) -> dict | None:
        """For the device page's Security tab."""
        if not h.agent_id:
            return None
        d = self.ioc.get(h.agent_id)
        if not d.get("baseline_at"):
            agent = self.agents.agents.get(h.agent_id) or {}
            osk = agent_os_key(agent)
            need = IOC_AGENT_MIN.get(osk)
            if not need:
                return None   # the router and firewall agents don't send one
            return {"on": bool(self.opts.get("compromise_check", True)), "learning": True,
                    "os": {"windows": "Windows", "linux": "Linux", "macos": "macOS"}[osk], "need": need,
                    "old": not agentlib.version_at_least(agent.get("agent_version"), need)}
        sv = next((s for s in h.agent_checks if s.key == "agent_compromise"), None)
        ack = ((self.agent_settings["hosts"].get(h.key) or {}).get("check_acks") or {}).get("compromise") if sv and sv.acked else None
        found = ioclib.findings(d, self.ioc_everywhere())
        for f in found:  # acknowledged, still listed until marked Expected (owner, 13 Dec: they showed as red still)
            if ack and f["key"] in (ack.get("ids") or []):
                f["acked"] = True
        return {"on": bool(self.opts.get("compromise_check", True)), "baseline_at": d["baseline_at"], "at": d.get("at"),
                "acked": {"at": ack.get("at"), "by": ack.get("by")} if ack else None,
                "counts": d.get("counts") or {}, "findings": found, "everywhere": self.ioc_everywhere(),
                "states": d.get("states") or {}, "web": d.get("web"), "web_updates": (d.get("web_updates") or [])[-10:]}

    def exchange_installed(self, h: Host) -> tuple[str, str] | None:
        """(build, "Exchange SE" / "Exchange 2019" / …) from the device's installed programs (owner, 11 Dec)."""
        if not h.agent_id:
            return None
        return vulnlib.exchange_build(self.software(h.agent_id).get("apps") or [])

    def exchange_findings(self, h: Host) -> list:
        ex = self.exchange_installed(h)
        f = self.vulnfeeds
        if not ex or not f.msrc:
            return []
        return vulnlib.exchange_findings(ex[0], f.msrc, f.kev, 0, product=ex[1])

    def exchange_update_check(self, h: Host) -> dict | None:
        """Exchange updates (1.130; owner, 11 Dec): the build against Microsoft's security updates for its CU, a
        newer CU, and 2016/2019 getting no more updates. Amber only; Ignore: kind exchange, name "updates"."""
        ex = self.exchange_installed(h)
        if not ex or not self.opts.get("vuln_checks", True):
            return None
        build, product = ex
        hs = self.agent_settings["hosts"].get(h.key) or {}
        ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + (hs.get("ignore") or []))
        latest = vulnlib.exchange_latest(build, self.vulnfeeds.msrc) if self.vulnfeeds.msrc else None
        bad = []
        end = vulnlib.exchange_end(build, product)
        if end:
            bad.append(end)
        if latest and latest["behind"]:
            n = len({x["cve"] for x in self.exchange_findings(h)})
            bad.append(f"{product} {build} is behind its latest security update ({latest['build']}, {latest['ref']})" + (f", which fixes {n} CVE(s)" if n else ""))
        if latest and latest.get("newer_cu") and not end:
            bad.append(f"a newer {product} update is out (build {latest['newer_cu']}): see Microsoft's Exchange build numbers")
        out = {"key": "exchange_updates", "label": "Exchange updates", "build": build, "product": product, "latest": latest}
        if bad and not ign.has("exchange", "updates"):
            return {**out, "level": agentlib.WARN, "detail": bad[0][0].upper() + bad[0][1:] + (f"; {len(bad) - 1} more" if len(bad) > 1 else "")}
        if not self.vulnfeeds.msrc:
            return {**out, "level": agentlib.OK, "detail": f"{product} {build}; Microsoft's update data hasn't downloaded yet"}
        return {**out, "level": agentlib.OK, "detail": f"{product} {build}" + (": the latest security update" if latest and not bad else "") + (" (ignored: " + "; ".join(bad) + ")" if bad else "")}

    def extra_sources(self, h: Host) -> list:
        """What else was checked on this device, for the Vulnerabilities tab."""
        out = []
        sites = self.wordpress(h.agent_id).get("sites") if h.agent_id else None
        if sites and self.opts.get("wordpress_checks", True):
            out.append({"what": "wordpress", "sites": len(sites), "checked": bool(self.wpdata.wf),
                        "why_not": None if self.wpdata.wf else ("Set a Wordfence API key in Settings to check WordPress plugins and themes"
                                                                if not self.opts.get("wordfence_api_key") else
                                                                (self.wpdata.meta.get("errors") or {}).get("Wordfence") or "Waiting for the Wordfence data to download")})
        tp = self.tp_view(h)
        if tp:
            out.append({"what": "programs", **tp})
        return out

    def _tp_matched(self, h: Host) -> list:
        """Programs on this Windows device that are on the list to check: [(index, label, NVD products, version)]."""
        if not h.agent_id or not self.opts.get("vuln_third_party", True) or (h.agent_report or {}).get("os_family") == "linux":
            return []
        sw = self.software(h.agent_id)
        extra = tuple(self.opts.get("vuln_software_extra") or [])
        key = (sw.get("hash"), sw.get("updated"), extra)
        hit = self._tp.get(h.agent_id)
        if not hit or hit[0] != key:
            hit = (key, tplib.matches(sw.get("apps") or [], tplib.parse_extra(extra)))
            self._tp[h.agent_id] = hit
        return hit[1]

    def tp_findings(self, h: Host) -> list:
        m = self._tp_matched(h)
        if not m:
            return []
        key = (self._tp[h.agent_id][0], self.tpdata.version, len(self.vulnfeeds.kev), self.vulnfeeds.version)
        hit = self._tpf.get(h.agent_id)
        if not hit or hit[0] != key:  # worked out again only when its programs or the data change
            apps = self.software(h.agent_id).get("apps") or []
            found = tplib.findings(m, self.tpdata, self.vulnfeeds.kev)
            for f in found:  # whose copy it is, and where: a per-user copy isn't in Programs and Features for others
                a = apps[f["app"]] if f.get("app") is not None and f["app"] < len(apps) else {}
                if a.get("scope") == "user":
                    f["user"] = a.get("user") or "a user"
                if a.get("file"):
                    f["file"] = a["file"]
            hit = (key, found)
            self._tpf[h.agent_id] = hit
        return hit[1]

    def tp_view(self, h: Host) -> dict | None:
        m = self._tp_matched(h)
        if not m:
            return None
        have = lambda cpes: any((self.tpdata.products.get(p) or {}).get("at") for p in cpes)  # noqa: E731
        labels = lambda ok: sorted({lab for _i, lab, cpes, _v in m if have(cpes) == ok}, key=str.lower)  # noqa: E731
        return {"checked": labels(True), "pending": labels(False), "offline": self.offline()}

    async def tp_loop(self, first_wait: float = 90) -> None:
        """Fetch the NVD's CVEs for the listed programs in use (daily), then judge those devices again if they changed."""
        await asyncio.sleep(first_wait)
        while True:
            try:
                wanted, hosts = set(), []
                for h in list(self.hosts.values()):
                    m = self._tp_matched(h) if self.opts.get("vuln_checks", True) else []
                    if m:
                        hosts.append(h)
                        for _i, _l, cpes, _v in m:
                            wanted |= set(cpes)
                if wanted and not self.offline():
                    async with ClientSession(timeout=ClientTimeout(total=600, sock_connect=30, sock_read=300)) as session:
                        changed = await self.tpdata.refresh(session, time.time(), wanted)
                    if changed:
                        for h in hosts:
                            await self.reevaluate(h)
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                log.warning("Vulnerabilities: NVD update failed (%s); trying again in an hour", err)
            await asyncio.sleep(3600)

    @staticmethod
    def _vuln_server(h: Host) -> bool:
        """Windows Server, rather than desktop Windows: they can share a build number but are updated separately."""
        return vulnlib.msrc_family(str((h.agent_report or {}).get("os") or "")) == "server"

    def _vuln_why_not(self, h: Host) -> str:
        """Why a device isn't checked, for the check's detail."""
        r, f = h.agent_report or {}, self.vulnfeeds
        if r.get("os_family") == "linux":
            k = self._vuln_key(h)
            if not r.get("os_id"):
                return "Not checked yet: needs Linux agent 1.0.20 or later"
            if not k:
                return "Not checked: Rollcall has vulnerability data for Debian, Ubuntu, AlmaLinux and Rocky Linux only"
            if not any(a.get("src") for a in self.software(h.agent_id).get("apps") or []):
                return "Waiting for the agent to send its package list"
            return (f.info.get("errors") or {}).get("OSV") and f"Linux vulnerability data couldn't be downloaded ({f.info['errors']['OSV']})" \
                or "Waiting for the Linux vulnerability data to download (checked hourly)"
        b = str(r.get("os_build") or "")
        if not f.msrc:
            err = (f.info.get("errors") or {}).get("Microsoft")
            return f"Microsoft's update data couldn't be downloaded ({err})" if err else "Waiting for Microsoft's update data to download"
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", b):
            return "Not checked: the agent didn't report the Windows build with its update revision"
        rel = oslife.group(r)
        if oslife.ended(rel):
            return (f"Not checked: {rel} is out of support (its security updates ended {_day(oslife.end(rel))}), "
                    "so Microsoft has no updates to compare it with. Move it to a supported version")
        return (f"Not checked: Microsoft hasn't released security updates for this Windows version "
                f"({'Windows Server' if self._vuln_server(h) else 'Windows'}, build {b.rsplit('.', 1)[0]}) "
                "in the last 12 months, so it's probably out of support")

    AGENT_BEHIND_GRACE = 24 * 3600   # how long an agent may be behind before it's amber (its staged update's time)

    def agent_version_check(self, h: Host, report: dict) -> dict | None:
        """Agent version (1.132): amber when the agent is older than the one in this add-on, whatever the reason:
        updates turned off (or never on), a staged update that stopped, or a router agent, which never updates itself.
        Also when the agent service (Windows) is older than the agent's, and when a router agent can't use Rollcall's
        HTTPS because its certificate isn't built in. Windows and Linux agents get a day first, for staged updates."""
        if not self.opts.get("agent_version_check", True):
            return None
        agent = (self.agents.agents.get(h.agent_id or "") if getattr(self, "agents", None) else None) or {}
        sh = report.get("agent_kind") == "sh"
        os_name = agent_os_key(agent, report)
        latest = (lambda: _sh_script_version(SH_SCRIPTS[os_name])) if os_name in SH_SCRIPTS else {
            "linux": _linux_script_version, "windows": _script_version}[os_name]
        latest = latest()
        running = str(report.get("agent_version") or "")
        problems, now = [], time.time()
        behind = bool(latest and running and _vt(latest) > _vt(running))
        can_update = (not sh or (os_name == "openwrt" and report.get("usign") is True)   # router agents with usign (1.133)
                      or (os_name in OPENSSL_SH and report.get("sigcheck") is True))     # firewall and Mac agents with Rollcall's key
        auto = can_update and bool((self.agent_settings.get("auto_update") or {}).get(os_name))
        if behind:
            if os_name in OPENSSL_SH and not can_update:
                problems.append(f"agent {running}; Rollcall has {latest}. This {'Mac' if os_name == 'macos' else 'firewall'} agent can't "
                                "check Rollcall's signature, so it can't update itself: download it again from Agents")
            elif not can_update:
                problems.append(f"agent {running}; Rollcall has {latest}. This router agent can't update itself"
                                + (" (it has no usign: install the usign package and it can)" if "usign" in report else "")
                                + ": download it again from Agents")
            else:
                if auto:
                    problems.append(f"agent {running}; Rollcall has {latest}, and it hasn't updated itself: check its staged update on Agents")
                else:
                    label = {"openwrt": "router", "freebsd": "firewall", "macos": "Mac"}.get(os_name, os_name.title())
                    problems.append(f"agent {running}; Rollcall has {latest}. Updates are off for {label} agents: "
                                    "turn them on in Agents, or press Update by this one")
        svc = report.get("service") if isinstance(report.get("service"), dict) else {}
        want_svc = _service_version() if os_name == "windows" else None
        if not behind and svc.get("on") and want_svc and svc.get("version") and _vt(want_svc) > _vt(str(svc["version"])):
            problems.append(f"agent service {svc['version']}; this agent builds {want_svc}, and the service hasn't been rebuilt: see its agent log")
        if sh and report.get("tls_ca") is False and self.tls_builtin():
            problems.append("its certificate for Rollcall's HTTPS isn't built in, so it reports over plain HTTP: download it again from Agents")
        elif sh and AGENT_TLS.on and AGENT_TLS.ca_phase == "new" and self.ca_stale(agent, report, os_name):
            # (owner, 24 Dec) Rollcall moved to its new authority while this one trusted only the old: Rollcall's own
            # HTTPS fails for it ("self-signed certificate in certificate chain")
            problems.append("it trusts only Rollcall's old certificate authority, so Rollcall's own HTTPS fails for it: "
                            + ("it's being sent the update that fixes that" if auto and can_update else
                               "press Update by it on Agents" if can_update else "download it again from Agents"))
        if not problems:
            agent.pop("behind_since", None)
            return {"key": "version", "label": "Agent version", "level": agentlib.OK,
                    "detail": f"Up to date ({running or '?'})" + (f", service {svc['version']}" if svc.get("on") and svc.get("version") else "")}
        since = agent.setdefault("behind_since", now) if agent else now
        # Updates on: a day for its staged update first. Off (or never on): amber straight away
        waiting = auto and behind and now - float(since) < self.AGENT_BEHIND_GRACE and len(problems) == 1
        detail = "; ".join(problems)
        return {"key": "version", "label": "Agent version", "level": agentlib.OK if waiting else agentlib.WARN,
                "detail": ("Updating: " + detail) if waiting else detail[:1].upper() + detail[1:]}

    def fixes_off(self, h: Host) -> list[dict]:
        """Fixes installed but not turned on here, not ignored (1.135): counted with its vulnerabilities."""
        if not (h.agent_report or {}).get("fixes"):
            return []
        hs = self.agent_settings["hosts"].get(h.key) or {}
        ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(self.agent_settings.get("global_ignore") or [])
                              + list(hs.get("ignore") or []))
        return [f for f in agentlib.fix_findings(h.agent_report or {}) if not ign.has("fix", f["key"])]

    @staticmethod
    def _with_fixes(detail: str, fx: list[dict]) -> str:
        if not fx:
            return detail
        n = len({c for f in fx for c in f["cves"]})
        return f"{detail}; plus {n} CVE{'' if n == 1 else 's'} whose fix is installed but not turned on (see Fix settings)"[:350]

    def vuln_check(self, h: Host) -> dict | None:
        """The Vulnerabilities agent check: amber at or above the score, red if any is known to be exploited."""
        if not self.opts.get("vuln_checks", True):
            return None
        r = h.agent_report or {}
        if r.get("os_family") == "linux" and str(self.opts.get("vuln_linux_source") or "local") == "off":
            return None
        if r.get("agent_kind") == "sh":
            return None  # OpenWrt: no installed-package list or vulnerability data for it
        if getattr(self, "vuln_loading", False):   # still loading after a start: what it said before, unchanged
            prev = next((sv for sv in h.agent_checks or [] if sv.key == "agent_vulns"), None)
            if not prev or prev.status not in (GREEN, AMBER, RED):
                return None
            level = {GREEN: agentlib.OK, AMBER: agentlib.WARN, RED: agentlib.CRIT}[prev.status]
            return {"key": "vulns", "label": prev.label, "level": level, "detail": prev.detail or ""}
        found, extra = self.vuln_findings(h), self.extra_findings(h)
        if found is None and not extra:
            eol = self.os_out_of_support(h)
            if eol:   # nothing to check it with because it gets no more updates (owner 18 Dec: no warning for it)
                return {"key": "vulns", "label": "Vulnerabilities", "level": agentlib.WARN, "ids": [],
                        "detail": f"{self._vuln_why_not(h)}. {EOL_TICK}"}
            return {"key": "vulns", "label": "Vulnerabilities", "level": agentlib.OK, "detail": self._vuln_why_not(h), "ids": []}
        # What alerts: the operating system's own unless it's excluded as end of life; other programs unless they're
        # excluded too (or quietened one by one); WordPress unless that site's item is quietened. The rest is listed.
        skip, skip_prog, quiet = self.vuln_skipped(h), self.vuln_skipped_programs(h), self.vuln_quiet(h)
        alerting = [] if skip else list(found or [])
        for f in extra:
            if f["what"] in quiet or (skip_prog and f.get("source") == "nvd"):
                continue
            alerting.append(f)
        held = len({x["cve"] for x in (found or []) + extra} - {x["cve"] for x in alerting})
        why = [w for w in (skip, skip_prog and f"programs too: {skip_prog}", quiet and f"{len(quiet)} quietened by hand") if w]
        if not alerting:
            if not held:
                level, detail = vulnlib.summarise([], float(self.opts.get("vuln_min_score", 9)))
                rel = oslife.group(r) if r.get("os_family") != "linux" else None
                eol = False
                if found is not None and oslife.ended(rel):
                    # Up to date with the last updates it got, but it won't get any more
                    detail = f"{detail}; but {rel} is out of support (security updates ended {_day(oslife.end(rel))})"
                    eol = bool(self.os_out_of_support(h))
                    if eol:
                        detail = f"{detail}. {EOL_TICK}"
                # Counted here, alerted by Fix settings (so not twice)
                return {"key": "vulns", "label": "Vulnerabilities", "level": agentlib.WARN if eol else agentlib.OK,
                        "detail": self._with_fixes(detail, self.fixes_off(h)), "ids": []}
            return {"key": "vulns", "label": "Vulnerabilities", "level": agentlib.OK, "ids": [], "excluded": True,
                    "detail": self._with_fixes(f"{held} known vulnerabilit{'y' if held == 1 else 'ies'}, not alerted: " + "; ".join(why), self.fixes_off(h))}
        level, detail = vulnlib.summarise(alerting, float(self.opts.get("vuln_min_score", 9)))
        stuck = [n for n in agentlib.browsers_stuck(r, time.time()) if any(f.get("what") == n for f in alerting)]
        if stuck:   # why it's been sitting there (owner, 11 Dec)
            detail = f"{detail[:200]}. {' and '.join(stuck)} can't update {'itself' if len(stuck) == 1 else 'themselves'} here: see Browser updates"
        if held:
            detail = f"{detail[:250]} ({held} more not alerted: {'; '.join(why)})"[:300]
        detail = self._with_fixes(detail, self.fixes_off(h))
        return {"key": "vulns", "label": "Vulnerabilities", "detail": detail, "ids": sorted({x["cve"] for x in alerting}),
                "level": {"ok": agentlib.OK, "warn": agentlib.WARN, "crit": agentlib.CRIT}[level]}

    def os_out_of_support(self, h: Host) -> str | None:
        """The Windows release this device runs if its security updates have ended and it isn't ticked under
        End-of-life operating systems (or excluded on its own): amber on the Vulnerabilities check (owner 18 Dec)."""
        r = h.agent_report or {}
        if r.get("os_family") == "linux" or self.vuln_skipped(h):
            return None
        rel = oslife.group(r)
        return rel if oslife.ended(rel) else None

    def vuln_skipped(self, h: Host) -> str | None:
        """Why this device's vulnerabilities don't alert, or None: its OS is on vuln_skip_os, or it's been excluded on
        its own (both for end-of-life systems kept on purpose)."""
        if ((self.agent_settings["hosts"].get(h.key) or {}).get("vuln_skip")):
            return "this device is excluded as end of life"
        for pat in self.opts.get("vuln_skip_os") or []:
            pat = str(pat).strip()
            if oslife.matches(pat, h.agent_report):
                return f"{pat} is excluded as end of life"
        return None

    def vuln_skipped_programs(self, h: Host) -> str | None:
        """Why the programs on this device don't alert either (an old OS whose programs can't be updated), or None."""
        if ((self.agent_settings["hosts"].get(h.key) or {}).get("vuln_skip_programs")):
            return "this device's programs are excluded"
        for pat in self.opts.get("vuln_skip_os_programs") or []:
            pat = str(pat).strip()
            if oslife.matches(pat, h.agent_report):
                return f"programs on {pat} are excluded"
        return None

    def vuln_quiet(self, h: Host) -> set:
        """Programs (or WordPress items) on this device whose vulnerabilities don't alert, quietened one by one."""
        return set((self.agent_settings["hosts"].get(h.key) or {}).get("vuln_quiet") or [])

    async def set_vuln_quiet(self, h: Host, what: str, quiet: bool, who: str | None) -> None:
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        cur = set(hs.get("vuln_quiet") or [])
        (cur.add if quiet else cur.discard)(what[:200])
        self.exc_note(f"vquiet|{h.key}|{what[:200]}", who, quiet)
        if cur:
            hs["vuln_quiet"] = sorted(cur)[:200]
        else:
            hs.pop("vuln_quiet", None)
        self._save_agent_settings()
        log.info("%s: vulnerabilities in %s %s%s", h.name, what, "not alerted" if quiet else "alerted again", f", by {who}" if who else "")
        if h.agent_report:
            await self.reevaluate(h)
        self.publish_soon(h)

    def os_releases(self) -> list[dict]:
        """The operating system releases agents report, with how many devices run each and when support ends: the
        ticks for vuln_skip_os in Settings."""
        count: dict[str, int] = {}
        for h in self.hosts.values():
            rel = oslife.group(h.agent_report) if h.agent_id else None
            if rel:
                count[rel] = count.get(rel, 0) + 1
        kind = lambda r: 0 if r.startswith("Windows") and "Server" not in r else 1 if "Server" in r else 2  # noqa: E731
        nat = lambda r: [int(x) if x.isdigit() else x.lower() for x in re.split(r"(\d+)", r)]  # noqa: E731
        return [{"name": r, "devices": n, "ends": oslife.end(r), "ended": oslife.ended(r)}
                for r, n in sorted(count.items(), key=lambda x: (kind(x[0]), nat(x[0])))]

    async def set_vuln_skip(self, h: Host, skip: bool, who: str | None, programs: bool | None = None) -> None:
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        if skip:
            hs["vuln_skip"] = True
        else:
            hs.pop("vuln_skip", None)
        if programs is not None:
            if programs:
                hs["vuln_skip_programs"] = True
            else:
                hs.pop("vuln_skip_programs", None)
        self._save_agent_settings()
        what = ("not alerted (excluded as end of life" + (", its programs too)" if hs.get("vuln_skip_programs") else ")")) if skip \
            else "alerted again"
        log.info("%s: vulnerabilities %s%s", h.name, what, f", by {who}" if who else "")
        if h.agent_report:
            await self.reevaluate(h)
        self.publish_soon(h)

    def vulns_by_app(self, h: Host) -> dict:
        """{index into the software list: [{"cve", "score", "exploited", "fixed"}]} for Linux packages."""
        if (h.agent_report or {}).get("os_family") != "linux":  # Windows: the listed programs' CVEs (thirdparty.py)
            out: dict = {}
            for f in self.extra_findings(h):
                if f.get("app") is not None:
                    out.setdefault(f["app"], []).append({k: f[k] for k in ("cve", "score", "exploited", "fixed")})
            return out
        found = self.vuln_findings(h) or []
        if not found:
            return {}
        by_src: dict = {}
        for x in found:
            by_src.setdefault(x["what"], []).append({k: x[k] for k in ("cve", "score", "exploited", "fixed")})
        inst = {x["what"]: x["installed"] for x in found}  # the version that was checked (the newest installed)
        out = {}
        for i, a in enumerate(self.software(h.agent_id).get("apps") or []):
            for n in (a.get("src"), a.get("name")):
                if n in by_src and (a.get("srcver") or a.get("version")) == inst[n]:
                    out[i] = by_src[n]
                    break
        return out

    def vulns_view(self, h: Host) -> dict | None:
        """For the Software tab: everything found, and where the data came from."""
        if not self.opts.get("vuln_checks", True) or not h.agent_id:
            return None
        found = self.vuln_findings(h)
        both = (found or []) + self.extra_findings(h)
        return {"found": sorted(both, key=lambda f: (not f["exploited"], -(f["score"] or 0), f["cve"]))[:500],
                "also": self.extra_sources(h),
                "checked": found is not None, "why_not": None if found is not None else self._vuln_why_not(h),
                "min_score": int(self.opts.get("vuln_min_score", 9)), "linux_source": str(self.opts.get("vuln_linux_source") or "local"),
                "excluded": self.vuln_skipped(h), "excluded_here": bool((self.agent_settings["hosts"].get(h.key) or {}).get("vuln_skip")),
                "programs_excluded": self.vuln_skipped_programs(h),
                "programs_excluded_here": bool((self.agent_settings["hosts"].get(h.key) or {}).get("vuln_skip_programs")),
                "quiet": sorted(self.vuln_quiet(h)),
                "info": {**self.vulnfeeds.info, **({"offline": True, "bundle": self.offline_bundle()} if self.offline() else {})}}

    def offline(self) -> bool:
        """Offline mode: nothing is downloaded (an airgapped network); imported data is used instead."""
        return bool(self.opts.get("offline"))

    @staticmethod
    def offline_bundle() -> dict:
        """The last offline data bundle imported: {"made", "imported", "made_by"} ({} if none)."""
        try:
            return json.loads(OFFLINE_PATH.read_text())
        except (OSError, ValueError):
            return {}

    async def import_offline(self, path: Path, who: str | None) -> dict:
        with self.io.doing("importing offline data"):
            manifest = await asyncio.to_thread(offlib.import_bundle, path, VULN_DIR, WINGET_PATH, WINGET_PATH.with_suffix(".json"), BADLIST_PATH)
        info = {"made": manifest.get("made"), "made_by": manifest.get("made_by"), "imported": manifest["imported"]["at"],
                "by": who or "", "vulns": manifest.get("vulns"), "winget": manifest.get("winget"), "badlist": manifest.get("badlist")}
        if manifest["imported"].get("badlist"):
            self.load_badlist()   # the compromise check's known-bad addresses and files, from a Rollcall that's online
            self.recheck_bad_files()
        OFFLINE_PATH.write_text(json.dumps(info))
        if manifest["imported"]["vulns"]:
            await asyncio.to_thread(self.vulnfeeds.load)
            self._vf.clear()
            for h in list(self.hosts.values()):
                if h.agent_id:
                    await self.reevaluate(h)
        log.info("Offline data imported (made %s)%s", time.strftime("%Y-%m-%d %H:%M", time.gmtime(manifest.get("made") or 0)), f" by {who}" if who else "")
        return info

    def _vuln_wanted(self, mode: str) -> tuple[set, list]:
        """The Linux releases the agents run, and (online) every package and version to ask OSV about."""
        wanted, queries = set(), set()
        for h in list(self.hosts.values()):
            k = self._vuln_key(h) if h.agent_id else None
            if not k:
                continue
            wanted.add(k)
            if mode == "online":
                rpm = k.split(":")[0] in vulnlib.RPM_DISTROS
                for a in self.software(h.agent_id).get("apps") or []:
                    if a.get("src") and (a.get("srcver") or a.get("version")):
                        queries.add((k, a["src"], a.get("srcver") or a["version"]))
                        if rpm and a.get("name") and a["name"] != a["src"]:  # RPM advisories may name binary packages
                            queries.add((k, a["name"], a.get("srcver") or a["version"]))
        if len(queries) > 50000:
            log.warning("Vulnerabilities: %d packages to ask OSV about; only the first 50,000 are checked", len(queries))
        return wanted, sorted(queries)[:50000]

    async def load_vulns(self) -> None:
        self.vuln_loading = True
        try:
            t0, r0 = time.monotonic(), rcio.read_proc()
            with self.io.doing("loading the vulnerability lists"):
                await asyncio.to_thread(self.vulnfeeds.load)
            r1 = rcio.read_proc()
            log.info("Loaded the vulnerability lists in %.1f s%s, after start", time.monotonic() - t0,
                     f" ({(r1[2] - r0[2]) / 1048576:.0f} MB read, {(r1[0] - r0[0]) / 1048576:.0f} MB of it from the disk itself;"
                     " the rest was already in memory)" if r0 and r1 else "")
        except Exception as err:  # noqa: BLE001 - a damaged cache is downloaded again
            log.warning("Couldn't read the saved vulnerability data (%s); it will be downloaded again", err)
        self.vuln_loading = False
        self._vf.clear()
        for h in list(self.hosts.values()):
            if h.agent_id and h.agent_report:
                await self.reevaluate(h)

    async def vulns_loop(self, first_wait: float = 40, reeval: bool = False) -> None:
        """Keep the vulnerability data about a day old (each source is only fetched when it's due),
        and work every device out again when it changes."""
        await asyncio.sleep(first_wait)
        while self.vuln_loading:   # loaded from disk first (load_vulns)
            await asyncio.sleep(1)
        while True:
            try:
                if self.opts.get("vuln_checks", True) and self.offline():
                    # Offline: nothing downloaded and no warnings; the imported data is used as it is
                    if reeval:
                        self._vf.clear()
                        for h in list(self.hosts.values()):
                            if h.agent_id:
                                await self.reevaluate(h)
                        reeval = False
                elif self.opts.get("vuln_checks", True):
                    mode = str(self.opts.get("vuln_linux_source") or "local")
                    wanted, queries = self._vuln_wanted(mode)
                    async with ClientSession(timeout=ClientTimeout(total=3600, sock_connect=30, sock_read=300)) as session:
                        changed = await self.vulnfeeds.refresh(session, time.time(), mode, wanted if mode == "local" else set(), queries)
                    if changed or reeval:
                        self._vf.clear()
                        for h in list(self.hosts.values()):
                            if h.agent_id:
                                await self.reevaluate(h)
                    reeval = False
                elif reeval:
                    for h in list(self.hosts.values()):
                        if h.agent_id:
                            await self.reevaluate(h)
                    reeval = False
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                log.warning("Vulnerabilities: update failed (%s); trying again in an hour", err)
            await asyncio.sleep(3600)

    def software_search(self, q: str, include_security: bool = True) -> list:
        """Every device with software whose name or publisher contains q."""
        q, out = q.strip().lower(), []
        for h in self.hosts.values():
            sw = self.software(h.agent_id) if h.agent_id else {}
            newer = self.software_newer(h.agent_id) if sw else {}
            vul = self.vulns_by_app(h) if sw and include_security else {}
            hits = [{**a, "newer": (newer.get(i) or {}).get("version"), **({"cves": len(vul[i])} if i in vul else {})}
                    for i, a in enumerate(sw.get("apps") or []) if q in a["name"].lower() or q in a["publisher"].lower()]
            if hits:
                out.append({"key": h.key, "name": h.name, "updated": sw.get("updated"), "apps": hits[:50]})
        return sorted(out, key=lambda x: x["name"].lower())

    _SW_VER = re.compile(r"\s*[-–(]?\s*\bv?\d+(?:\.\d+){1,}[^\s)]*\)?|\s*\(\s*\)|\s*[-–]\s*$")

    def software_top(self, n: int = 10) -> list:
        """The programs on the most devices (owner, 12 Dec: something to click in Find software before typing).
        Versions are taken out of names ("… Redistributable (x64) - 14.38.33135" counts with the others)."""
        seen: dict = {}
        for h in self.hosts.values():
            if h.removed or not h.agent_id:
                continue
            names = set()
            for a in (self.software(h.agent_id) or {}).get("apps") or []:
                nm = self._SW_VER.sub("", str(a.get("name") or "")).strip(" -–")
                nm = self._SW_VER.sub("", nm).strip(" -–")
                nm = re.sub(r"\s*\([^)]*\)", "", nm).strip(" -–")  # (x64), (64-bit), (en-GB): one program, and searchable as is
                if len(nm) >= 2:
                    names.add(nm)
            for nm in names:
                seen[nm.lower()] = seen.get(nm.lower()) or [nm, 0]
                seen[nm.lower()][1] += 1
        return [{"name": nm, "devices": c} for nm, c in sorted(seen.values(), key=lambda x: (-x[1], x[0].lower()))[:n]]

    @staticmethod
    def _agent_row(h: Host, kind: str, i: dict) -> dict:
        """One of an agent's events, security events or detections, enough to check against hide rules."""
        try:
            eid = int(i.get("id") or 0)
        except (TypeError, ValueError):
            eid = 0
        if kind == "events":
            return logsearch.row_for("events", h.key, str(i.get("log") or ""), eid, str(i.get("message") or ""), {"Source": str(i.get("source") or "")})
        if kind == "detections":
            return logsearch.row_for("defender", h.key, "Defender", 0, f"{i.get('threat') or ''}: {i.get('resource') or ''}")
        return logsearch.row_for("security", h.key, "Security", eid, str(i.get("what") or ""),
                                 {k: str(i.get(k) or "") for k in ("account", "group", "by", "source")})

    def _history_add(self, h: Host, kind: str, items: list, received: float) -> None:
        cutoff = received - DAY
        # Security alerts stay until someone acknowledges them, however long ago they arrived (owner's request,
        # 26 Nov): the rest of the history is the last 24 hours
        acked = self._ack_time(h, "security") if kind in SECURITY_KINDS else None
        hist = [i for i in h.agent_history.get(kind, []) if i.get("_rx", 0) >= cutoff
                or (acked is not None and i.get("alert") and i.get("_rx", 0) > acked)]
        hist.extend({**i, "_rx": received} for i in items)
        h.agent_history[kind] = hist[-200:]

    def internal_networks(self) -> list[str]:
        """Subnets set under Agents as inside the network, e.g. ["10.0.1.0/24"] ([] if none)."""
        return [str(n) for n in self.agent_settings.get("internal_networks") or []]

    def agent_route(self) -> dict | None:
        """What agents need to choose an address themselves: on an internal network, the inside one first;
        elsewhere, the outside one first. None until both addresses and at least one network are set."""
        sv = self.agent_settings.get("servers") or {}
        nets = self.internal_networks()
        if not (sv.get("inside") and sv.get("outside") and nets):
            return None
        return {"inside": sv["inside"], "outside": sv["outside"], "networks": nets}

    def agent_side(self, agent: dict) -> dict:
        """Which of the two addresses an agent last reported through, and which it should use going by its
        own addresses: {"via": "inside" | "outside" | None, "expected": "inside" | "outside" | None}."""
        sv = self.agent_settings.get("servers") or {}
        norm = lambda u: str(u or "").strip().rstrip("/").lower()  # noqa: E731
        sent = norm(agent.get("sent_to"))
        via = "inside" if sent and sent == norm(sv.get("inside")) else "outside" if sent and sent == norm(sv.get("outside")) else None
        nets = []
        for n in self.internal_networks():
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
        expected = None
        if nets and sv.get("inside") and sv.get("outside"):
            ips = []
            for ip in agent.get("ips") or []:
                try:
                    ips.append(ipaddress.ip_address(str(ip).split("%")[0]))
                except ValueError:
                    pass
            v4 = [ip for ip in ips if ip.version == 4]
            if v4:
                expected = "inside" if any(ip in n for ip in v4 for n in nets if n.version == 4) else "outside"
        return {"via": via, "expected": expected}

    def agent_servers(self) -> list[str]:
        """The inside then outside address set under Agents ([] if never set)."""
        sv = self.agent_settings.get("servers") or {}
        return [v for v in (sv.get("inside"), sv.get("outside")) if v]

    def agent_update_offer(self, agent: dict, report: dict) -> dict | None:
        """Offer the agent the version in this add-on if updates are on for its OS (or an
        admin asked for this one) and it's older. Agents never update otherwise."""
        os_name = agent_os_key(agent, report)
        if os_name in OPENSSL_SH and not (report.get("sigcheck") if "sigcheck" in report else agent.get("sigcheck")):
            return None  # a firewall or Mac agent updates itself once it has Rollcall's key built in (openssl)
        if os_name == "openwrt" and not (report.get("usign") if "usign" in report else agent.get("usign")):
            return None  # a router agent updates itself only where usign can check Rollcall's signature (1.133)
        latest = (_sh_script_version(SH_SCRIPTS[os_name]) if os_name in SH_SCRIPTS
                  else {"linux": _linux_script_version}.get(os_name, _script_version)())
        running = report.get("agent_version") or agent.get("agent_version")
        now = set(self.agent_settings.get("update_now") or [])
        if os_name in ("windows", "linux") and actlib.too_old_to_update({**agent, "agent_version": running, "os_family": os_name}):
            return None  # Agent 2.0: it can only check an update with its token, which Rollcall no longer sends; reinstall it
        if latest and running and _vt(latest) <= _vt(running) and self.ca_stale(agent, report, os_name):
            # (1.140, review R6) the same version, built for other authorities: sent again, as an update would be
            if agent["id"] in now or (self.agent_settings.get("auto_update") or {}).get(os_name):
                return {"version": latest}
        if not latest or not running or _vt(latest) <= _vt(running):
            if agent["id"] in now:  # done
                now.discard(agent["id"])
                self.agent_settings["update_now"] = sorted(now)
                self._save_agent_settings()
            return None
        if agent["id"] in now:  # an admin asked for this one
            return {"version": latest}
        if (self.agent_settings.get("auto_update") or {}).get(os_name):
            return {"version": latest} if self._rollout_allows(os_name, latest, agent, report) else None
        return None

    # -- staged agent updates ---------------------------------------------
    # A new agent version goes to one device first (the pilot). Everyone else only gets it once
    # the pilot has reported on the new version. If the pilot goes quiet after updating, the
    # rollout stops and admins are told, so a bad version can't silence every agent at once.
    ROLLOUT_WAIT = 20 * 60         # the pilot must report on the new version within this long of fetching it
    ROLLOUT_REPICK = 60 * 60       # a pilot that never fetched it is swapped for another device after this

    def rollout(self, os_name: str, latest: str) -> dict:
        ro = self.agent_settings.setdefault("rollout", {})
        r = ro.get(os_name)
        if not r or r.get("version") != latest:
            r = ro[os_name] = {"version": latest, "state": "waiting", "pilot": None, "pilot_name": None,
                               "chosen": None, "sent": None, "done": None, "skip": []}
            self._save_agent_settings()
        return r

    def _rollout_allows(self, os_name: str, latest: str, agent: dict, report: dict) -> bool:
        r, now = self.rollout(os_name, latest), time.time()
        if r["state"] == "ok":
            return True
        if r["state"] == "failed":
            return False
        if r["state"] == "testing" and r["pilot"] != agent["id"]:
            if r.get("sent") and now - r["sent"] > self.ROLLOUT_WAIT:
                self._rollout_failed(os_name, r)
                return False
            if not r.get("sent") and now - (r.get("chosen") or now) > self.ROLLOUT_REPICK:
                r["skip"] = (r.get("skip") or []) + [r["pilot"]]
                r["state"] = "waiting"  # the pilot never fetched it (switched off?): try another device
        if r["state"] == "waiting":
            if agent["id"] in (r.get("skip") or []):
                return False
            # Prefer a server as the pilot; take any device if no server has asked within 30 minutes
            ws = report.get("workstation") is True or agent.get("workstation") is True
            r.setdefault("waiting_since", now)
            # (owner, 25 Dec: the iMac waited half an hour for each new Mac agent) only when this kind has servers
            if ws and now - r["waiting_since"] < 1800 and self._rollout_has_servers(os_name):
                return False
            r.update(state="testing", pilot=agent["id"], pilot_name=agent.get("hostname"), chosen=now, sent=None)
            self._save_agent_settings()
            log.info("%s agent %s: trying it on %s first", os_title(os_name), latest, agent.get("hostname"))
            return True
        return r["pilot"] == agent["id"]

    def _rollout_has_servers(self, os_name: str) -> bool:
        """Any device with this kind of agent that isn't a workstation (Macs never are)."""
        return any(h.agent_id and not h.removed and (h.agent_report or {}).get("workstation") is not True
                   and agent_os_key(self.agents.agents.get(h.agent_id) or {}, h.agent_report) == os_name
                   for h in self.hosts.values())

    def rollout_seen(self, agent: dict, report: dict) -> None:
        """A report arrived: if it's the pilot running the new version, roll it out to everyone."""
        os_name = agent_os_key(agent, report)
        r = (self.agent_settings.get("rollout") or {}).get(os_name)
        if (r and r.get("state") in ("testing", "failed") and r.get("pilot") == agent["id"]
                and report.get("agent_version") == r.get("version")):
            r.update(state="ok", done=time.time())
            self._save_agent_settings()
            log.info("%s agent %s works on %s: updating the other %s agents", os_title(os_name), r["version"],
                     agent.get("hostname"), os_title(os_name))

    def _rollout_failed(self, os_name: str, r: dict) -> None:
        r["state"] = "failed"
        self._save_agent_settings()
        msg = (f"{r.get('pilot_name') or 'The first device'} hasn't reported since updating to {os_title(os_name)} agent "
               f"{r['version']}, so the update has been stopped for the other agents. Check its agent log, then choose "
               f"Retry or Update the rest under Manage > Agents.")
        log.warning("%s agent %s update stopped: %s", os_title(os_name), r["version"], msg)
        asyncio.get_event_loop().create_task(self.notify(f"⚠️ {os_title(os_name)} agent update stopped", msg,
                                                         f"ping_monitor_rollout_{os_name}", cat="updates"))

    async def email_summary_tick(self, now: float) -> None:
        """At email_digest_time (Home Assistant's time zone), once a day: the daily summary email."""
        at = str(self.opts.get("email_digest_time") or "").strip()
        if not at or not self.opts.get("email_digest", True) or not emaillib.configured(self.opts):
            return
        local = datetime.fromtimestamp(now, TZ) if TZ else datetime.fromtimestamp(now)
        day = local.strftime("%Y-%m-%d")
        hh, mm = (int(x) for x in at.split(":"))
        if (local.hour, local.minute) < (hh, mm) or self.agent_settings.get("email_summary_day") == day:
            return
        if (local.hour * 60 + local.minute) - (hh * 60 + mm) > 60:
            self.agent_settings["email_summary_day"] = day  # started well after the time: skip today's
            self._save_agent_settings()
            return
        self.agent_settings["email_summary_day"] = day
        self._save_agent_settings()
        sections, summary = self.summary_sections()
        try:
            await self.email.digest(sections, summary)
        except emaillib.EmailError as e:
            log.warning("Couldn't send the daily summary email: %s", e)

    # -- Hints from Claude (hints.py) ---------------------------------------
    AI_OPTS = {"anthropic": ("claude_api_key", "claude_model"), "openai": ("openai_api_key", "openai_model"),
               "gemini": ("gemini_api_key", "gemini_model")}

    def ai_settings(self) -> tuple[str, str, str]:
        """(provider, its API key, its model) for hints from AI."""
        prov = str(self.opts.get("ai_provider") or "anthropic")
        prov = prov if prov in self.AI_OPTS else "anthropic"
        k, m = self.AI_OPTS[prov]
        return prov, str(self.opts.get(k) or ""), str(self.opts.get(m) or "") or hintlib.PROVIDERS[prov]["model"]

    def claude_on(self) -> bool:
        """Hints from AI are on, with a key for the chosen provider."""
        return bool(self.opts.get("claude_hints") and self.ai_settings()[1])

    def redactor(self) -> "hintlib.Redactor":
        """Stand-ins for every name and address Rollcall knows: devices, domains and people signed in to agents."""
        names, domains, users = [], [], []
        for o in self.hosts.values():
            names += [o.name, str(o.host or "")]
            r = o.agent_report or {}
            names += [str(r.get("hostname") or ""), str(r.get("fqdn") or "").split(".")[0]]
            fq = str(r.get("fqdn") or "")
            if "." in fq:
                domains.append(fq.split(".", 1)[1])
                domains.append(fq.split(".", 1)[1].split(".")[0])
            dm = ((r.get("checks") or {}).get("domain") or {}).get("domain")
            if dm:
                domains += [str(dm), str(dm).split(".")[0]]
            for x in r.get("sessions") or []:
                u = str(x.get("user") or "")
                users.append(u.split("\\")[-1].split("@")[0])
        names = [n for n in names if n and not re.fullmatch(r"[\d.:]+", n)]
        return hintlib.Redactor(names, domains, users)

    def claude_question(self, h: Host, key: str) -> tuple[dict, str]:
        """(the check, what would be sent to Claude) for one amber or red check, with every name and address that
        Rollcall knows of replaced, and the generic patterns (addresses, accounts, domain names) caught as well."""
        s = next((x for x in h.services + h.agent_checks if x.key == key), None)
        short = key.removeprefix("agent_")
        if not s:
            raise ValueError("That check doesn't exist")
        if short in hintlib.NEVER or key in SECURITY_KEYS:
            raise ValueError("Security checks are never sent to an AI")
        if s.status not in (RED, AMBER) or not s.detail:
            raise ValueError("Only amber and red checks with an error can be asked about")
        red = self.redactor()
        r = h.agent_report or {}
        roles = r.get("roles") or []
        kind = "domain controller" if "Domain controller" in roles else "server" if re.search(r"(?i)server", str(r.get("os") or "")) else \
            "workstation" if r.get("os") else ""
        what, limit, related = self.check_context(h, s)
        ctx = {"What it checks": red(what) if what else None,
               "Problem when": limit,
               "Device": " ".join(x for x in (red(str(r.get("os") or "")), f"({kind})" if kind else "") if x) or red(h.model) or None,
               "Joined to a domain": None if not r.get("fqdn") else ("yes" if "." in str(r.get("fqdn")) else "no"),
               "Last agent report": (f"{int((time.time() - h.agent_seen) // 60)} minutes ago" if h.agent_seen else None) if s.kind == "agent" else None,
               "Related check": red(related) if related else None}
        return {"label": red(s.label), "status": s.status}, hintlib.prompt(red(s.label), s.status, red(s.detail), ctx)

    # What each kind of check looks at, so the AI knows what an error is about (e.g. a bare "1.5% (above 1)")
    CHECK_WHAT = {
        "starlink": "a Starlink satellite dish's status (outages, obstructions, alerts), read from the dish or the starlink.com account",
        "opnsense": "an OPNsense firewall read through its API (gateways, CARP, IPsec, OpenVPN, state table, updates)",
        "vmware": "a VMware ESXi host, vCenter Server or Aria appliance, read with a read-only account (hosts, hardware sensors, "
                  "datastores, alarms, appliance health and backups)",
        "jellyfin": "a Jellyfin media server's health, tasks and streams", "plex": "a Plex media server's status and streams",
        "media": "a download or request app's status (Sonarr, Radarr, SABnzbd, Ombi...)",
        "firetv": "a Fire TV stick or Android TV, read over network ADB (storage, CPU, Wi-Fi, apps, disabled apps)",
        "ilo": "an HPE server's iLO health (fans, temperatures, power supplies, storage)",
        "hadev": "a device's readings from its Home Assistant integration", "ha": "a Home Assistant sensor",
        "snmp": "SNMP readings from the device (switch ports, UPS, firewall)", "syslog": "syslog messages the device sends",
        "tcp": "whether a TCP port answers", "http": "whether a web page answers", "https": "whether a web page answers",
        "cert": "when a TLS certificate expires", "sip": "whether a SIP server answers OPTIONS", "ping": "whether an address answers ping",
        "agent": "a check run by Rollcall's agent on the computer",
    }
    OPS_WORDS = {">": "above", ">=": "at or above", "<": "below", "<=": "at or below", "=": "is", "!=": "isn't"}

    def check_context(self, h: Host, s: Service) -> tuple[str, str | None, str | None]:
        """(what the check looks at, the limit set in Rollcall, the related check's detail) for hints from AI."""
        if s.kind == "reading":
            src, _, rid = (s.entity or "").partition(".")
            r = readlib.lookup(h, src, rid) or {}
            unit = r.get("unit") or ""
            what = (f"a reading from a {readlib.READING_WHAT.get(src, readlib.SOURCES.get(src, src))}: "
                    f"{r.get('label') or rid.replace('_', ' ')}" + (f" ({r['hint']})" if r.get("hint") else "")
                    + (f", in {unit}" if unit else ""))
            src_kind = {"ups": "snmp"}.get(src, src)
            rel = next((x for x in h.services if x.kind == src_kind and x.detail), None)
            related = f"{rel.label}: {rel.detail}" if rel else None
        elif s.kind == "ha":
            what, related = f"the Home Assistant sensor {s.entity}", None
        elif s.kind in ("tcp", "http", "https", "cert", "sip", "ping"):
            what, related = f"{self.CHECK_WHAT[s.kind]} ({s.desc})", None
        else:
            what, related = self.CHECK_WHAT.get(s.kind, ""), None
        limit = f"the value is {self.OPS_WORDS.get(s.op, s.op)} {s.value} (a limit set in Rollcall)" if s.op else None
        return what, limit, related

    # -- Manage > Database (dbhealth.py) -----------------------------------
    async def db_health_tick(self, now: float) -> None:
        """Once a minute: the daily integrity check when it's due, and an alert when the disk is nearly full."""
        local = datetime.fromtimestamp(now, TZ) if TZ else datetime.fromtimestamp(now)
        if not self.dbh.busy and self.dbh.due(now, local.hour, self.db_started):
            await self.db_check()
        d = dblib.disk(DB_PATH.parent)
        lvl = dblib.disk_level(d)
        if lvl == "crit" and self.dbh.alerted.get("disk") != "crit":
            self.dbh.alerted["disk"] = "crit"
            await self.notify("🔴 Home Assistant's disk is nearly full",
                              f"Only {d['free_pct']:.1f}% ({dblib.fmt_bytes(d['free'])}) is free on the disk Rollcall keeps its data on. "
                              "Rollcall and Home Assistant stop saving history once it's full. See Manage > Database in Rollcall.",
                              tag="rollcall_disk", level="red")
        elif lvl == "ok" and self.dbh.alerted.get("disk") == "crit":
            self.dbh.alerted["disk"] = "ok"
            await self.notify("🟢 Home Assistant's disk has room again", f"{d['free_pct']:.0f}% is free.", tag="rollcall_disk", level="ok")

    async def db_check(self) -> dict:
        """SQLite's quick_check on Rollcall's database; damage is red with an alert."""
        self.dbh.busy = "check"
        try:
            with self.io.doing("the daily database check"):
                ok, found, took = await asyncio.to_thread(lambda: dblib.quick_check(self.store.conn()))
        finally:
            self.dbh.busy = ""
        was = self.dbh.state.get("ok")
        self.dbh.record_check(ok, found, took, time.time())
        if not ok:
            log.error("Rollcall's database is damaged: %s", "; ".join(found[:5]))
            if was is not False:
                await self.notify("🔴 Rollcall's database is damaged",
                                  "SQLite's integrity check found problems in Rollcall's database (history and readings). "
                                  "Restore it from a Rollcall export (Manage > Export / import) or a Home Assistant backup. "
                                  "Details are under Manage > Database.", tag="rollcall_db", level="red")
        else:
            log.info("Database check: OK (%.1f s)", took)
            if was is False:
                await self.notify("🟢 Rollcall's database is OK again", "The integrity check found no problems.", tag="rollcall_db", level="ok")
        return self.dbh.state

    def db_details(self) -> dict:
        """Everything Manage > Database shows (run in a worker thread: counting rows takes a moment)."""
        rows, pages = dblib.tables(self.store.conn(), self.opts, self.logs.per_host)
        return {"path": str(DB_PATH), "tables": rows, **pages, "folder": dblib.folder(DB_PATH.parent, DB_PATH.name),
                "summary": self.dbh.summary(DB_PATH), "state": self.dbh.state,
                "disk_warn": dblib.DISK_WARN, "disk_crit": dblib.DISK_CRIT}

    def summary_sections(self) -> tuple[list, str]:
        """What needs attention now, for the daily summary: [(heading, [(colour, what, detail)])], and a line of totals."""
        down, red, amber, paused = [], [], [], []
        want = lambda cat: self.opts.get(f"email_about_{cat}", True)  # noqa: E731  (what's ticked under Email about)
        for h in sorted(self.hosts.values(), key=lambda x: x.name.lower()):
            if h.removed:
                continue
            if h.maint_until or (h.status == MAINT and not h.off_schedule):
                paused.append(("grey", h.name, "paused" if h.maint_until else "starting up"))
                continue
            if h.off_schedule:
                continue
            if h.status == RED:
                if not want("devices"):
                    continue
                down.append(("red", h.name, f"not responding ({h.ip or h.host})" + (f" since {datetime.fromtimestamp(h.last_change, TZ).strftime('%d %b %H:%M')}" if h.last_change and TZ else "")))
                continue
            for s in h.services + h.agent_checks:
                if s.status in (RED, AMBER) and not want(self._email_cat(s)):
                    continue
                if s.status == RED:
                    red.append(("red", f"{h.name} · {s.label}", s.detail or ""))
                elif s.status == AMBER:
                    amber.append(("amber", f"{h.name} · {s.label}", s.detail or ""))
        sections = [x for x in (("Not responding", down), ("Red", red), ("Amber", amber), ("Paused", paused)) if x[1]]
        total = len([h for h in self.hosts.values() if not h.removed])
        up = len([h for h in self.hosts.values() if not h.removed and h.status in (GREEN, DEGRADED)])
        summary = (f"{up} of {total} devices up. " + (f"{len(down)} not responding, {len(red)} red and {len(amber)} amber checks."
                                                     if down or red or amber else "Everything else is OK."))
        return sections, summary

    def rollout_watch(self, now: float) -> None:
        """Once a minute: stop a rollout whose first device went quiet after updating, even when
        no other agent of that kind is left to ask for the update (e.g. only one agent)."""
        for os_name, r in list((self.agent_settings.get("rollout") or {}).items()):
            if r.get("state") == "testing" and r.get("sent") and now - r["sent"] > self.ROLLOUT_WAIT:
                self._rollout_failed(os_name, r)

    def rollout_sent(self, agent: dict, os_name: str) -> None:
        r = (self.agent_settings.get("rollout") or {}).get(os_name)
        if r and r.get("state") == "testing" and r.get("pilot") == agent["id"] and not r.get("sent"):
            r["sent"] = time.time()
            self._save_agent_settings()

    def _track_admins(self, h: Host, report: dict, now: float) -> None:
        """Remember who is in the Administrators group, so additions and removals show with a date.
        Members there when Rollcall first looked have no date."""
        adm = (report.get("security") or {}).get("admins")
        if adm is None:
            return
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        cur = {agentlib.admin_key(a): a for a in adm}
        seen = hs.get("admins_seen")
        if seen is None:
            hs["admins_seen"] = {k: {"account": a.get("account"), "since": None} for k, a in cur.items()}
            hs["admins_changes"] = []
            self._save_agent_settings()
            return
        changes, changed = hs.setdefault("admins_changes", []), False
        for k in cur.keys() - seen.keys():
            seen[k] = {"account": cur[k].get("account"), "since": now}
            changes.append({"time": now, "change": "added", "account": cur[k].get("account"), "type": cur[k].get("type")})
            log.info("%s: %s added to Administrators", h.name, cur[k].get("account"))
            changed = True
        for k in seen.keys() - cur.keys():
            gone = seen.pop(k)
            changes.append({"time": now, "change": "removed", "account": gone.get("account")})
            log.info("%s: %s removed from Administrators", h.name, gone.get("account"))
            changed = True
        for k, a in cur.items():  # e.g. an Azure AD SID that Windows can now name
            if a.get("account") and seen[k].get("account") != a.get("account"):
                seen[k]["account"], changed = a.get("account"), True
        if changed:
            hs["admins_changes"] = changes[-30:]
            self._save_agent_settings()

    def _track_domain(self, h: Host, report: dict, now: float) -> None:
        """Remember who is in the domain's privileged groups (from the PDC emulator's report), so additions
        and removals show with a date and additions alert for 24 hours. Members there at first sight have no date."""
        dm = (report.get("checks") or {}).get("domain")
        if not dm or not dm.get("groups"):
            return
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        cur = {agentlib.domain_key(g["name"], a["name"]): (g["name"], a) for g in dm["groups"] for a in g["members"]}
        seen = hs.get("domain_seen")
        if seen is None:
            hs["domain_seen"] = {k: {"group": g, "account": a["name"], "since": None} for k, (g, a) in cur.items()}
            hs["domain_changes"] = []
            self._save_agent_settings()
            return
        changes, changed = hs.setdefault("domain_changes", []), False
        for k in cur.keys() - seen.keys():
            g, a = cur[k]
            seen[k] = {"group": g, "account": a["name"], "since": now}
            changes.append({"time": now, "change": "added", "group": g, "account": a["name"], "kind": a["kind"]})
            log.info("%s: %s added to %s", h.name, a["name"], g)
            changed = True
        for k in seen.keys() - cur.keys():
            gone = seen.pop(k)
            changes.append({"time": now, "change": "removed", "group": gone["group"], "account": gone["account"]})
            log.info("%s: %s removed from %s", h.name, gone["account"], gone["group"])
            changed = True
        if changed:
            hs["domain_changes"] = changes[-50:]
            self._save_agent_settings()

    def _domain_changes_covered(self, changes: list) -> list:
        """Domain security's additions, each marked "covered" when a domain controller's Privileged access check has
        already alerted on the same one from its security log (1.146), so it alerts once, not on both devices."""
        if str(self.opts.get("agent_priv_alert") or "red") == "off":
            return changes
        seen = {}
        for hs in (self.agent_settings.get("hosts") or {}).values():
            for e in hs.get("priv_events") or []:
                k = agentlib.priv_key(e.get("account"), e.get("group"))
                seen[k] = max(seen.get(k, 0), e.get("_rx") or 0)
        out = []
        for c in changes:
            k = agentlib.priv_key(c.get("account"), c.get("group"))
            hit = c.get("change") == "added" and k in seen and abs(seen[k] - (c.get("time") or 0)) < agentlib.DAY
            out.append({**c, "covered": "Privileged access"} if hit else c)
        return out

    def _track_priv_events(self, h: Host, report: dict, now: float) -> None:
        """Additions to a privileged group from the security log (4728, 4732, 4756), as they're reported: so the
        Privileged access check alerts at once, not at the next look at the group (1.144). Security filters apply (e.g.
        LAPS adding its own account), and so do changes Windows makes itself (by SYSTEM: Restricted Groups, LAPS)."""
        items = [dict(i) for i in (report.get("security") or {}).get("items") or []
                 if int(i.get("id") or 0) in agentlib.PRIV_EVENT_IDS and agentlib.priv_group(i.get("group"))]
        if not items:
            return
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        flt = list(self.agent_settings.get("global_sec_filters") or []) + list(hs.get("sec_filters") or [])
        agentlib.apply_sec_filters(items, flt, set(agentlib.PRIV_EVENT_IDS))
        have = hs.get("priv_events") or []
        keys = {(e.get("time"), e.get("account"), e.get("group")) for e in have}
        new = [{"time": i.get("time"), "account": i.get("account") or "", "group": i.get("group") or "", "by": i.get("by") or "", "_rx": now}
               for i in items if i.get("alert") and not str(i.get("by") or "").startswith("SYSTEM")
               and (i.get("time"), i.get("account"), i.get("group")) not in keys]
        if new:
            for e in new:
                log.info("%s: %s added to %s%s", h.name, e["account"], e["group"], f" by {e['by']}" if e["by"] else "")
            hs["priv_events"] = [e for e in have if now - (e.get("_rx") or 0) < 30 * 86400][-100:] + new
            self._save_agent_settings()

    GPO_KEEP_DAYS = 30

    def _track_gpo(self, h: Host, report: dict, now: float) -> None:
        """Group Policy changes a domain controller saw (1.144): each report has those since the last; kept 30 days."""
        gc = (report.get("checks") or {}).get("gpo_changes")
        if not gc:
            return
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        have = hs.get("gpo_changes") or []
        keys = {(c.get("time"), c.get("what"), c.get("guid"), c.get("target")) for c in have}
        new = [{**c, "_rx": now} for c in gc.get("items") or [] if (c.get("time"), c.get("what"), c.get("guid"), c.get("target")) not in keys]
        old = [c for c in have if now - (agentlib._ts(c.get("time")) or now) < self.GPO_KEEP_DAYS * 86400]
        if new or len(old) != len(have) or hs.get("gpo_audit") != gc.get("audit"):
            for c in new:
                log.info("%s: Group Policy %s %s%s", h.name, c.get("gpo") or c.get("guid") or "?", c.get("what"), f" by {c['by']}" if c.get("by") else "")
            hs["gpo_changes"] = sorted(old + new, key=lambda c: c.get("time") or "")[-200:]
            hs["gpo_audit"] = gc.get("audit")
            self._save_agent_settings()

    # ---- Network discovery ----
    @staticmethod
    def _load_discovery() -> dict:
        try:
            d = json.loads(DISCOVERY_PATH.read_text())
            return {"results": list(d.get("results") or []), "summary": dict(d.get("summary") or {}),
                    "ranges": str(d.get("ranges") or ""), "hidden": list(d.get("hidden") or []),
                    "networks": [str(x) for x in d.get("networks") or []] or None}
        except (OSError, ValueError):
            return {"results": [], "summary": {}, "ranges": "", "hidden": [], "networks": None}

    # ---- Networks Rollcall uses ----
    # Rollcall doesn't pick an interface: Home Assistant's host sends each check out of the interface on
    # the device's subnet (or the default route). This choice keeps discovery to the networks picked,
    # and the dashboard shows which interface each device is reached through.
    async def interfaces(self) -> list[dict]:
        now = time.time()
        if now - self._ifaces[0] > 300:
            got = await self.ha.host_interfaces()
            self._ifaces = (now, got if got or now - self._ifaces[0] > 3600 else self._ifaces[1])
        return self._ifaces[1]

    async def network_view(self) -> dict:
        ifs = await self.interfaces()
        use = self.discovery.get("networks")
        return {"interfaces": [{**i, "used": use is None or i["name"] in use} for i in ifs], "chosen": use is not None}

    async def allowed(self, ip: str) -> tuple[bool, dict | None]:
        """Is this address reached through a network Rollcall uses? (True, None) when unknown."""
        ifs = await self.interfaces()
        use = self.discovery.get("networks")
        via = discovery.route_for(ip, ifs)
        if not via or use is None:
            return True, via
        return via["name"] in use, via

    async def set_networks(self, names: list[str] | None, who: str) -> None:
        self.discovery["networks"] = names
        self._save_discovery()
        log.info("Networks Rollcall uses set to %s by %s", ", ".join(names) if names is not None else "all", who or "someone")

    def _save_discovery(self) -> None:
        try:
            privfile.write(DISCOVERY_PATH, json.dumps(self.discovery))
        except OSError as err:
            log.warning("Couldn't save the network scan: %s", err)

    def known_addresses(self) -> dict[str, str]:
        """Every address a device in Rollcall uses, mapped to its key."""
        out: dict[str, str] = {}
        for h in self.hosts.values():
            for a in [h.ip, h.host] + [x for s in h.services for x in (s.resolved, s.target) if x]:
                if a:
                    out.setdefault(str(a), h.key)
        return out

    async def start_scan(self, ranges: str, community: str, who: str) -> dict:
        if self.scan and self.scan.finished is None:
            return {"error": "a scan is already running"}
        addrs, problems = discovery.parse_ranges(ranges)
        if problems:
            return {"error": "; ".join(problems)}
        outside = {}
        for ip in addrs:
            ok, via = await self.allowed(ip)
            if not ok:
                outside.setdefault(via["name"], ip)
        if outside:
            return {"error": "; ".join(f"{ip} is reached through {n}, which isn't one of the networks Rollcall uses" for n, ip in outside.items())}
        if not addrs:
            return {"error": "give an address range to scan, e.g. 192.168.1.0/24"}
        ping_one = lambda ip: ping(ip, 1, 1)  # noqa: E731
        self.scan = discovery.Scan(addrs, community, ping_one, self.known_addresses(), who)
        log.info("Network scan of %s (%d addresses) started by %s", ranges.strip(), len(addrs), who or "someone")

        async def run(sc=self.scan):
            await sc.run()
            self.discovery.update(results=sc.results, summary=sc.summary(), ranges=ranges.strip())
            self._save_discovery()
            log.info("Network scan finished: %d device(s) found in %d addresses%s", sc.found, sc.done, " (cancelled)" if sc.cancelled else "")
        self.scan.task = asyncio.create_task(run())
        return {"ok": True, "total": len(addrs)}

    async def discovery_view(self) -> dict:
        sc = self.scan if self.scan and self.scan.finished is None else None
        results = sc.results if sc else self.discovery["results"]
        known = self.known_addresses()
        by_name = {h.host.lower().rstrip("."): h.key for h in self.hosts.values() if h.host}  # added by name, not looked up yet
        for d in results:
            n = (d.get("dns") or "").lower().rstrip(".")
            if d["ip"] not in known and n and (n in by_name or n.split(".")[0] in by_name):
                known[d["ip"]] = by_name.get(n) or by_name[n.split(".")[0]]
        hidden = set(self.discovery["hidden"])
        name_of = lambda k: self.hosts[k].name if k in self.hosts else None  # noqa: E731
        out = [{**d, "known": known.get(d["ip"]), "known_name": name_of(known.get(d["ip"])), "hidden": d["ip"] in hidden}
               for d in sorted(results, key=lambda d: tuple(int(x) for x in d["ip"].split(".")))]
        nv = await self.network_view()
        nets = [a for i in nv["interfaces"] if i["used"] for a in i["addresses"]]
        ips = []
        for h in self.hosts.values():
            if (await self.allowed(h.ip or h.host))[0]:
                ips.append(h.ip or h.host)
        return {"running": bool(sc), "summary": sc.summary() if sc else self.discovery["summary"], "results": out,
                "ranges": self.discovery["ranges"], "suggested": discovery.suggest_ranges(ips, nets),
                "ha_networks": nets, "networks": nv}

    async def backup_retry_tick(self, now: float) -> None:
        """A failed backup that Veeam said it would retry turns red RETRY_HOLD after, with no new report needed: the
        backup server may have switched itself off before the retries ran (owner's report, 9 Dec). Its alert goes
        out then, even outside the server's schedule, as a backup failure always does (_backup_alerts)."""
        for h in list(self.hosts.values()):
            jobs = (((h.agent_report or {}).get("checks") or {}).get("backups") or {}).get("jobs") or []
            due = [j for j in jobs if isinstance(j, dict) and str(j.get("result") or "").lower() == "failed" and j.get("retry")
                   and (agentlib._ts(j.get("finished")) or now) <= now - agentlib.RETRY_HOLD]
            mark = {f"{h.key}|{j.get('id') or j.get('name')}|{j.get('session') or j.get('finished')}" for j in due}
            done = getattr(self, "_retry_judged", set())
            if mark <= done:
                continue  # already turned red for these runs: wait for the next report
            self._retry_judged = (done | mark) if len(done) < 2000 else mark
            try:
                await self._backup_alerts(h, h.agent_report)
                await self.reevaluate(h)
            except Exception:  # noqa: BLE001
                log.exception("%s: backup retries", h.name)

    async def _backup_alerts(self, h: Host, report: dict) -> None:
        """One notification per failed Veeam job run, and one when a job becomes overdue."""
        jobs = ((report.get("checks") or {}).get("backups") or {}).get("jobs") or []
        if not jobs:
            return
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        seen = hs.setdefault("backup_notified", [])
        ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(hs.get("ignore") or [])
                              + list(self.agent_settings.get("global_ignore") or []))
        now, changed = time.time(), False
        for j in agentlib.backup_jobs_view(jobs, hs.get("backup_forgot"), hs.get("backup_ack"), hs.get("backup_manual"), self.unscheduled_policies()):
            if ign.has("backup", j.get("name")):
                self.note_red("ok", f"ping_monitor_{h.key}__backup_{slugify(str(j.get('name')))}")  # ignored now
                continue
            level, why = agentlib.backup_job_state(j, now)
            if level == agentlib.OK:
                self.note_red("ok", f"ping_monitor_{h.key}__backup_{slugify(str(j.get('name')))}")  # its failure is over
                continue
            if level == agentlib.WARN and "no successful run" not in why and "missed" not in why:
                continue
            # A failure is new per run; being overdue is new per last success.
            token = f"{j.get('id')}|{j.get('session') or j.get('finished')}" if level == agentlib.CRIT else f"{j.get('id')}|overdue|{j.get('last_success') or j.get('finished')}"
            if token in seen:
                continue
            seen.append(token)
            del seen[:-100]
            changed = True
            # A backup result is a fact about a run that happened, so it's sent even outside the
            # device's schedule (a backup server that's only on overnight); only a pause holds it back.
            if h.maint_until:
                continue
            kind = "Microsoft 365 " if j.get("source") == "Microsoft 365" else ""
            job = f"Veeam {kind}{(j.get('type') or 'backup').lower()} job '{j.get('name')}'"
            if level == agentlib.CRIT:
                title, msg = f"🔴 {h.name}: backup failed", f"{job} failed" + (f": {str(j.get('detail')).rstrip('.')}" if j.get("detail") else "") + "."
            elif "missed" in why:
                title, msg = f"🟠 {h.name}: backup missed", f"{job} missed its scheduled run."
            else:
                title, msg = f"🟠 {h.name}: backup overdue", f"{job} hasn't completed successfully for {why.split('for ')[-1]}."
            await self.notify(title, msg, f"ping_monitor_{h.key}__backup_{slugify(str(j.get('name')))}",
                              critical=h.critical and level == agentlib.CRIT,  # a failed backup, not a late one
                              level="red" if level == agentlib.CRIT else "amber", cat="backups")
        if changed:
            self._save_agent_settings()

    async def _immich_release(self, h: Host, report: dict) -> None:
        """One notification per new Immich release (the check stays amber until updated)."""
        im = (report.get("checks") or {}).get("immich") or {}
        if not agentlib.immich_update(im):
            return
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        ignored = {str(x).lower() for x in (hs.get("ignore") or []) + (self.agent_settings.get("global_ignore") or [])
                   + list(self.opts.get("agent_ignore") or [])}
        if "update:immich" in ignored or hs.get("immich_notified") == im["latest"]:
            return
        hs["immich_notified"] = im["latest"]
        self._save_agent_settings()
        if h.maint_until or h.off_schedule:
            return
        await self.notify(f"⬆️ {h.name}: Immich v{im['latest']} available",
                          f"{h.name} is running Immich v{im.get('version')}. Release notes: "
                          f"https://github.com/immich-app/immich/releases/tag/v{im['latest']}",
                          f"ping_monitor_{h.key}__immich_update", cat="updates")

    def acks_summary(self, h: Host) -> list:
        """What's acknowledged on this device, for the Overview's Acknowledged list (with Undo)."""
        hs = self.agent_settings["hosts"].get(h.key) or {}
        out = []
        for k, a in (hs.get("check_acks") or {}).items():
            sv = next((s for s in h.agent_checks if s.key == f"agent_{k}"), None)
            if sv and sv.acked:
                out.append({"type": "check", "key": k, "label": sv.label, "detail": sv.detail, "at": a.get("at"), "by": a.get("by")})
        now = time.time()
        for k, a in (hs.get("ack") or {}).items():
            if k in TIME_ACK_KINDS and a.get("at") and now - a["at"] < DAY:
                sv = next((s for s in h.agent_checks if s.key == f"agent_{k}"), None)
                out.append({"type": "kind", "key": k, "label": sv.label if sv else k.capitalize(),
                            "detail": TIME_ACK_TEXT.get(k, "everything up to then"), "at": a["at"], "by": a.get("by")})
        for i in h.snmp_items:
            if i.get("acked"):
                out.append({"type": "snmp", "key": i["what"], "label": i["what"], "detail": i["detail"]})
        for i in h.ilo_items:
            if i.get("acked"):
                out.append({"type": "ilo", "key": i["what"], "label": "iLO: " + i["what"], "detail": i["detail"]})
        hidden = (self.agent_settings.get("ack_hidden") or {}).get(h.key) or {}
        for a in out:
            if f"{a['type']}:{a['key']}" in hidden and hidden[f"{a['type']}:{a['key']}"] == self._ack_mark(a):
                a["hidden"] = True
        return out

    @staticmethod
    def _ack_mark(a: dict) -> str:
        """What identifies this acknowledgement: a new one (acknowledged again, or SNMP showing
        something different) brings a dismissed row back."""
        return str(a.get("at") or a.get("detail") or "")

    def dismiss_acks(self, items: list, undo: bool, who: str | None) -> int:
        """Take acknowledged items off the Overview's Acknowledged list (they stay acknowledged)."""
        hidden = self.agent_settings.setdefault("ack_hidden", {})
        n = 0
        for hk, typ, key in items:
            h = self.hosts.get(hk)
            a = next((a for a in self.acks_summary(h) if a["type"] == typ and a["key"] == key), None) if h else None
            mine = hidden.setdefault(hk, {})
            if undo:
                n += mine.pop(f"{typ}:{key}", None) is not None
            elif a:
                mine[f"{typ}:{key}"] = self._ack_mark(a)
                n += 1
        for hk in list(hidden):  # forget dismissals whose acknowledgement has gone
            h = self.hosts.get(hk)
            live = {f"{a['type']}:{a['key']}": self._ack_mark(a) for a in self.acks_summary(h)} if h else {}
            hidden[hk] = {k: v for k, v in hidden[hk].items() if live.get(k) == v}
            if not hidden[hk]:
                del hidden[hk]
        self._save_agent_settings()
        log.info("%s %d acknowledged item(s) %s the Overview list", who or "Someone", n, "back on" if undo else "dismissed from")
        return n

    async def acknowledge_check(self, h: Host, check: str, who: str | None, undo: bool = False) -> None:
        """Acknowledge an agent check that's amber or red (e.g. a reboot that's waiting for a maintenance
        window): it counts as OK while it stays as it is or better, and alerts again if it gets worse or
        clears and comes back. Event-type checks use acknowledge() instead (everything up to now)."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        acks = hs.setdefault("check_acks", {})
        if undo:
            acks.pop(check, None)
        else:
            sv = next((s for s in h.agent_checks if s.key == f"agent_{check}"), None)
            if check in NO_ACK:
                raise ValueError("that's cleared on the device itself, e.g. a threat Defender has to remove")
            if check in TIME_ACK_KINDS or check == "agent" or not sv or sv.status not in (AMBER, RED):
                raise ValueError("that check has nothing to acknowledge")
            acks[check] = {"status": sv.status, "at": time.time(), "by": who or "", "detail": sv.detail[:300]}
            if check == "vulns":  # a vulnerability that isn't in this list alerts again
                # everything the check counts: Windows or Linux, other programs and WordPress (it was only the
                # operating system's, so acknowledging a program's vulnerability never stuck)
                acks[check]["ids"] = sorted({f["cve"] for f in (self.vuln_findings(h) or []) + self.extra_findings(h)})
            elif check == "wordpress":  # a new update or closed plugin alerts again, though it's still just amber
                acks[check]["ids"] = list((self.wordpress_check(h) or {}).get("ids") or [])
            elif check == "softchanges":  # another failed install, uninstall or WordPress update alerts again (1.144)
                acks[check]["ids"] = list((self.software_change_check(h) or {}).get("ids") or [])
            elif check == "action1":  # another critical update alerts again
                acks[check]["ids"] = list((self.action1_check(h) or {}).get("ids") or [])
            elif check == "tls":  # something else weak turned on alerts again
                acks[check]["ids"] = list((agentlib.tls_check(((h.agent_report or {}).get("checks") or {}).get("tls"), "show" if h.weak_tls_ok else str(self.opts.get("agent_weak_tls", "warn"))) or {}).get("ids") or [])
            elif check == "compromise":  # a finding after the acknowledgement alerts again (owner, 13 Dec)
                acks[check]["ids"] = list((self.compromise_check(h) or {}).get("ids") or [])
            elif check == "mecm":  # another failed or overdue update alerts again
                acks[check]["ids"] = list((agentlib.mecm_check(((h.agent_report or {}).get("checks") or {}).get("mecm"), time.time()) or {}).get("ids") or [])
        self._save_agent_settings()
        log.info("%s: %s %s%s", h.name, "un-acknowledged" if undo else "acknowledged", check, f" by {who}" if who else "")
        if not undo:
            await self._ack_phone(h, check, who)
        await self.reevaluate(h)

    async def _ack_phone(self, h: Host, check: str, who: str | None) -> None:
        """Acknowledged on the dashboard: the phones' red alert for that check says who acknowledged it, as the phone's
        own Acknowledge button does, rather than being followed by a 🟢 "OK" (1.146)."""
        sv = next((s for s in h.agent_checks if s.key == f"agent_{check}"), None)
        if sv and sv.status == RED:
            await self.ack_alerts([f"ping_monitor_{svc_key(h, sv)}"], who or "someone")

    def _ack_time(self, h: Host, kind: str) -> float:
        return float(((self.agent_settings["hosts"].get(h.key) or {}).get("ack") or {}).get(kind, {}).get("at") or 0)

    def _recent(self, h: Host, kind: str, now: float) -> list:
        """Alert-worthy items that haven't been acknowledged: from the last 24 h, or (security) at any time."""
        if kind == "security":  # its events and its failed-logon bursts, both kept until acknowledged
            acked = self._ack_time(h, "security")
            items = [i for k in SECURITY_KINDS for i in h.agent_history.get(k, [])]
            return sorted((i for i in items if i.get("alert", True) and i.get("_rx", 0) > acked), key=lambda i: i.get("_rx", 0))
        acked = self._ack_time(h, kind)
        return [i for i in h.agent_history.get(kind, [])
                if i.get("_rx", 0) >= now - DAY and i.get("alert", True) and i.get("_rx", 0) > acked]

    async def acknowledge(self, h: Host, kind: str, who: str | None, undo: bool = False) -> None:
        """Clear the 24-hour amber for events or security items seen so far. Anything that
        arrives afterwards turns it amber again."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        ack = hs.setdefault("ack", {})
        if undo:
            ack.pop(kind, None)
        else:
            ack[kind] = {"at": time.time(), "by": who or ""}
        self._save_agent_settings()
        log.info("%s: %s %s%s", h.name, "un-acknowledged" if undo else "acknowledged", kind, f" by {who}" if who else "")
        if not undo:
            await self._ack_phone(h, kind, who)
        await self.reevaluate(h)

    # -- per-server agent settings (ignores, disk thresholds) -------------------
    def _save_agent_settings(self) -> None:
        privfile.write(AGENT_SETTINGS, json.dumps(self.agent_settings, indent=2))

    def _host_settings(self, h: Host) -> dict:
        hs = self.agent_settings["hosts"].get(h.key) or {}
        return {"ignore": list(self.agent_settings.get("global_ignore") or []) + list(hs.get("ignore") or []),
                "disks": dict(hs.get("disks") or {}), "domain_changes": self._domain_changes_covered(list(hs.get("domain_changes") or [])),
                "nic_watch": self.nic_watch_merged(h), "backup_forgot": dict(hs.get("backup_forgot") or {}),
                "backup_ack": dict(hs.get("backup_ack") or {}), "backup_manual": dict(hs.get("backup_manual") or {}),
                "sfc_ignore": list((hs.get("sfc") or {}).get("ignore") or []),
                "weak_tls_ok": h.weak_tls_ok,
                "resources": dict(hs.get("resources") or {}),
                "secret_findings": list(self.secret_findings(h.agent_id).get("findings") or []),
                "secret_ack": self._ack_time(h, "secrets"),
                "integrity_ack": self._ack_time(h, "integrity"),
                "domain_ack": self._ack_time(h, "domain"),
                "gpo_changes": list(hs.get("gpo_changes") or []), "gpo_ack": self._ack_time(h, "gpochanges"),
                "admin_changes": list(hs.get("admins_changes") or []), "priv_events": list(hs.get("priv_events") or []),
                "priv_ack": self._ack_time(h, "privileged"),
                "sfc": {**self.sfc_config({**(self.agents.agents.get(h.agent_id) or {}), "host_key": h.key}),
                        "mode": ((self.agent_settings["hosts"].get(h.key) or {}).get("sfc") or {}).get("mode") or "default",
                        "ignore": list(((self.agent_settings["hosts"].get(h.key) or {}).get("sfc") or {}).get("ignore") or []),
                        "ignore_all": [str(x) for x in self.opts.get("agent_sfc_ignore") or []],
                        "default": str(self.opts.get("agent_sfc", "off"))},
                "secret_scan_on": self.secret_scan_config({**(self.agents.agents.get(h.agent_id) or {}), "host_key": h.key})["on"],
                "sec_filters": list(self.agent_settings.get("global_sec_filters") or []) + list(hs.get("sec_filters") or [])}

    async def set_sec_filter(self, h: Host, action: str, scope: str, flt: dict | None = None, fid: str = "",
                             who: str | None = None) -> dict | None:
        """Add, remove or widen ("promote" to all servers) a security filter, then apply it straight
        away to the events already received, so an alert it covers clears now."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        mine, everyone = hs.setdefault("sec_filters", []), self.agent_settings.setdefault("global_sec_filters", [])
        lst = everyone if scope == "all" else mine
        done = None
        if action == "add" and flt:
            if len(lst) >= 100:
                raise ValueError("that's the limit of 100 filters; remove one first")
            keys = ("kind", "events", *agentlib.SEC_FILTER_FIELDS, *agentlib.LOGON_FILTER_FIELDS)
            same = next((f for f in lst if all(f.get(k) == flt.get(k) for k in keys)), None)
            done = same or {**flt, "id": secrets.token_hex(4), "at": time.time(), "by_user": who or ""}
            if not same:
                lst.append(done)
        elif action == "remove":
            done = next((f for f in lst if f.get("id") == fid), None)
            if done:
                lst.remove(done)
        elif action == "promote":
            done = next((f for f in mine if f.get("id") == fid), None)
            if done:
                mine.remove(done)
                everyone.append(done)
                scope = "all"
        if not done:
            return None
        self._save_agent_settings()
        log.info("Security filter %s (%s) %s by %s: %s", done.get("id"), "all servers" if scope == "all" else h.name,
                 {"add": "added", "remove": "removed", "promote": "applied to all servers"}[action], who or "someone",
                 {k: done.get(k) for k in ("kind", "events", *agentlib.SEC_FILTER_FIELDS, "source", "reason", "note") if done.get(k)})
        for x in ([x for x in self.hosts.values() if x.agent_report] if scope == "all" else [h]):
            await self.reevaluate(x)
        return done

    def exc_note(self, key: str, who: str | None, on: bool) -> None:
        """Remember who ignored something and when (for the ignores and exceptions report), or forget it."""
        meta = self.agent_settings.setdefault("exc_meta", {})
        if on:
            meta[key.lower()[:400]] = {"by": (who or "")[:100], "at": int(time.time())}
        else:
            meta.pop(key.lower()[:400], None)
        while len(meta) > 3000:
            meta.pop(min(meta, key=lambda k: meta[k].get("at") or 0))

    def exc_meta(self, key: str) -> dict:
        return (self.agent_settings.get("exc_meta") or {}).get(key.lower()[:400]) or {}

    def exceptions_report(self, now: float | None = None) -> list[dict]:
        """Everything switched off, ignored or acknowledged, add-on wide and per device, so nothing stays that way by
        accident (owner's request, 2 Dec). Each: {kind, scope ("all" or the device's name), key, what, detail, by,
        at, until, where}. by/at are "" / None where Rollcall didn't record them (made before it did)."""
        now = now or time.time()
        out: list[dict] = []
        meta = self.exc_meta
        words = {"service": "Service", "event": "Event ID", "apppool": "App pool", "site": "IIS site", "disk": "Disk", "dhcp": "DHCP scope",
                 "printer": "Printer", "vm": "VM", "storage": "Storage", "hardware": "Hardware", "update": "Update", "backup": "Backup job",
                 "laps": "LAPS", "bitlocker": "BitLocker", "cert": "Certificate", "task": "Scheduled task", "sqldb": "SQL database",
                 "sqljob": "SQL job", "gpo": "Group Policy", "sysvol": "SYSVOL", "dfsr": "DFS Replication", "time": "Time", "wan": "WAN",
                 "exchange": "Exchange", "domain": "Domain", "aduser": "AD account", "secret": "Password found in",
                 "machinekey": "ASP.NET machine key in", "browser": "Browser updates for", "tls": "Weak TLS:", "macsec": "Mac security:"}

        def said(item):  # "service:Spooler" -> "Service Spooler"
            kind, _, val = str(item).partition(":")
            if kind == "tls":
                val = val.split("|", 1)[-1]
            return f"{words[kind]} {val}" if kind in words and val else str(item)

        def add(kind, scope, what, detail="", by="", at=None, until=None, key=None, where="", undo=None):
            # undo: how Remove takes it away (undo_exception); None where it can only be changed where it was set
            out.append({"kind": kind, "scope": scope, "key": key, "what": str(what)[:300], "detail": str(detail or "")[:300],
                        "by": by or "", "at": at, "until": until, "where": where, "undo": undo})
        S = "Settings"
        # Add-on wide (Settings)
        for x in self.opts.get("agent_ignore") or []:
            add("Ignored check", "all", said(x), "every device (Settings: Agents → Ignore)", where=S, undo=["opt", "agent_ignore", x])
        for x in self.agent_settings.get("global_ignore") or []:
            m = meta(f"ignore||{x}")
            add("Ignored check", "all", said(x), "every device (from a device's Ignore → all servers)", m.get("by"), m.get("at"), where=S, undo=["ign", "", x])
        for f in self.agent_settings.get("global_sec_filters") or []:
            add("Security filter", "all", f.get("note") or f.get("reason") or f.get("kind") or "filter",
                ", ".join(f"{k} {f[k]}" for k in ("events", *agentlib.SEC_FILTER_FIELDS) if f.get(k))[:300], f.get("by_user"), f.get("at"), where="Security", undo=["secf", "", f.get("id")])
        for x in self.opts.get("agent_sfc_ignore") or []:
            add("System file that doesn't count", "all", x, "every device", where=S, undo=["opt", "agent_sfc_ignore", x])
        for x in self.opts.get("secret_ignore_folders") or []:
            if str(x).strip():
                add("Password scan: folder not scanned", "all", str(x).strip(), "every device", where=S, undo=["opt", "secret_ignore_folders", x])
        for x in self.opts.get("vuln_skip_os") or []:
            add("Vulnerabilities not alerted", "all", x, "end-of-life operating system", where=S, undo=["opt", "vuln_skip_os", x])
        for x in self.opts.get("vuln_skip_os_programs") or []:
            add("Vulnerabilities not alerted", "all", x, "end-of-life operating system, its programs too", where=S, undo=["opt", "vuln_skip_os_programs", x])
        for r in self.log_rules():
            add("Log hide rule", "all", logsearch.rule_text(r, {k: h.name for k, h in self.hosts.items()}), r.get("note") or "",
                r.get("by"), r.get("at"), where="Search logs", undo=["logrule", "", r["id"]] + (["drop"] if r.get("drop") else []))
        # Per device
        for h in sorted(self.hosts.values(), key=lambda x: x.name.lower()):
            if h.removed:
                continue
            k, n = h.key, h.name
            if h.no_alerts:
                add("Notifications off", n, "Never alerts", "shown, but never notifies", key=k, where="Edit", undo=["noalerts", k])
            if h.maint_until and h.maint_until > now:
                add("Paused", n, "Paused for maintenance", "", until=h.maint_until, key=k, where="Pause", undo=["pause", k])
            hs = self.agent_settings["hosts"].get(k) or {}
            for x in hs.get("ignore") or []:
                m = meta(f"ignore|{k}|{x}")
                add("Ignored check", n, said(x), "", m.get("by"), m.get("at"), key=k, where="Details", undo=["ign", k, x])
            for c, a in (hs.get("check_acks") or {}).items():
                add("Acknowledged", n, c.replace("_", " ").capitalize(), a.get("detail") or a.get("status") or "", a.get("by"), a.get("at"), key=k, where="Details", undo=["ackc", k, c])
            for c, a in (hs.get("ack") or {}).items():
                if a.get("at") and (c == "security" or now - a["at"] < 86400):
                    add("Acknowledged", n, c.capitalize(), "everything up to then", a.get("by"), a.get("at"), key=k, where="Details", undo=["ack", k, c])
            for f in hs.get("sec_filters") or []:
                add("Security filter", n, f.get("note") or f.get("reason") or f.get("kind") or "filter",
                    ", ".join(f"{kk} {f[kk]}" for kk in ("events", *agentlib.SEC_FILTER_FIELDS) if f.get(kk))[:300], f.get("by_user"), f.get("at"), key=k, where="Security", undo=["secf", k, f.get("id")])
            for jk, a in (hs.get("backup_ack") or {}).items():
                od = jk.startswith("overdue:")
                add("Acknowledged", n, f"Backup job {a.get('name') or (jk[8:] if od else jk)}",
                    "not running acknowledged until it runs again" if od else "warning acknowledged until it runs again", a.get("by"), a.get("at"), key=k, where="Backups", undo=["bkack", k, jk])
            for jk, a in (hs.get("backup_manual") or {}).items():
                add("Backup job run by hand", n, a.get("name") or jk, "no alert for not having run lately", a.get("by"), a.get("at"), key=k, where="Backups", undo=["bkman", k, jk])
            for jk, a in (hs.get("backup_forgot") or {}).items():
                add("Backup job hidden", n, a.get("name") or jk, "retired: hidden until it runs again", "", a.get("at"), key=k, where="Backups", undo=["bkforget", k, jk])
            sf = hs.get("sfc") or {}
            for x in sf.get("ignore") or []:
                m = meta(f"sfc|{k}|{x}")
                add("System file that doesn't count", n, x, "", m.get("by"), m.get("at"), key=k, where="Details", undo=["sfc", k, x])
            if sf.get("mode") == "off" and self.opts.get("agent_sfc", "off") != "off":
                add("Check turned off", n, "System file check", "off on this device", key=k, where="Details", undo=["sfcon", k])
            for dk, d in (hs.get("disks") or {}).items():
                if d.get("warn") == 0 and d.get("crit") == 0:
                    add("Check turned off", n, f"Disk {dk}", "not monitored", key=k, where="Details", undo=["disk", k, dk])
            if (hs.get("resources") or {}).get("off"):
                add("Check turned off", n, "Resources (CPU and memory)", "off on this device", key=k, where="Details", undo=["res", k])
            for x in hs.get("vuln_quiet") or []:
                m = meta(f"vquiet|{k}|{x}")
                add("Vulnerabilities not alerted", n, x, "quietened on this device", m.get("by"), m.get("at"), key=k, where="Vulnerabilities", undo=["vquiet", k, x])
            if hs.get("vuln_skip"):
                add("Vulnerabilities not alerted", n, "This device", "excluded as end of life" + (", its programs too" if hs.get("vuln_skip_programs") else ""),
                    key=k, where="Vulnerabilities", undo=["vskip", k])
            if (hs.get("secret_scan") or {}).get("mode") == "off" and str(self.opts.get("agent_secret_scan", "off")) != "off":
                add("Check turned off", n, "Password scan", "off on this device", key=k, where="Details", undo=["secret", k])
            for kind, lst in (("SNMP", h.snmp_ignore), ("iLO", h.ilo_ignore), ("VMware", h.vm_ignore)):
                for x in lst or []:
                    m = meta(f"{kind.lower()}|{k}|{x}")
                    add("Ignored check", n, f"{kind}: {x}", "", m.get("by"), m.get("at"), key=k, where=kind, undo=["hlist", k, kind.lower() + "_ignore", x])
            for kind, acks in (("SNMP", h.snmp_acks), ("iLO", h.ilo_acks)):
                for x, lvl in (acks or {}).items():
                    add("Acknowledged", n, f"{kind}: {x}", f"while it stays {'amber' if lvl == 'warn' else 'red'} or better", key=k, where=kind, undo=["hlist", k, kind.lower() + "_acks", x])
            for x in h.snmp_vpn_ignore or []:
                add("Ignored check", n, f"VPN {x}", "never alerts", key=k, where="SNMP", undo=["hlist", k, "snmp_vpn_ignore", x])
            for x in h.syslog_ignore or []:
                add("Ignored check", n, f"Syslog: {x}", "messages with this never alert", key=k, where="Logs", undo=["hlist", k, "syslog_ignore", x])
        for r in out:
            r["age_days"] = int((now - r["at"]) // 86400) if r.get("at") else None
        return out

    HOST_LISTS = {"vmware_ignore": "vm_ignore", "snmp_ignore": "snmp_ignore", "ilo_ignore": "ilo_ignore", "snmp_acks": "snmp_acks",
                  "ilo_acks": "ilo_acks", "snmp_vpn_ignore": "snmp_vpn_ignore", "syslog_ignore": "syslog_ignore"}

    async def undo_exception(self, u: list, who: str | None) -> str | None:
        """Remove one row of the ignores and exceptions report (owner, 12 Dec): un-ignore it, take back the
        acknowledgement, turn the check back on, delete the filter. u is the row's "undo". None if done, else why not.
        Settings ("opt") and log hide rules are done by the web handler (they need the settings saver / admin check)."""
        if not isinstance(u, list) or not u or not all(isinstance(x, str) for x in u):
            return "not something Rollcall can undo here"
        op, key, rest = u[0], u[1] if len(u) > 1 else "", u[2:]
        h = self.hosts.get(key) if key else None
        if key and not h:
            return "that device has gone"
        arg = rest[0] if rest else ""
        any_h = h or next((x for x in self.hosts.values() if x.agent_report), None) or next(iter(self.hosts.values()), None)
        if op == "ign":
            if not any_h:
                return "no device to undo it through"
            await self.set_ignore(any_h, arg, "host" if h else "all", True, who)
        elif op == "secf":
            if not any_h or not await self.set_sec_filter(any_h, "remove", "host" if h else "all", fid=arg, who=who):
                return "that filter has already gone"
        elif not h:
            return "not something Rollcall can undo here"
        elif op == "noalerts":
            h.no_alerts = False
            self._save_hosts()
            await self.reevaluate(h)
        elif op == "pause":
            await self.resume(h, who or "")
        elif op == "ackc":
            await self.acknowledge_check(h, arg, who, True)
        elif op == "ack":
            await self.acknowledge(h, arg, who, True)
        elif op == "bkack":
            od = arg.startswith("overdue:")
            if not await self.ack_backup_job(h, arg[8:] if od else arg, who, True, "overdue" if od else "warning"):
                return "already taken back"
        elif op == "bkman":
            await self.manual_backup_job(h, arg, False, who)
        elif op == "bkforget":
            await self.forget_backup_job(h, arg, False)
        elif op == "sfc":
            await self.set_sfc(h, None, None, False, who, unignore=arg)
        elif op == "sfcon":
            await self.set_sfc(h, "default", None, False, who)
        elif op == "disk":  # by the key it's kept under, as listed
            ((self.agent_settings["hosts"].get(h.key) or {}).get("disks") or {}).pop(arg, None)
            self._save_agent_settings()
            await self.reevaluate(h)
        elif op == "res":
            await self.set_resources(h, None)
        elif op == "vquiet":
            await self.set_vuln_quiet(h, arg, False, who)
        elif op == "vskip":
            await self.set_vuln_skip(h, False, who, False)
        elif op == "secret":
            await self.set_secret_scan(h, "default", [], 24, who)
        elif op == "hlist" and arg in self.HOST_LISTS and len(rest) > 1:
            attr, item = self.HOST_LISTS[arg], rest[1]
            cur = getattr(h, attr) or ([] if not arg.endswith("_acks") else {})
            setattr(h, attr, {k: v for k, v in cur.items() if k.lower() != item.lower()} if isinstance(cur, dict)
                    else [x for x in cur if str(x).lower() != item.lower()])
            self.exc_note(f"{arg.split('_')[0]}|{h.key}|{item}", who, False)
            self._save_hosts()
            await self.reevaluate(h)
        else:
            return "not something Rollcall can undo here"
        log.info("%s removed from ignores and exceptions: %s%s", who or "someone", " ".join(u[:1] + rest[:2]), f" on {h.name}" if h else "")
        return None

    async def set_ignore(self, h: Host, item: str, scope: str, remove: bool, who: str | None = None) -> None:
        self.exc_note(f"ignore|{'' if scope == 'all' else h.key}|{item}", who, not remove)
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        lst = self.agent_settings.setdefault("global_ignore", []) if scope == "all" else hs.setdefault("ignore", [])
        if remove:
            for target in (lst, hs.get("ignore") or []) if scope == "all" else (lst,):
                while item in target:
                    target.remove(item)
        elif item not in lst:
            lst.append(item)
            if scope == "all" and item in (hs.get("ignore") or []):
                hs["ignore"].remove(item)  # now covered globally
        self._save_agent_settings()
        log.info("%s %s on %s", "Stopped ignoring" if remove else "Ignoring", item,
                 "all servers" if scope == "all" else h.name)
        targets = [x for x in self.hosts.values() if x.agent_report] if scope == "all" else [h]
        for x in targets:
            await self.reevaluate(x)

    async def set_disk(self, h: Host, disk: str, warn, crit) -> None:
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        disks = hs.setdefault("disks", {})
        key = agentlib.disk_key(disk)
        if warn is None and crit is None:
            disks.pop(key, None)
        else:
            disks[key] = {"warn": warn, "crit": crit}
        self._save_agent_settings()
        log.info("%s %s disk thresholds: %s", h.name, key, disks.get(key) or "defaults")
        await self.reevaluate(h)

    async def set_resources(self, h: Host, res: dict | None) -> None:
        """A device's own memory and CPU limits (None: back to the add-on's), or the check off."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        if res:
            hs["resources"] = res
        else:
            hs.pop("resources", None)
        self._save_agent_settings()
        log.info("%s: resource limits %s", h.name, res or "defaults")
        await self.reevaluate(h)

    def ip_change(self, h: Host) -> dict | None:
        """The device is monitored on an IPv4 address its agent no longer has (DHCP gave it another): what to offer.
        None when it's monitored by name (that follows DHCP by itself), the agent still has the address, the agent
        hasn't reported in the last hour, or someone chose to keep the current address for these addresses.
        {"current", "suggested", "ips"}: suggested is the address the agent reached Rollcall from when it is one of
        its own, otherwise its first (an agent can hold several: the choice is the person's)."""
        rec = (self.agents.agents.get(h.agent_id) if self.agents and h.agent_id else None) or {}
        try:
            if ipaddress.ip_address(h.host).version != 4:
                return None
        except ValueError:
            return None
        ips = []
        for i in rec.get("ips") or []:
            try:
                a = ipaddress.ip_address(str(i).split("/")[0])
            except ValueError:
                continue
            if a.version == 4 and not a.is_loopback and not a.is_link_local and str(a) not in ips:
                ips.append(str(a))
        if not ips or h.host in ips or time.time() - (rec.get("last_report") or 0) > 3600:
            return None
        to = rec.get("source_ip") if rec.get("source_ip") in ips else ips[0]
        keep = (self.agent_settings["hosts"].get(h.key) or {}).get("ip_keep") or {}
        if keep.get("host") == h.host and to in (keep.get("addresses") or []):
            return None
        return {"current": h.host, "suggested": to, "ips": ips}

    async def ip_change_notice(self, h: Host) -> None:
        """One notification per new address (not every report): it goes when it's accepted or kept."""
        ch, hs = self.ip_change(h), self.agent_settings["hosts"].setdefault(h.key, {})
        nid = f"ping_monitor_ip_{h.key}"
        if not ch:
            if hs.pop("ip_notified", None):
                self._save_agent_settings()
                await self.dismiss(nid)
            return
        if hs.get("ip_notified") == ch["suggested"]:
            return
        hs["ip_notified"] = ch["suggested"]
        self._save_agent_settings()
        log.info("%s: monitored on %s, but its agent now reports %s", h.name, ch["current"], ", ".join(ch["ips"]))
        if not h.no_alerts:
            await self.persist(nid, f"{h.name}: address changed?",
                               f"{h.name} is monitored on {ch['current']}, but its agent now reports "
                               f"{', '.join(ch['ips'])} (DHCP, perhaps). Open it in Rollcall to switch to "
                               f"{ch['suggested']} or keep {ch['current']}.")

    async def resolve_ip_change(self, h: Host, action: str, address: str, who: str | None) -> bool:
        """Accept: monitor the device on the agent's address (checks naming the old address move with it).
        Keep: leave it, and don't ask again for this address while the device stays on the current one."""
        ch = self.ip_change(h)
        if not ch or address not in ch["ips"]:
            return False
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        old = h.host
        if action == "keep":
            keep = hs.get("ip_keep") if (hs.get("ip_keep") or {}).get("host") == old else {"host": old, "addresses": []}
            keep["addresses"] = (keep["addresses"] + [a for a in ch["ips"] if a not in keep["addresses"]])[-16:]
            hs["ip_keep"] = keep
            self._save_agent_settings()
            log.info("%s: keeping %s (agent reports %s)%s", h.name, old, ", ".join(ch["ips"]), f", by {who}" if who else "")
        else:
            pat = re.compile(r"(?<![\d.])" + re.escape(old) + r"(?![\d])")
            if isinstance(h.checks, list):
                h.checks = [pat.sub(address, c) if isinstance(c, str) else c for c in h.checks]
            elif isinstance(h.checks, str):
                h.checks = pat.sub(address, h.checks)
            for f in ("jf_url", "px_url", "vm_url", "op_url"):
                if getattr(h, f, None):
                    setattr(h, f, pat.sub(address, getattr(h, f)))
            h.host, h.ip, h.failures = address, None, 0
            hs.pop("ip_keep", None)
            self._save_agent_settings()
            await self._rebuild_services(h)
            log.info("%s: now monitored on %s (was %s)%s", h.name, address, old, f", by {who}" if who else "")
        await self.ip_change_notice(h)
        self.publish_soon(h)
        return True

    async def ack_backup_job(self, h: Host, key: str, who: str | None, undo: bool = False, what: str = "warning") -> bool:
        """Acknowledge a backup job's warning: green until its next run, which brings it back if it warns or fails
        again. Tied to the run (when it finished), so a later warning is new. what="overdue": its not having run for
        a while, seen: no "no successful run" alert until it runs again."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        acks = hs.setdefault("backup_ack", {})
        slot = "overdue:" + key if what == "overdue" else key
        if undo:
            if not acks.pop(slot, None):
                return False
        else:
            jobs = (((h.agent_report or {}).get("checks") or {}).get("backups") or {}).get("jobs") or []
            j = next((x for x in jobs if agentlib.backup_job_key(x) == key), None)
            if not j or (what != "overdue" and str(j.get("result") or "").lower() != "warning"):
                return False
            acks[slot] = {"finished": j.get("finished") or "", "by": who or "", "at": int(time.time())}
            while len(acks) > 300:
                acks.pop(min(acks, key=lambda k: acks[k].get("at") or 0))
        if not acks:
            hs.pop("backup_ack", None)
        self._save_agent_settings()
        log.info("%s: backup job %s %s %s%s", h.name, key, "not running" if what == "overdue" else "warning",
                 "un-acknowledged" if undo else "acknowledged", f" by {who}" if who else "")
        await self.reevaluate(h)
        return True

    def unscheduled_policies(self) -> set:
        """Veeam agent policies with no schedule, from every Veeam server's agent (cached for a minute)."""
        now = time.time()
        if now - getattr(self, "_unsched_at", 0) > 60:
            self._unsched = agentlib.unscheduled_policies(h.agent_report for h in list(self.hosts.values()) if h.agent_report)
            self._unsched_at = now
        return self._unsched

    async def manual_backup_job(self, h: Host, key: str, on: bool, who: str | None) -> bool:
        """A job that's only ever run by hand: never "no successful run for N h" (failed or warning runs still alert)."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        mh = hs.setdefault("backup_manual", {})
        if on:
            jobs = (((h.agent_report or {}).get("checks") or {}).get("backups") or {}).get("jobs") or []
            j = next((x for x in jobs if agentlib.backup_job_key(x) == key), None)
            if not j:
                return False
            mh[key] = {"name": str(j.get("name") or "")[:200], "by": who or "", "at": int(time.time())}
            while len(mh) > 300:
                mh.pop(min(mh, key=lambda k: mh[k].get("at") or 0))
        elif not mh.pop(key, None):
            return False
        if not mh:
            hs.pop("backup_manual", None)
        self._save_agent_settings()
        log.info("%s: backup job %s %s%s", h.name, key, "run by hand" if on else "on a schedule again", f" (by {who})" if who else "")
        await self.reevaluate(h)
        return True

    async def forget_backup_job(self, h: Host, key: str, forget: bool) -> bool:
        """Hide a retired Veeam job until it runs again (a later result brings it back)."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        fg = hs.setdefault("backup_forgot", {})
        if forget:
            jobs = (((h.agent_report or {}).get("checks") or {}).get("backups") or {}).get("jobs") or []
            j = next((x for x in jobs if agentlib.backup_job_key(x) == key), None)
            if not j:
                return False
            fg[key] = {"name": str(j.get("name") or "")[:200], "finished": j.get("finished") or "", "at": int(time.time())}
            while len(fg) > 200:
                fg.pop(min(fg, key=lambda k: fg[k].get("at") or 0))
        elif not fg.pop(key, None):
            return False
        if not fg:
            hs.pop("backup_forgot", None)
        self._save_agent_settings()
        log.info("%s: Veeam job %s %s", h.name, key, "forgotten" if forget else "brought back")
        await self.reevaluate(h)
        return True

    async def _agent_host_ip(self, h: Host) -> str:
        """The IP column for a device checked by its agent (it isn't pinged): the address if
        it's already an IP, else a DNS lookup of it, else the first address the agent reports."""
        try:
            return str(ipaddress.ip_address(h.host))
        except ValueError:
            pass
        async with self.sem:
            ip = await resolve(h.host)
        if ip:
            return ip
        for x in (h.agent_report or {}).get("ips") or []:
            try:
                a = ipaddress.ip_address(str(x).split("/")[0])
            except ValueError:
                continue
            if a.version == 4 and not a.is_loopback and not a.is_link_local:
                return str(a)
        return ""

    async def set_nic_watch(self, h: Host, name: str, watch: bool) -> None:
        """Tick or untick a network adapter. Its link speed now is remembered, so a slower link later shows amber."""
        hs = self.agent_settings["hosts"].setdefault(h.key, {})
        nw, key = hs.setdefault("nic_watch", {}), agentlib.nic_key(name)
        if watch:
            a = next((x for x in (((h.agent_report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or []
                      if agentlib.nic_key(x["name"]) == key), None)
            nw[key] = {"name": a["name"] if a else name, "speed": (a or {}).get("speed_mbps") or 0}
        else:
            nw.pop(key, None)
            # The same card's SNMP port, if it was ticked there: one tick for both (1.133), so unticking stops both
            ports = {i for i, k in self.port_links(h).items() if k == key}
            if ports & set(h.snmp_watch):
                h.snmp_watch = sorted(set(h.snmp_watch) - ports)
                self._save_hosts()
        if not nw:
            hs.pop("nic_watch", None)
        self._save_agent_settings()
        log.info("%s: network adapter %s %s", h.name, name, "watched" if watch else "no longer watched")
        await self.reevaluate(h)

    def _nic_rates(self, h: Host, report: dict, received: float) -> None:
        """Traffic and new errors per adapter since the previous report (kept in memory only)."""
        cur = {agentlib.nic_key(a["name"]): a for a in (((report.get("checks") or {}).get("nics") or {}).get("adapters") or [])}
        prev, rates = h.nic_prev, {}
        if prev and 0 < received - prev[0] < 3600:
            secs = received - prev[0]
            for k, a in cur.items():
                b = prev[1].get(k)
                if not b:
                    continue
                r = {}
                for f in ("rx_bytes", "tx_bytes"):
                    if a.get(f) is not None and b.get(f) is not None and a[f] >= b[f]:
                        r[f.replace("bytes", "bps")] = round((a[f] - b[f]) * 8 / secs)
                new_err = sum(max(0, (a.get(f) or 0) - (b.get(f) or 0)) for f in ("rx_errors", "tx_errors") if a.get(f) is not None and b.get(f) is not None)
                r["new_errors"] = new_err
                rates[k] = r
        h.nic_prev, h.nic_rates = (received, cur), rates

    async def reevaluate(self, h: Host) -> None:
        """Apply changed settings to the latest report now, without re-alerting events."""
        if h.agent_report and h.agent_id and self.agents and h.agent_id in self.agents.agents:
            await self._apply(h, self.agents.agents[h.agent_id], h.agent_report, h.agent_seen or time.time(),
                              reeval=True)

    async def _apply(self, h: Host, agent: dict, report: dict, received: float, restoring: bool = False,
                     reeval: bool = False, failures: dict | None = None) -> None:
        if not restoring and not reeval:
            self._track_domain(h, report, received)
            self._track_gpo(h, report, received)
            self._track_priv_events(h, report, received)
        if not reeval:
            self._nic_rates(h, report, received)
        if not reeval and not restoring:
            try:
                vals = metricslib.Metrics.from_report(report, h.nic_rates)
                # With the agent service connected: CPU and memory are the average of its readings since the last
                # report (lowest and highest kept too), rather than the report's one moment
                lrec = self.live.get(h.agent_id or "")
                if lrec:
                    vals.update(agentlive.summary(lrec.get("acc")))
                    lrec["acc"] = {}
                self.metrics.record(h.key, received, vals)
            except sqlite3.Error as e:
                log.warning("%s: couldn't record its metrics: %s", h.name, e)
        settings = self._host_settings(h)
        # CPU in the last few reports (each is a moment): the Resources check wants it high in all of them.
        # Agents report every 5 minutes; a gap (a missed report) means it isn't "in a row".
        n = max(1, int(self.opts.get("agent_cpu_reports", 3)))
        try:
            settings["cpu_recent"] = self.metrics.recent(h.key, "cpu", received - n * 330, received, n)
        except sqlite3.Error:
            settings["cpu_recent"] = []
        settings["backup"] = {**self.bw_settings(h, time.time(), report), "at": received}   # when it (or its VMs) was being backed up
        settings["backup_unscheduled"] = self.unscheduled_policies()
        # Since when a restart has been pending: one asked for only by Windows' component servicing comes and goes
        # while an update (e.g. Edge's) finishes, so it only counts once it has stayed an hour (owner, 15 Dec)
        if report.get("pending_reboot"):
            h.__dict__.setdefault("reboot_since", received)
            settings["reboot_since"] = h.__dict__["reboot_since"]
        else:
            h.__dict__.pop("reboot_since", None)
        bk = (report.get("checks") or {}).get("backups")
        if isinstance(bk, dict) and any(agentlib.is_policy(j) for j in bk.get("jobs") or []):
            # A backup server's agent policies: their computers' backups, from those computers' own agents
            others = [(o.name, (((o.agent_report or {}).get("checks") or {}).get("backups") or {}).get("jobs") or [])
                      for o in self.hosts.values() if o is not h and o.agent_report]
            bk["jobs"] = agentlib.policy_computers(bk.get("jobs") or [], others)
        rw = (report.get("checks") or {}).get("rdweb")
        if isinstance(rw, dict):   # the newest web client, for its "update available" (1.139)
            rw["latest"] = self.rdweb_latest(rw)
        cpr = (report.get("checks") or {}).get("cyberpanel")
        if isinstance(cpr, dict):  # the newest CyberPanel, for its "is out" (1.141)
            cpr["latest"] = self.cp_latest(cpr)
        result = evaluate(self._without(report, self._unwatched_now(h, None if reeval or restoring else received)),
                          self.opts, now=received, settings=settings)
        h.__dict__["ss_checks"] = result.get("checks") or []   # for Self Service's list of what the user can fix (1.141)
        prev_up = (h.agent_report or {}).get("uptime_s")
        h.agent_report, h.agent_seen = report, received
        up = report.get("uptime_s")
        if (h.maint_until and not h.maint_seen_down and h.maint_started and not restoring and not reeval
                and isinstance(up, (int, float)) and isinstance(prev_up, (int, float))
                and up < prev_up and received - up > h.maint_started - 300):
            # Paused until it's back: it booted after the pause began, so it has been down and come back,
            # even if it was quick enough that no check saw it (agents count as up for 10 minutes).
            h.maint_seen_down = True
            self._save_maint()
            h.next_due = 0
            log.info("%s: restarted during maintenance (booted %s)", h.name, iso(received - up))
        if h.check_by != "ping" and h.status not in (GREEN, DEGRADED) and not restoring:
            h.next_due = 0  # it's reporting again: show it as up now, not at the next check
        notable = result["notable"]
        # Events ignored since they arrived no longer keep the Events chip amber.
        ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + settings["ignore"])
        for e in h.agent_history.get("events", []):
            if ign.has("event", e.get("id")):
                e["alert"] = False
        # Security filters added or removed since an event arrived apply to it too.
        agentlib.apply_sec_filters(h.agent_history.get("security", []), settings["sec_filters"],
                                   set(int(i) for i in self.opts.get("agent_security_alert_ids", agentlib.DEFAULT_SECURITY_ALERT_IDS)),
                                   str(self.opts.get("agent_priv_alert") or "red"))
        for fl in h.agent_history.get("failed_logons", []):
            agentlib.apply_logon_filters(fl, settings["sec_filters"], int(self.opts.get("agent_failed_logons", 20)))
        if not restoring and not reeval:
            self._history_add(h, "events", notable["events"], received)
            self._history_add(h, "security", notable["security"], received)
            self._history_add(h, "detections", notable["detections"], received)
            if notable["failed_logons"]:
                self._history_add(h, "failed_logons", [notable["failed_logons"]], received)
            drops = self.log_drop_rules()
            for kind in ("events", "security", "detections"):  # kept for history_days too, for the Logs search
                items = notable[kind]
                if drops:
                    items = [i for i in items if not any(logsearch.rule_hits(r, self._agent_row(h, kind, i)) for r in drops)]
                self.agentlog.add(h.key, kind, items, received)
            if notable["failed_logons"]:
                self.agentlog.add(h.key, "failed_logons", [notable["failed_logons"]], received)

        existing = {s.key: s for s in h.agent_checks}
        run_s = (report.get("run_ms") or 0) / 1000
        slow_limit = float(self.opts.get("agent_slow_seconds", 120))
        timings = report.get("timings") or {}
        slowest = max(timings.items(), key=lambda kv: kv[1]) if timings else None
        agent_detail = f"Agent {report.get('agent_version') or '?'} reporting"
        if run_s:
            agent_detail += f"; run took {run_s:.0f} s" + (f" (slowest: {slowest[0]} {slowest[1] / 1000:.0f} s)"
                                                         if slowest and slowest[1] >= 1000 else "")
        if report.get("errors"):
            agent_detail += f"; {len(report['errors'])} collector warning(s)"
        checks = [{"key": "agent", "label": "Agent", "confirm": False, "detail": agent_detail,
                   "level": agentlib.WARN if slow_limit and run_s > slow_limit else agentlib.OK}]
        checks += result["checks"]
        avc = self.agent_version_check(h, report)
        if avc:
            checks.append(avc)
        vc = self.vuln_check(h)
        if vc:
            checks.append(vc)
        wc = self.wordpress_check(h)
        if wc:
            checks.append(wc)
        xc = self.exchange_update_check(h)
        if xc:
            checks.append(xc)
        cc = self.compromise_check(h)
        if cc:
            checks.append(cc)
        ac = self.action1_check(h)
        if ac:
            checks.append(ac)
        scc = self.software_change_check(h)   # installs, uninstalls and WordPress updates that failed (1.144)
        if scc:
            checks.append(scc)
        bk = self.bitlocker_key_check(h)      # BitLocker recovery keys in AD (1.146)
        if bk:
            checks.append(bk)
        new_list = []
        for c in checks:
            key = f"agent_{c['key']}"
            sv = existing.pop(key, None) or Service(key=key, label=c["label"], kind="agent", port=None, url=None,
                                                     desc=f"agent: {c['label'].lower()}")
            level, detail = c["level"], c["detail"]
            # Event-type checks stay amber for 24h after something alert-worthy.
            if c["key"] == "events" and level == agentlib.OK:
                recent = self._recent(h, "events", received)
                if recent:
                    last = recent[-1]
                    level, detail = agentlib.WARN, (f"{len(recent)} alert-worthy event(s) in 24h; latest: "
                                                    f"{last.get('source')}" + (f" {last.get('id')}" if last.get("id") else ""))
            if c["key"] == "security" and level == agentlib.CRIT and self._ack_time(h, "security") >= received:
                # A failed-logon burst in this report was acknowledged: green until a later report has another.
                level, detail = agentlib.OK, "Failed logons acknowledged"
            if c["key"] == "security" and level == agentlib.OK:
                recent = self._recent(h, "security", received)
                if recent:
                    last = recent[-1]
                    acct = self._pretty_account(last.get("account"))
                    what = last.get("what") or (f"{last.get('count')} failed logons" if last.get("count") else "a security event")
                    level, detail = agentlib.WARN, (f"{len(recent)} security alert{'s' if len(recent) != 1 else ''} not acknowledged yet; "
                                                    f"latest: {what}" + (f" ({acct})" if acct else ""))
            if level == agentlib.CRIT:
                if restoring and failures is not None:
                    # Back as it was before the restart: a problem already confirmed stays red, so the
                    # next report doesn't turn it amber -> red and alert a second time.
                    sv.failures = int(failures.get(sv.key) or 1)
                elif not reeval:
                    sv.failures += 1
                elif sv.failures == 0:
                    # Re-checking after a settings change (e.g. Stop ignoring): the problem
                    # was already in the report, so don't wait for two more reports.
                    sv.failures = 2
                status = AMBER if c.get("confirm") and sv.failures < 2 else RED
                if startup_until(h, time.time()) and not restoring and sv.status != RED:
                    # Just switched on: services may still be starting, so wait before alerting.
                    # Checked again when the allowance ends (see check_startup_end). Already red
                    # (alerted before it was switched off or restarted) stays red: grey would send
                    # "no longer critical", then alert again when the allowance ends.
                    status, sv.failures = MAINT, max(sv.failures, 2)
                    detail = f"starting up: {detail}"
            else:
                sv.failures = 0
                status = self.LEVEL_STATUS[level]
            # Acknowledged (Overview or details): OK while it stays as it is or better. Worse, or cleared,
            # and the acknowledgement goes, so it alerts again (now, or when it comes back).
            ack = (self.agent_settings["hosts"].get(h.key) or {}).get("check_acks", {}).get(c["key"])
            # A check that lists what it's about (vulnerabilities; WordPress's updates and closed plugins): something
            # new since it was acknowledged and it alerts again, though it's no worse (#WordPress ack, 2 Dec). A
            # WordPress acknowledgement from before it remembered them goes too, so it's made again knowing them; so
            # does a compromise check's (owner, 13 Dec: one acknowledged then hid anything found after it).
            if ack and c.get("ids") is not None and (set(c["ids"]) - set(ack.get("ids") or []) if "ids" in ack else c["key"] in ("wordpress", "compromise")):
                ack = None
                if not restoring:
                    self.agent_settings["hosts"][h.key]["check_acks"].pop(c["key"], None)
                    self._save_agent_settings()
            sv.acked = False
            if ack:
                if status in (AMBER, RED) and (ack.get("status") == RED or status == AMBER):
                    sv.acked, status = True, GREEN
                elif not restoring:
                    self.agent_settings["hosts"][h.key]["check_acks"].pop(c["key"], None)
                    self._save_agent_settings()
            sv.label, sv.detail, sv.last_check = c["label"], detail, received
            if not restoring and not reeval:
                self.store.add(svc_key(h, sv), received, MAINT_OK if status == MAINT else status != RED, None)
            if status != sv.status:
                old, sv.status, sv.last_change = sv.status, status, received
                if not restoring:
                    log.info("%s %s: %s -> %s [%s]", h.name, sv.label, old, status, detail)
                    await self.on_agent_check_change(h, sv, old, status)
            new_list.append(sv)
        for gone in existing.values():  # e.g. a role was removed from the server
            await self.dismiss(f"ping_monitor_{svc_key(h, gone)}")
            await self.ha.delete_state(svc_entity(h, gone))
        h.agent_checks = new_list
        if not restoring and not reeval:
            await self._alert_notables(h, notable)
            await self._immich_release(h, report)
            await self._backup_alerts(h, report)
            self._track_admins(h, report, received)
        await self._recompute(h, quiet=restoring)
        if not restoring:
            self.publish_soon(h)

    async def _recompute(self, h: Host, quiet: bool = False) -> None:
        """Agent reports arrive between pings: update Up/Degraded straight away."""
        if h.status not in (GREEN, DEGRADED):
            return
        new = DEGRADED if any(s.status == RED for s in h.services + h.agent_checks) else GREEN
        if new != h.status:
            old, h.status, h.last_change = h.status, new, time.time()
            if not quiet:
                log.info("%s: %s -> %s", h.name, old, new)
                await self.on_change(h, old, new, "agent")

    async def on_agent_check_change(self, h: Host, s: Service, old: str, new: str) -> None:
        if s.acked:
            await self.dismiss(f"ping_monitor_{svc_key(h, s)}")  # acknowledged: not an alert, and not a recovery either
            return
        await self.ha.fire("ping_monitor_service_changed", {
            "name": h.name, "host": h.host, "ip": h.ip, "service": s.label, "target": s.desc,
            "old_status": old, "new_status": new, "detail": s.detail,
            "entity_id": svc_entity(h, s), "host_entity_id": h.entity_id,
        })
        if h.maint_until or h.off_schedule:
            return
        if s.key == "agent_backups":
            return  # each failed job gets its own notification (_backup_alerts)
        tag = f"ping_monitor_{svc_key(h, s)}"
        cat = self._email_cat(s)
        if new == RED:
            if s.key == "agent_agent" and h.status == RED:
                return  # the "down" alert already covers it
            await self.notify(f"🟠 {h.name}: {s.label}", s.detail or "", tag, critical=h.critical, cat=cat)
            await self.persist(tag, f"Rollcall: {h.name} {s.label}", s.detail or "")
        elif old == RED:
            await self.dismiss(tag)
            kind = s.key[len("agent_"):]
            if kind in TIME_ACK_KINDS and time.time() - self._ack_time(h, kind) < 300:
                return   # green because someone acknowledged it, not because it recovered: the acknowledgement said so (1.146)
            if self.opts["notify_recovery"]:
                word = "OK" if new == GREEN else "no longer critical"
                await self.notify(f"🟢 {h.name}: {s.label} {word}", s.detail or "", tag, cat=cat)

    @staticmethod
    def _pretty_account(value) -> str:
        v = str(value or "").strip()
        m = re.match(r"^CN=((?:[^,\\]|\\.)+)", v, re.I)
        return m.group(1).replace("\\", "") if m else v

    def _tag(self, h: Host) -> str:
        self._notice += 1
        return f"ping_monitor_{h.key}__note{self._notice}"

    async def _alert_notables(self, h: Host, notable: dict) -> None:
        if h.maint_until or h.off_schedule:
            return
        sent = 0
        if self.opts.get("agent_event_alerts", True):
            for e in [e for e in notable["events"] if e.get("alert")][:5]:
                what = f"event {e.get('id')}" if e.get("id") else "journal"
                await self.notify(f"⚠️ {h.name}: {e.get('source')} {what}",
                                  f"{e.get('level')}: {e.get('message')}", self._tag(h), level="event", cat="agents")
                sent += 1
        if self.opts.get("agent_security_alerts", True):
            for i in [i for i in notable["security"] if i.get("alert")][:8]:
                acct, by, grp = self._pretty_account(i.get("account")), i.get("by") or "?", i.get("group")
                eid = int(i.get("id") or 0)
                if eid == 4740:
                    title, msg = "🔒 account locked out", f"{acct} was locked out" + (f" (from {i['source']})" if i.get("source") else "")
                elif eid == 1102:
                    title, msg = "🗑️ Security log cleared", f"The Security log was cleared by {by}"
                elif eid in (4728, 4732, 4756):
                    title, msg = "🛡️ added to a security group", f"{acct} was added to {grp} by {by}"
                elif eid == 4720:
                    title, msg = "👤 account created", f"{acct} was created by {by}"
                elif eid == 4726:
                    title, msg = "👤 account deleted", f"{acct} was deleted by {by}"
                elif eid == 4719:
                    title, msg = "🛡️ audit policy changed", f"Audit policy changed by {by}"
                else:
                    title, msg = i.get("what") or f"event {eid}", f"{acct} ({by})"
                icon, _, text = title.partition(" ") if title[:1] in "🔒🗑🛡👤" else ("🔐", "", title)
                await self.notify(f"{icon} {h.name}: {text}", msg, self._tag(h), level="event", cat="security")
                sent += 1
        for d in notable["detections"][:5]:
            ok = d.get("action_success", True)
            await self.notify(f"🦠 {h.name}: Defender detected {d.get('threat')}",
                              f"{d.get('resource') or ''} ({'dealt with' if ok else 'NOT removed: check this server'})",
                              self._tag(h), level="event" if ok else "red", cat="security")
            sent += 1
        if sent:
            log.info("%s: sent %d agent alert(s)", h.name, sent)

    async def check_stale_agents(self, now: float) -> None:
        limit = float(self.opts.get("agent_stale_minutes", 15)) * 60
        for h in list(self.hosts.values()):
            if not h.agent_id or not h.agent_seen or not h.agent_checks:
                continue
            chip = h.agent_checks[0]
            if h.maint_until or h.off_schedule or (h.expect_off and h.status in (RED, UNKNOWN)):
                # Paused, off schedule, or off as expected: the agent not reporting is expected too. A "No report"
                # that came up just before Rollcall saw it go off goes quiet (grey) instead of staying amber on the
                # device's badge the whole time it's off (owner, 15 Dec). The next report sets it again.
                if chip.status == RED and str(chip.detail or "").startswith("No report for"):
                    chip.status, chip.last_change = UNKNOWN, now
                    chip.detail = "Not expected while it's off" if not h.maint_until else "Paused"
                    await self._recompute(h)
                    self.publish_soon(h)
                continue
            # A fresh stale period after an add-on restart or the end of a pause, so a
            # rebooted server's agent has time to run again before it's flagged.
            age = now - max(h.agent_seen, self.started, h.maint_ended or 0, h.sched_started or 0)
            if age > limit and chip.status != RED:
                old, chip.status, chip.last_change = chip.status, RED, now
                chip.detail = f"No report for {fmt_duration(now - h.agent_seen)}"
                log.info("%s: agent stopped reporting (%s)", h.name, chip.detail)
                await self.on_agent_check_change(h, chip, old, RED)
                await self._recompute(h)
                self.publish_soon(h)
            elif chip.status == RED and age <= limit:
                pass  # recovered by the next report
            elif chip.status == RED:
                chip.detail = f"No report for {fmt_duration(now - h.agent_seen)}"

    def _agent_gone(self, h: Host) -> bool:
        """Down, off schedule, unreachable, or its agent hasn't reported for agent_stale_minutes: what its last
        report says about the moment (who's signed in) no longer holds."""
        if h.status == RED or h.off_schedule or getattr(h, "unreachable", False):
            return True
        stale = max(float(self.opts.get("agent_stale_minutes", 15)), 12) * 60
        return bool(h.agent_seen) and time.time() - h.agent_seen > stale

    def _agent_summary(self, h: Host) -> dict | None:
        if not h.agent_id:
            return None
        r = h.agent_report or {}
        mem = None
        if r.get("mem_total_mb"):
            mem = round(100 * (1 - (r.get("mem_free_mb") or 0) / r["mem_total_mb"]), 1)
        rec = (self.agents.agents.get(h.agent_id) if self.agents else None) or {}
        return {"id": h.agent_id, "last_seen": h.agent_seen, "version": r.get("agent_version"),
                "service_version": (r.get("service") or {}).get("version") if isinstance(r.get("service"), dict) and (r.get("service") or {}).get("on") else None,
                "live": self.live_view(h),
                "ip_change": self.ip_change(h),
                "sent_to": rec.get("sent_to"), "source_ip": rec.get("source_ip"), "forwarded_for": rec.get("forwarded_for"),
                "roles": r.get("roles") or [], "os": r.get("os"), "os_build": r.get("os_build") or r.get("os_version_id"), "uptime_s": r.get("uptime_s"),
                # Before the first report, the OS comes from the enrolment request.
                "os_family": r.get("os_family") or ((self.agents.agents.get(h.agent_id) if self.agents else None) or {}).get("os_family") or "windows",
                "load": r.get("load"),
                "cpu_pct": r.get("cpu_pct"), "mem_used_pct": mem, "pending_reboot": r.get("pending_reboot"),
                "hw_vendor": agentlib.clean_hw(r.get("hw_vendor"))[:80], "hw_model": agentlib.clean_hw(r.get("hw_model"))[:80],
                "serial": agentlib.clean_hw(r.get("serial"))[:60], "hw_board": r.get("hw_board") is True,
                # who is signed in: active sessions first, one entry per person (None: an agent too old to say).
                # Nobody while it's off or its agent has stopped reporting: the last report's users aren't there now.
                "users": None if "sessions" not in r else [] if self._agent_gone(h) else list(dict.fromkeys(
                    x["user"] for x in sorted(r["sessions"], key=lambda x: (x["state"] != "active", x["session"] != "console")))),
                "users_active": None if "sessions" not in r else 0 if self._agent_gone(h) else len({x["user"] for x in r["sessions"] if x["state"] == "active"}),
                # None: an agent too old to say; "": physical; else what it runs on
                "virtual": None if "virtual" not in r else str(r.get("virtual") or "")[:40]}

    def vm_hosts(self) -> dict[str, str]:
        """VM name (lower case, short) -> the Hyper-V host it's on, from the hosts' agent reports."""
        out: dict[str, str] = {}
        for h in list(self.hosts.values()):
            for vm in ((h.agent_report or {}).get("checks") or {}).get("hyperv") or []:
                n = str(vm.get("name") or "").strip().lower().split(".")[0]
                if n:
                    out.setdefault(n, h.name)
        return out

    @staticmethod
    def _addr_entities(h: Host) -> list[tuple[str, str, dict]]:
        """An SNMP device's internet-facing addresses (public or carrier-grade NAT), one sensor per interface and IP
        version, e.g. sensor.ping_monitor_fw01_ipv6_port2 = the firewall's IPv6 address on that line (1.138.0-test.3,
        owner 20 Dec), so an automation can keep a DNS record up to date. Rollcall doesn't change DNS itself."""
        out = []
        by: dict = {}
        for a in (getattr(h, "snmp_data", None) or {}).get("addresses") or []:
            if a.get("kind") in ("public", "carrier NAT"):
                by.setdefault((a["name"], a["version"]), []).append(a)
        for (name, ver), lst in sorted(by.items()):
            # the address it keeps: set by hand or from the line's own prefix (SLAAC) before a random/temporary one
            best = sorted(lst, key=lambda a: (a.get("origin") == "random", a.get("kind") != "public", a["address"]))[0]
            out.append((f"sensor.ping_monitor_{h.key}_ipv{ver}_{slugify(name)}", best["address"],
                        {"friendly_name": f"{h.name} {name} IPv{ver}", "icon": "mdi:ip-network",
                         "interface": name, "prefix": best.get("prefix"), "origin": best.get("origin") or None,
                         "kind": best["kind"], "addresses": [x["address"] for x in lst]}))
        return out

    def _metrics(self, h: Host) -> list[tuple[str, str, dict]]:
        r = h.agent_report
        out = Monitor._addr_entities(h)
        if not r:
            return out
        base = f"sensor.ping_monitor_{h.key}"
        common = {"unit_of_measurement": "%", "state_class": "measurement"}
        if r.get("cpu_pct") is not None:
            out.append((f"{base}_cpu", str(r["cpu_pct"]), {**common, "friendly_name": f"{h.name} CPU", "icon": "mdi:cpu-64-bit"}))
        if r.get("mem_total_mb"):
            used = round(100 * (1 - (r.get("mem_free_mb") or 0) / r["mem_total_mb"]), 1)
            out.append((f"{base}_memory", str(used), {**common, "friendly_name": f"{h.name} memory used", "icon": "mdi:memory"}))
        for d in r.get("disks") or []:
            try:
                size, free = float(d.get("size_gb") or 0), float(d.get("free_gb") or 0)
            except (TypeError, ValueError):
                continue
            if size <= 0 or (size < 0.5 and r.get("agent_kind") != "sh"):  # small ones only from routers (their flash)
                continue
            name = str(d.get("name") or "disk")
            letter = "root" if name == "/" else slugify(name)
            out.append((f"{base}_disk_{letter}_free", str(round(100 * free / size, 1)),
                        {**common, "friendly_name": f"{h.name} {d.get('name')} free", "icon": "mdi:harddisk",
                         "free_gb": free, "size_gb": size}))
        return out

    def _metric_entities(self, h: Host) -> list[str]:
        return [eid for eid, _v, _a in self._metrics(h)]

    def details(self, h: Host, include_security: bool) -> dict:
        r = dict(self._without(h.agent_report or {}, self._unwatched_now(h)))   # services no longer watched: gone already
        lab = lambda t: self.backup_label(h, t)  # noqa: E731
        for k in ("dfsr", "sysvol"):  # partner connections interrupted and restored: one muted line each
            dv = (r.get("checks") or {}).get(k)
            if isinstance(dv, dict) and dv.get("events"):
                r["checks"] = {**r["checks"], k: {**dv, "rows": agentlib.dfsr_rows(dv["events"], lab)}}
        bk = (r.get("checks") or {}).get("backups")
        if bk:  # each job's state as the check sees it, for the Backups tab
            now, forgot = time.time(), self._host_settings(h).get("backup_forgot") or {}
            r["checks"] = {**r["checks"], "backups": {**bk, "jobs": [
                {**j, "_level": lv, "_why": why} for j in agentlib.backup_jobs_view(bk.get("jobs") or [], forgot, self._host_settings(h).get("backup_ack"), self._host_settings(h).get("backup_manual"), self.unscheduled_policies())
                for lv, why in [agentlib.backup_job_state(j, now)]]}}
        sq = (r.get("checks") or {}).get("sql")
        if sq and sq.get("instances"):  # each database's state as the check sees it, for the Roles tab
            ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(self._host_settings(h).get("ignore") or []))
            now, hrs = time.time(), float(self.opts.get("agent_sql_backup_hours", 36))
            r["checks"] = {**r["checks"], "sql": {**sq, "instances": [
                {**i, "databases": [{**d, "_level": lv, "_state": st, "_why": why} for d in i.get("databases") or []
                                    for lv, st, why in [agentlib.sql_db_state(i, d, now, hrs, ign)]]} for i in sq["instances"]]}}
        tk = (r.get("checks") or {}).get("tasks")
        if tk and tk.get("tasks"):  # each task's state as the check sees it, for the Services tab
            ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(self._host_settings(h).get("ignore") or []))
            now = time.time()
            r["checks"] = {**r["checks"], "tasks": {**tk, "tasks": [{**t, "_state": st, "_why": why} for t in tk["tasks"]
                                                                    for st, why in [agentlib.task_state(t, now, ign, agentlib.boot_time(r, now))]]}}
        bk = (r.get("checks") or {}).get("backups")
        if bk and bk.get("jobs"):  # a well-known reason a Veeam run warned or failed, explained (hints.py)
            def _hinted(j):
                iss = j.get("issue")
                if not isinstance(iss, dict):
                    return j
                objs = [{**o, **({"_hint": hk[0]} if (hk := hintlib.known("backups", " ".join([str(o.get("reason") or "")] + [str(d) for d in o.get("details") or []]), 1)) else {})}
                        for o in iss.get("objects") or [] if isinstance(o, dict)]
                if not any("_hint" in o for o in objs):
                    hk = hintlib.known("backups", " ".join(str(x.get("text") or "") for x in iss.get("log") or [] if isinstance(x, dict)), 1)
                    return {**j, "issue": {**iss, "objects": objs, **({"_hint": hk[0]} if hk else {})}}
                return {**j, "issue": {**iss, "objects": objs}}
            r["checks"] = {**r["checks"], "backups": {**bk, "jobs": [_hinted(j) for j in bk["jobs"]]}}
        cs = (r.get("checks") or {}).get("certs")
        if cs and cs.get("certs"):  # each certificate's state as the check sees it, for the Security tab
            ign = agentlib.Ignore(list(self.opts.get("agent_ignore") or []) + list(self._host_settings(h).get("ignore") or []))
            res = agentlib.cert_store_state(cs["certs"], time.time(), int(self.opts.get("cert_warn_days", 30)),
                                            int(self.opts.get("cert_crit_days", 7)), ign)
            states = res[2]["states"] if res else {}
            r["checks"] = {**r["checks"], "certs": {**cs, "certs": [{**c, "_state": (states.get(c["thumbprint"]) or ["", ""])[0]}
                                                                    for c in cs["certs"]]}}
        secrets_out = None
        ag = self.agents.agents.get(h.agent_id) or {}
        if include_security and ag.get("agent_kind") != "sh":  # the OpenWrt agent doesn't scan files
            hsc = (self.agent_settings["hosts"].get(h.key) or {}).get("secret_scan") or {}
            secrets_out = {"status": r.get("secrets"), "findings": self.secret_findings(h.agent_id).get("findings") or [],
                           "rules": agentlib.SECRET_RULES, "config": {"mode": hsc.get("mode") or "default", "paths": hsc.get("paths") or [],
                                                                      "hours": hsc.get("hours") or 24},
                           "on": self.secret_scan_config({**ag, "host_key": h.key})["on"],
                           "default": str(self.opts.get("agent_secret_scan", "off")), "linux": ag.get("os_family") == "linux",
                           "settings_folders": [e[7:] for e in agentlib.folder_entries(self.opts.get("secret_ignore_folders"))]}
        if not include_security:
            r.pop("security", None)
            r.pop("sessions", None)
            r.pop("secrets", None)
        hist = {k: [{**{kk: vv for kk, vv in i.items() if kk != "_rx"}, "received": i.get("_rx")} for i in v[-100:]]
                for k, v in h.agent_history.items() if include_security or k in ("events", "detections")}
        if self.log_rules():  # hide rules (Search logs): off the Events tab too, counted
            hidden = 0
            for k in ("events", "detections"):
                keep = [i for i in hist.get(k) or [] if not self.log_hidden(self._agent_row(h, k, i))]
                hidden += len(hist.get(k) or []) - len(keep)
                hist[k] = keep
            if hidden:
                hist["hidden_by_rules"] = hidden
        hs = self.agent_settings["hosts"].get(h.key) or {}
        settings = {"ignore": hs.get("ignore") or [], "global_ignore": self.agent_settings.get("global_ignore") or [],
                    "ack": hs.get("ack") or {},
                    # What keeps Events and Security amber, counted here rather than from the 100 newest entries the
                    # page gets (owner, 11 Dec: a busy event log had pushed the alert-worthy one out of those, so
                    # the Events tile had no Acknowledge)
                    "unacked": {k: len(self._recent(h, k, time.time())) for k in ("events", "security") if include_security or k == "events"},
                    "sec_filters": (hs.get("sec_filters") or []) if include_security else [],
                    "global_sec_filters": (self.agent_settings.get("global_sec_filters") or []) if include_security else [],
                    "config_ignore": list(self.opts.get("agent_ignore") or []), "disks": hs.get("disks") or {},
                    "nic_watch": self.nic_watch_merged(h), "nic_rates": h.nic_rates,
                    "port_links": {str(i): k for i, k in self.port_links(h).items()},  # SNMP port -> adapter (1.133)
                    "backup_forgot": hs.get("backup_forgot") or {},
                    "defaults": {"warn": self.opts.get("agent_disk_warn", 15), "crit": self.opts.get("agent_disk_crit", 5)},
                    "resources": hs.get("resources") or {}, "res_limits": agentlib.resource_limits(self.opts, {"resources": hs.get("resources") or {}})}
        if (self.agents.agents.get(h.agent_id) or {}).get("os_family") != "linux":
            settings["sfc"] = self._host_settings(h)["sfc"]  # the System files section: its schedule, this device's choice, Run now
            settings["sfc"] = {**settings["sfc"], "group": self.sfc_group(h), "spread": int(self.opts.get("agent_sfc_spread", 120) or 0)}
        if (self.agents.agents.get(h.agent_id) or {}).get("agent_kind") != "sh" or agent_os_key(self.agents.agents.get(h.agent_id) or {}) == "macos":
            settings["service"] = {**self.service_config({**(self.agents.agents.get(h.agent_id) or {}), "host_key": h.key}),
                                   "mode": (hs.get("service") or {}).get("mode") or "default",
                                   "default": str(self.opts.get("agent_service", "off")), "live": self.live_view(h),
                                   "relay_for": sorted(x.name for x in self.hosts.values() if x.relay == h.key),
                                   "relay_syslog": self._relay_syslog_view(h.key)}
        if include_security and hs.get("domain_seen") is not None:
            dseen = hs["domain_seen"]
            dm = (r.get("checks") or {}).get("domain")
            if dm:
                r["checks"] = {**r["checks"], "domain": {**dm, "groups": [
                    {**g, "members": [{**a, "_since": (dseen.get(agentlib.domain_key(g["name"], a["name"])) or {}).get("since")} for a in g["members"]]}
                    for g in dm.get("groups") or []]}}
            settings["domain_changes"] = self._domain_changes_covered(hs.get("domain_changes") or [])
        if include_security:
            settings["priv_events"] = hs.get("priv_events") or []   # privileged group additions from the security log (1.144)
        if include_security and (r.get("checks") or {}).get("gpo_changes") is not None:
            settings["gpo_changes"] = hs.get("gpo_changes") or []   # Group Policy changes, 30 days (1.144)
        elif not include_security and (r.get("checks") or {}).get("domain"):
            r["checks"] = {**r["checks"], "domain": {"hidden": True}}  # account names are for admins and editors
        if include_security and hs.get("admins_seen") is not None:
            seen = hs["admins_seen"]
            sec = r.get("security") or {}
            if sec.get("admins") is not None:
                r["security"] = {**sec, "admins": [{**a, "_since": (seen.get(agentlib.admin_key(a)) or {}).get("since")}
                                                   for a in sec["admins"]]}
            settings["admin_changes"] = hs.get("admins_changes") or []
        sw = self.software(h.agent_id)
        if sw:
            newer, vul = self.software_newer(h.agent_id), self.vulns_by_app(h) if include_security else {}
            allow = {str(x).casefold() for x in self.opts.get("app_update_allow") or appupdate.DEFAULT_ALLOW} if self.opts.get("app_updates") and self.opts.get("agent_actions") else set()
            sw = {**sw, "apps": [{**a, **({"newer": newer[i]["version"]} if i in newer else {}), **({"vulns": vul[i]} if i in vul else {}),
                                  **({"pkg": newer[i]["id"]} if i in newer and str(newer[i].get("id") or "").casefold() in allow
                                     and not appupdate.newer_copy(sw.get("apps") or [], i, newer[i]["version"]) else {}),
                                  **({"other_copy": appupdate.newer_copy(sw.get("apps") or [], i, newer[i]["version"])} if i in newer else {})}
                                 for i, a in enumerate(sw.get("apps") or [])],
                  "updates_from": "package manager" if (self.agents.agents.get(h.agent_id) or {}).get("os_family") == "linux"
                  else ("winget" if self.winget else None), "winget": self.winget_info}
        return {"key": h.key, "name": h.name, "agent": self._agent_summary(h), "report": r, "history": hist,
                "immich_key": self.immich_key_view(h),   # the device's Immich section (1.141): whether set, never the key
                "app_actions": self.app_actions_view(h),   # installs and uninstalls asked for (owner, 25 Dec: "Sent" was forgotten)
                "settings": settings, "software": {k: sw.get(k) for k in ("updated", "apps", "first", "updates_from", "winget")} | {"changes": (sw.get("changes") or [])[-100:]} if sw else None,
                "vulns": self.vulns_view(h) if include_security else None,
                "fixes": [{**f, **({"tested": self.agent_settings.get("fixes_tested", {})[f["key"]]}
                                    if f["key"] in self.agent_settings.get("fixes_tested", {}) else {}),
                           **({"sent": sent[f["key"]]} if f["key"] in sent else {})}
                          for sent in [self.fix_sent(h.key, h.agent_seen) if include_security else {}]
                          for f in agentlib.fix_findings(h.agent_report or {})] if include_security else None,   # 1.135
                "fixes_on": self.fixes_turned_on(h.key) if include_security else None,
                "browser_latest": self.browser_latest(),
                "compromise": self.compromise_view(h) if include_security else None,
                "wordpress": self.wordpress_view(h),
                "hardware": self.hardware(h.agent_id).get("hw"),
                "mgmt": self.mgmt_view(h),
                "action1": self.a1_matches().get(h.key),
                "action1_auto": self.a1_automations(h),
                "backup": self.backup_view(h),
                "pauses": self.pauses_for(h.key)[:10],
                "self_service": self.self_service_view(h),
                # Every service it has, and which are watched: for everyone (Settings), here, or picked automatically
                "service_list": {"list": (self.service_list(h.agent_id).get("list") or []),
                                 "here": list((self.agent_settings["hosts"].get(h.key) or {}).get("watch") or []),
                                 "everywhere": [str(x) for x in self.opts.get("agent_watch_services") or []]}
                if self.service_list(h.agent_id) else None,
                "received": h.agent_seen, "security_visible": include_security, "secrets": secrets_out,
                "live_figures": agentlive.figures(self.live.get(h.agent_id or ""), time.time()) if h.agent_id else None,
                "checks": [{"key": s.key.removeprefix("agent_"), "label": s.label, "status": s.status,
                            "detail": s.detail if include_security or s.key not in SECURITY_KEYS else SECURITY_HIDDEN,
                            **({"hint": hk} if s.status in (RED, AMBER) and s.key not in SECURITY_KEYS
                               and (hk := hintlib.known(s.key.removeprefix("agent_"), s.detail or "")) else {}),
                            **({"acked": True} if s.acked else {})}
                           for s in h.agent_checks]}

    # -- reporting --------------------------------------------------------
    DAY_CACHE_SECONDS = 30

    def _day(self, key: str) -> tuple[float | None, list[str]]:
        """24-hour uptime and history strip for a host or check, worked out in one pass and kept for
        DAY_CACHE_SECONDS: the dashboard and Home Assistant ask for them for everything, often."""
        now = time.time()
        first = self.history_start(now)
        hit = self._day_cache.get(key)
        if hit and now - hit[0] < self.DAY_CACHE_SECONDS and hit[1] == first:
            return hit[2]
        res = day_summary(self.store.rows(key, now - DAY), first, now, DAY / BUCKETS, BUCKETS, self.max_gap)
        self._day_cache[key] = (now, first, res)
        return res

    def uptime_24h(self, key: str) -> float | None:
        return self._day(key)[0]

    @staticmethod
    def history_start(now: float | None = None) -> int:
        """Where the uptime strip starts. Segments are whole half hours on the clock (16:00-16:30 ...);
        the last one is the current half hour, up to now."""
        size = int(DAY / BUCKETS)
        return int((now or time.time()) // size * size - (BUCKETS - 1) * size)

    def history(self, key: str) -> list[str]:
        return self._day(key)[1]

    async def publish(self, h: Host) -> None:
        sends = [self.ha.set_state(
            h.entity_id,
            h.status,
            {
                "friendly_name": h.name,
                "icon": ICONS[h.status],
                "host": h.host,
                "ip": h.ip,
                "ip_range": self.ip_ranges().name_of(h.ip),
                "uptime_24h": self.uptime_24h(h.key),
                "latency_ms": h.latency,
                "consecutive_failures": h.failures,
                "last_check": iso(h.last_check),
                "last_change": iso(h.last_change),
                "maintenance_until": iso(h.maint_until),
                "off_schedule": h.off_schedule,
                "schedule": "whenever it's on" if h.expect_off else describe_schedule(h.schedule),
                "alerts": not h.no_alerts,
                "critical": h.critical, "voice_announce": h.voice,
                "upstream_device": self.hosts[h.parent].name if h.parent in self.hosts else None,
                "unreachable": h.unreachable,
                "services": {s.label: s.status for s in h.services + h.agent_checks},
            },
        )]
        for s in h.services + h.agent_checks:
            sends.append(self.ha.set_state(
                svc_entity(h, s),
                s.status,
                {
                    "friendly_name": f"{h.name} {s.label}",
                    "icon": SVC_ICONS.get(s.status, SVC_ICONS[UNKNOWN]),
                    "host": h.host,
                    "target": s.desc,
                    "detail": s.detail,
                    "uptime_24h": self.uptime_24h(svc_key(h, s)),
                    "latency_ms": s.latency,
                    "last_check": iso(s.last_check),
                    "last_change": iso(s.last_change),
                },
            ))
        sends += [self.ha.set_state(eid, value, attrs) for eid, value, attrs in self._metrics(h)]
        await asyncio.gather(*sends)

    def publish_soon(self, h: Host) -> None:
        """Send a host's sensors to Home Assistant in the background, so a dashboard action or an
        agent report doesn't wait for it (Home Assistant can be slow, e.g. while the host is busy)."""
        self._pub_pending.add(h.key)
        if not self._pub_task or self._pub_task.done():
            self._pub_task = asyncio.create_task(self._publish_pending())

    async def _publish_pending(self) -> None:
        await asyncio.sleep(0.5)  # several changes in a row: each host is sent once
        while self._pub_pending:
            h = self.hosts.get(self._pub_pending.pop())
            if h and not h.removed:
                try:
                    await self.publish(h)
                except Exception:  # noqa: BLE001
                    log.exception("Couldn't update %s in Home Assistant", h.name)

    async def _publish_all(self) -> None:
        for h in list(self.hosts.values()):
            if h.status != UNKNOWN and not h.removed:
                await self.publish(h)

    def ip_ranges(self) -> "iprange.Ranges":
        """The named IP ranges (Settings, Display), worked out again only when they change."""
        raw = tuple(self.opts.get("ip_ranges") or [])
        if getattr(self, "_ranges", (None, None))[0] != raw:
            self._ranges = (raw, iprange.Ranges(raw))
        return self._ranges[1]

    def snapshot(self) -> dict:
        hosts = []
        vmh = self.vm_hosts()
        ranges = self.ip_ranges()
        pairs = self.mgmt_pairs()
        mgmt_of = {v: k for k, v in pairs.items()}
        for h in list(self.hosts.values()):
            short = h.name.strip().lower().split(".")[0]
            on = vmh.get(short) or vmh.get(str(h.host).lower().split(".")[0])
            hosts.append({
                "key": h.key, "name": h.name, "host": h.host, "ip": h.ip,
                "vm_host": on if on and on != h.name else None,
                # Paired with its iDRAC or iLO: the server says what its controller says; the controller says whose it is
                "mgmt": ({"key": pairs[h.key], "name": self.hosts[pairs[h.key]].name, "status": self.hosts[pairs[h.key]].status,
                          **{k: v for k, v in (self.mgmt_info(self.hosts[pairs[h.key]]) or {"kind": "Controller", "power": ""}).items() if k in ("kind", "power")}}
                         if h.key in pairs else None),
                "mgmt_set": h.mgmt,
                "mecm_hold": h.mecm_hold or None,
                "mgmt_of": ({"key": mgmt_of[h.key], "name": self.hosts[mgmt_of[h.key]].name, "kind": (self.mgmt_info(h) or {}).get("kind") or "Controller"}
                            if h.key in mgmt_of else None),
                "status": h.status, "failures": h.failures, "latency_ms": h.latency,
                "uptime_24h": self.uptime_24h(h.key), "history": self.history(h.key), "history_start": self.history_start(),
                "last_check": h.last_check, "last_change": h.last_change,
                "next_check": h.next_due, "checking": h.checking,
                # Check now pressed and its check not done yet (1.120): the button keeps saying Checking
                "check_queued": bool(getattr(h, "check_asked", 0) > (h.last_check or 0) and time.time() - getattr(h, "check_asked", 0) < 120),
                "entity_id": h.entity_id,
                "maint_until": h.maint_until, "maint_seen_down": h.maint_seen_down,
                "maint_hold": h.maint_hold, "maint_open": h.maint_open, "maint_by": h.maint_by, "maint_reason": h.maint_reason,
                "schedule": h.schedule, "schedule_text": describe_schedule(h.schedule) if h.schedule else
                ("Checked whenever it's on" if h.expect_off else None),
                "expect_off": h.expect_off, "startup_grace": h.startup_grace, "no_alerts": h.no_alerts, "weak_tls_ok": h.weak_tls_ok, "critical": h.critical, "voice": h.voice,
                "any_addr": h.any_addr, "via_addr": h.via_addr, "ignore_one": h.ignore_one, "blips": self.blip_view(h), "rdp": self.rdp_target(h), "no_rdp": h.no_rdp, "web_ports": h.web_ports,
                "boot": self.boot_view(h),
                "off_schedule": h.off_schedule, "reachable": h.reachable, "schedule_next": schedule_state(h.schedule, time.time())[2],
                "wakeable": bool(self.wake_macs(h)) and not self.is_vm(h),   # a MAC Rollcall can wake it with (Tools, 1.131)
                "last_wake": (self.agent_settings["hosts"].get(h.key) or {}).get("last_wake"),   # who, when, sent from (1.134)
                # Its log names known-bad addresses: the box on its page, and how many got through not yet acknowledged
                "known_bad": ({"got_through": sum(1 for x in self.fwbad.fws[h.key].get("found", {}).values() if not x.get("acked"))}
                              if h.key in self.fwbad.fws else None),
                "starting_up": bool(h.schedule and not h.off_schedule and h.status == MAINT and not h.maint_until)
                or bool(startup_until(h, time.time()) and h.status in (GREEN, DEGRADED)),
                "starting_until": startup_until(h, time.time()),
                "checks": h.checks,
                "snmp": any(s.kind == "snmp" for s in h.services), "snmp_community_set": bool(h.snmp_community),
                "ha_device": h.ha_device, "ha_device_name": h.ha_device_name, "ha_more": h.ha_more, "fw_region": h.fw_region,
                "ilo": any(s.kind == "ilo" for s in h.services), "ilo_user": h.ilo_user, "ilo_pass_set": bool(h.ilo_pass),
                "jellyfin_url": h.jf_url, "jellyfin_key_set": bool(h.jf_key), "jellyfin": h.jf_data,
                "media": {a: {"url": h.ma_url.get(a, ""), "key_set": bool(h.ma_key.get(a)), "data": h.ma_data.get(a),
                              **({"via": "agent"} if a in h.ma_via else {})}
                          for a in malib.APPS if any(s.kind == "media" and s.desc.endswith(" " + a) for s in h.services) or h.ma_key.get(a)},
                "notes": h.notes, "notes_by": h.notes_by, "notes_at": h.notes_at,
                "opnsense_url": h.op_url, "opnsense_key_set": bool(h.op_key), "opnsense": h.op_data,
                "vmware_url": h.vm_url, "vmware_user": h.vm_user, "vmware_pass_set": bool(h.vm_pass),
                "vmware": h.vm_data, "vmware_items": h.vm_items, "vmware_ignore": h.vm_ignore,
                "plex_url": h.px_url, "plex_token_set": bool(h.px_key), "plex": h.px_data,
                "unifi_url": h.un_url, "unifi_site": h.un_site, "unifi_key_set": bool(h.un_key), "unifi_user": h.un_user,
                "unifi_pass_set": bool(h.un_pass), "unifi_base": self.unifi_base(h) if any(s.kind == "unifi" for s in h.services) else "",
                "unifi": ({**h.un_data, "history": h.un_hist[-150:], "unknown": self.unifi_unknown(h)[:300]} if h.un_data else None),
                "wifi": self.wifi_of(h),
                "firetv": h.ft_data,
                "starlink_source": h.sl_source, "starlink_addr": h.sl_addr, "starlink_cookie_set": bool(h.sl_cookie),
                "starlink_dish": h.sl_dish, "starlink_dish_name": h.sl_dish_name, "starlink": h.sl_data,
                "snmp_version": h.snmp_version, "icon": h.icon, "model": h.model, "subtitle": h.subtitle, "group": h.group, "check_by": h.check_by, "ha_quiet_hours": h.ha_quiet_hours, "ha_seen": h.ha_seen, "via_agent": h.via_agent, "backup_note": h.backup_note, "live_hold": h.live_hold, "relay": h.relay,
                "relay_name": (self.hosts[h.relay].name if h.relay in self.hosts else h.relay) if h.relay else "",
                "ip_range": ranges.name_of(h.ip), "parent": h.parent if h.parent in self.hosts else "", "unreachable": h.unreachable,
                "upstream_down": self.hosts[h.upstream_down].name if h.upstream_down in self.hosts else None,
                "alert_held": bool(h.alert_held),
                "snmp_v3": {"user": h.snmp_v3.get("user", ""), "auth": h.snmp_v3.get("auth"), "priv": h.snmp_v3.get("priv"),
                            "auth_set": bool(h.snmp_v3.get("auth_pass")), "priv_set": bool(h.snmp_v3.get("priv_pass"))}
                if h.snmp_version == "3" else None,
                "syslog": any(s.kind == "syslog" for s in h.services), "syslog_alert": h.syslog_alert,
                "syslog_keywords": h.syslog_keywords, "syslog_ignore": h.syslog_ignore,
                "services": [{
                    "key": s.key, "label": s.label, "target": s.desc, "status": s.status, "kind": s.kind,
                    "latency_ms": s.latency, "detail": s.detail,
                    "uptime_24h": self.uptime_24h(svc_key(h, s)),
                    "last_check": s.last_check, "last_change": s.last_change,
                    "agent": s.kind == "agent", **({"acked": True} if s.acked else {}),
                    **({"hint": hk} if s.status in (RED, AMBER) and (hk := hintlib.known(s.key.removeprefix("agent_"), s.detail or "")) else {}),
                    **({"ackable": any(i["what"] != "SNMP" and not i.get("acked") and not i.get("ignored") for i in h.snmp_items)} if s.kind == "snmp" else
                       {"ackable": any(i["what"] != "iLO" and not i.get("acked") and not i.get("ignored") for i in h.ilo_items)} if s.kind == "ilo" else {}),
                } for s in h.services + h.agent_checks],
                "acks": self.acks_summary(h),
                "agent": self._agent_summary(h),
                **({"same_as": {"key": o.key, "name": o.name}} if (o := self.same_computer(h)) else {}),
            })
        self.syslog_sweep()
        return {"now": time.time(), "interval": self.interval,
                "relays": self.relays(),
                "priv_alert": str(self.opts.get("agent_priv_alert") or "red"),
                "agent_stale_minutes": int(self.opts.get("agent_stale_minutes", 15)), "laps_overdue_days": int(self.opts.get("agent_laps_overdue_days", 3)), "krbtgt_days": int(self.opts.get("agent_krbtgt_days", 180)), "sso_key_days": int(self.opts.get("agent_sso_key_days", 30)), "machine_key_days": int(self.opts.get("agent_machine_key_days", 180)), "bitlocker_require": str(self.opts.get("agent_bitlocker_require", "workstations")), "cert_warn_days": int(self.opts.get("cert_warn_days", 30)), "cert_crit_days": int(self.opts.get("cert_crit_days", 7)), "sql_backup_hours": int(self.opts.get("agent_sql_backup_hours", 36)), "exchange_queue_warn": int(self.opts.get("agent_exchange_queue_warn", 250)), "time_warn": int(self.opts.get("agent_time_warn_seconds", 60)), "time_crit": int(self.opts.get("agent_time_crit_seconds", 240)), "mem_warn": int(self.opts.get("agent_memory_warn", 90)), "mem_crit": int(self.opts.get("agent_memory_crit", 95)), "cpu_warn": int(self.opts.get("agent_cpu_warn", 90)), "name_line": str(self.opts.get("name_line", "auto")),
                "syslog_port": self.syslog_port, "syslog_unknown": [{k: v for k, v in u.items() if k != "held"} for u in sorted(self.syslog_unknown.values(), key=lambda u: -u["last"])[:20]],
                "retry_interval": self.retry_interval,
                "maintenance_minutes": int(self.opts["maintenance_minutes"]),
                "ping_mode": PING_MODE, "db_health": {**self.dbh.summary(DB_PATH), "io": self.io.summary()}, "claude_hints": self.claude_on(),
                "ai_name": hintlib.PROVIDERS[self.ai_settings()[0]]["name"],
                "hosts": hosts}


# --------------------------------------------------------------------------
# Access control
# --------------------------------------------------------------------------
UI_PREFS = uilib.UiPrefs(UI_PREFS_PATH)


class Access:
    """Decides who may change things (add/edit/delete/pause/reset).

    Home Assistant's ingress proxy tells us who is viewing (X-Remote-User-*
    headers) but not whether they're an admin, so the admin list is read from
    HA's user list and cached. Names in the `editors` option can always make
    changes. If the user list can't be read, nobody else can until it can be
    (before 1.92.1 everyone could when no editors were set: the panel is open to
    every Home Assistant user, so that let anyone approve agents and change
    settings). `editors` is set in the add-on's Configuration tab, outside
    Rollcall, so this can't lock an admin out for good.
    """
    REFRESH = 300

    def __init__(self, opts: dict, ha: HomeAssistant):
        self.enabled = bool(opts.get("admin_only_changes", True))
        self.editors = {str(e).strip().lower() for e in (opts.get("editors") or []) if str(e).strip()}
        self.ha = ha
        self.admins: set[str] | None = None
        self.loaded_at = 0.0
        self.lock = asyncio.Lock()
        self.warned = False

    async def _refresh(self, force: bool = False) -> None:
        async with self.lock:
            if not force and time.time() - self.loaded_at < self.REFRESH:
                return
            self.loaded_at = time.time()
            users = await self.ha.list_users()
            if users is None:
                if self.admins is None and not self.warned:
                    self.warned = True
                    log.warning("Couldn't read the Home Assistant user list, so admins can't be "
                                "identified. %s", "Only names in 'editors' can make changes until it can be read."
                                if self.editors else "Nobody can make changes until it can be read; to make "
                                "changes meanwhile, add your Home Assistant username to the 'editors' option "
                                "in the add-on's Configuration tab.")
                return
            self.admins = {u["id"] for u in users if u.get("id") and (
                u.get("is_admin") or u.get("is_owner") or "system-admin" in (u.get("group_ids") or []))}
            log.debug("Loaded %d HA admin user(s)", len(self.admins))

    def update(self, opts: dict) -> None:
        """New admin_only_changes / editors settings, used from the next request."""
        self.enabled = bool(opts.get("admin_only_changes", True))
        self.editors = {str(e).strip().lower() for e in (opts.get("editors") or []) if str(e).strip()}
        self.warned = False

    async def is_admin(self, req) -> bool:
        """A real Home Assistant admin (not just someone in `editors`): only they may change who can edit."""
        if not SUPERVISOR_TOKEN:
            return True  # running outside Home Assistant (development)
        uid = req.headers.get("X-Remote-User-Id", "")
        if not uid:
            return False
        await self._refresh()
        if self.admins is not None and uid not in self.admins and time.time() - self.loaded_at > 30:
            await self._refresh(force=True)
        return self.admins is not None and uid in self.admins

    async def who(self, req) -> dict:
        uid = req.headers.get("X-Remote-User-Id", "")
        name = req.headers.get("X-Remote-User-Name", "")
        display = req.headers.get("X-Remote-User-Display-Name", "") or name
        return {"id": uid, "name": name, "display": display, "can_edit": await self._can_edit(uid, name, display)}

    async def _can_edit(self, uid: str, name: str, display: str) -> bool:
        if not self.enabled:
            return True
        if not SUPERVISOR_TOKEN:
            return True  # running outside Home Assistant (development)
        if not uid:
            return False  # not via HA ingress
        # The username only (1.132, security review F-03): a display name can be the same as an editor's
        if name and name.lower() in self.editors:
            return True
        if display and display.lower() in self.editors and display.lower() != name.lower():
            warned = self.__dict__.setdefault("_display_warned", set())
            if display.lower() not in warned and len(warned) < 50:
                warned.add(display.lower())
                log.warning("'%s' in editors matches a display name, not a username: since 1.132 only usernames count. If "
                            "they should edit, put their Home Assistant username in editors", display)
        await self._refresh()
        # Someone just made an admin shouldn't wait 5 minutes; recheck (at most every 30s).
        if self.admins is not None and uid not in self.admins and time.time() - self.loaded_at > 30:
            await self._refresh(force=True)
        if self.admins is None:
            return False  # fails closed: names in editors were let in above
        return uid in self.admins

    def blocked(self) -> bool:
        """Changes are off for admins because HA's user list can't be read (the dashboard says so)."""
        return self.enabled and bool(SUPERVISOR_TOKEN) and self.admins is None and self.loaded_at > 0


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------
def tool_relay_detail(r: dict, name: str) -> str:
    """A relay's answer to a Tools check, said plainly; an agent from before 1.131 doesn't know trace or wol."""
    d = r.get("detail") or ""
    if "not a check the relay does" in d:
        return (f"{name}'s agent is too old for this: it needs Windows agent 1.0.93 (agent service 1.6.0) or Linux agent "
                f"1.0.33, which it gets with its next update")
    if "not a port this relay" in d:
        return f"{name} hasn't picked up that Tools are allowed yet: it does at its next run (a few minutes)"
    return d


def build_app(monitor: Monitor, access: Access, live: "LiveSettings | None" = None) -> web.Application:
    def editor_only(handler):
        async def wrapped(req):
            user = await access.who(req)
            if not user["can_edit"]:
                log.info("Blocked change by %s: %s %s", user["display"] or "unknown user",
                         req.method, req.path)
                raise web.HTTPForbidden(
                    text=json.dumps({"error": "Only Home Assistant admins can make changes here."}),
                    content_type="application/json")
            return await handler(req)
        return wrapped

    def admin_only(handler):
        """Home Assistant admins only (not editors): e.g. messages to users' screens."""
        async def wrapped(req):
            if not await access.is_admin(req):
                user = await access.who(req)
                log.info("Blocked %s (admins only): %s %s", user["display"] or "unknown user", req.method, req.path)
                raise web.HTTPForbidden(text=json.dumps({"error": "Only Home Assistant admins can do this."}), content_type="application/json")
            return await handler(req)
        return wrapped

    def _msg_devices():
        out = []
        for h in monitor.hosts.values():
            a = next((x for x in (monitor.agents.agents.values() if monitor.agents else []) if x.get("host_key") == h.key), None)
            if a and a.get("os_family") in ("windows", "linux") and a.get("agent_kind") != "sh":
                out.append({"key": h.key, "name": h.name, "os": a.get("os_family"), "version": a.get("agent_version") or "",
                            "included": h.key in monitor.messages.included})
        return sorted(out, key=lambda x: x["name"].lower())

    async def _json_body(req) -> dict:
        try:
            b = await req.json()
        except ValueError:
            b = None
        if not isinstance(b, dict):
            raise web.HTTPBadRequest(text=json.dumps({"error": "expected a JSON object"}), content_type="application/json")
        return b

    async def messages_list(req):
        names = {h.key: h.name for h in monitor.hosts.values()}
        now = time.time()
        sent = []
        for m in reversed(monitor.messages.sent):
            st = m.get("status") or {}
            rows = [{"key": k, "name": names.get(k, k), **(st.get(k) or {})} for k in m["to"]]
            sent.append({"id": m["id"], "text": m["text"], "by": m.get("by"), "at": m["at"], "expires": m["expires"], "label": m.get("label"),
                         "cancelled": m.get("cancelled"), "live": not m.get("cancelled") and m["expires"] > now, "devices": rows})
        return web.json_response({"enabled": bool(monitor.opts.get("messages")), "heading": msglib.HEADING, "max_chars": msglib.MAX_CHARS,
                                  "hours": list(msglib.EXPIRY_HOURS), "devices": _msg_devices(), "sent": sent[:30]})

    async def messages_send(req):
        if not monitor.opts.get("messages"):
            return web.json_response({"error": "Messages are turned off (Manage → Settings → Messages)"}, status=400)
        body = await _json_body(req)
        user = await access.who(req)
        try:
            keys = [str(k) for k in body.get("keys") or []][:2000]
            m = monitor.messages.send(body.get("text"), user["display"] or "an admin", keys, int(body.get("hours") or 0), str(body.get("label") or ""))
        except (ValueError, TypeError) as err:
            return web.json_response({"error": str(err)}, status=400)
        log.info("%s sent a message to %d device(s)%s: %s", user["display"] or "an admin", len(m["to"]),
                 f" ({m['label']})" if m["label"] else "", m["text"][:120].replace("\n", " / "))
        now = await monitor.messages_now(list(m["to"]))
        return web.json_response({"ok": True, "id": m["id"], "to": len(m["to"]), "now": now})

    async def messages_included(req):
        body = await _json_body(req)
        known = {d["key"] for d in _msg_devices()}
        keys = [str(k) for k in body.get("keys") or [] if str(k) in known]
        user = await access.who(req)
        before = set(monitor.messages.included)
        monitor.messages.set_included(keys)
        added, removed = set(keys) - before, before - set(keys)
        if added or removed:
            log.info("%s changed who can receive messages: %d added, %d removed (%d in all)", user["display"] or "an admin", len(added), len(removed), len(keys))
        return web.json_response({"ok": True, "included": len(keys)})

    async def messages_cancel(req):
        user = await access.who(req)
        if not monitor.messages.cancel(req.match_info["id"]):
            raise web.HTTPNotFound()
        log.info("%s withdrew a message", user["display"] or "an admin")
        return web.json_response({"ok": True})

    def _action_device(key: str):
        h = monitor.hosts.get(key)
        a = next((x for x in (monitor.agents.agents.values() if monitor.agents else []) if x.get("host_key") == key), None) if h else None
        return h, a

    def _action_row(a: dict) -> dict:
        return {**{k: a.get(k) for k in ("id", "action", "mode", "warn", "by", "at", "expires", "state", "detail", "updated")},
                "label": actlib.ACTIONS[a["action"]][0] + (f": {patchfix.BY_KEY[a['fix']]['title']}" if a.get("fix") in patchfix.BY_KEY else "")
                + (f": {a.get('app')} {a.get('version') or ''}".rstrip() + (" (32-bit)" if a.get("arch") == "x86" else "") if a["action"] in ("app_uninstall", "app_install", "pkg_install") else "")
                + (f": {a.get('name')} {a.get('from')} to {a.get('to')}" if a["action"] == "wp_update" else ""),
                **({"fix": a["fix"]} if a.get("fix") else {})}

    def _action_why_not(h, a, action: str = "") -> str:
        why = actlib.why_not(a, action)
        if not why and action in actlib.LAPS_ONLY and not actlib.has_windows_laps(h.agent_report):
            why = "Windows LAPS doesn't manage its password"
        if not why and action in actlib.PHYSICAL_ONLY and (h.agent_report or {}).get("virtual"):
            why = "it's a virtual machine"
        return why

    def _batch_row(b: dict, detail: bool = False) -> dict:
        names = {k: h.name for k, h in monitor.hosts.items()}
        out = {**{k: b.get(k) for k in ("id", "action", "mode", "warn", "hours", "by", "at", "source")},
               "label": actlib.ACTIONS[b["action"]][0], "devices": len(b.get("ids") or []), "skipped_n": len(b.get("skipped") or []),
               "counts": monitor.actions.batch_counts(b)}
        if detail:
            out["items"] = sorted([{**_action_row(a), "key": a["key"], "name": names.get(a["key"], a["key"])} for a in monitor.actions.batch_items(b)],
                                  key=lambda x: (actlib.STATES.index(x["state"]) if x["state"] in actlib.STATES else 9, x["name"].lower()))
            out["skipped"] = [{"key": x["key"], "name": names.get(x["key"], x["key"]), "why": x["why"]} for x in b.get("skipped") or []]
        return out

    async def actions_devices(req):
        """Every device an action could be asked of, for "on many devices" (1.131): whether it can, and what's waiting."""
        monitor.actions.expire()
        out = []
        for h in sorted(monitor.hosts.values(), key=lambda x: x.name.lower()):
            if h.removed:
                continue
            _, a = _action_device(h.key)
            if not a:
                continue
            waiting = sorted({x["action"] for x in monitor.actions.items if x["key"] == h.key and x["state"] not in actlib.FINAL})
            out.append({"key": h.key, "name": h.name, "why": _action_why_not(h, a), "os": actlib.agent_os(a) or "", "waiting": waiting,
                        "live": agentlive.state(monitor.live.get(a.get("id") or ""), time.time())[0] == "live",
                        "workstation": (h.agent_report or {}).get("workstation") is True})
        return web.json_response({"enabled": bool(monitor.opts.get("agent_actions")), "devices": out,
                                  "list": [{"action": k, "label": v[0], "modes": list(v[1]), "os": [o for o, l in actlib.OS_ACTIONS.items() if k in l]}
                                           for k, v in actlib.ACTIONS.items() if k not in actlib.ONE_AT_A_TIME and k not in actlib.SELF_ONLY],
                                  "warn": list(actlib.WARN_MINUTES), "hours": list(actlib.EXPIRY_HOURS), "max": actlib.BATCH_MAX})

    # ---- Deployment groups (1.146): admins only, as actions are ----
    async def deploy_get(req):
        return web.json_response(await asyncio.to_thread(monitor.deploy_view))

    async def deploy_devices(req):
        """The devices that can be ticked: Windows agent devices, with their tabs, and why one can't take part yet."""
        out = []
        for h in sorted(monitor.hosts.values(), key=lambda x: x.name.lower()):
            if h.removed:
                continue
            a = monitor._agent_for(h.key)
            if not a or actlib.agent_os(a) != "windows":
                continue
            out.append({"key": h.key, "name": h.name, "os": str((h.agent_report or {}).get("os") or a.get("os") or ""),
                        "workstation": (h.agent_report or {}).get("workstation") is True, "why": actlib.why_not(a, "app_install")})
        return web.json_response({"devices": out})

    async def deploy_apps(req):
        q = req.query.get("q", "")[:80]
        return web.json_response({"q": q, "apps": await asyncio.to_thread(monitor.deploy_catalogue, q), "catalogue": bool(monitor.winget)})

    async def deploy_save(req):
        body = await _json_body(req)
        user = await access.who(req)
        old = monitor.deploy.get(str(body.get("id") or "")) if body.get("id") else None
        try:
            if not monitor.winget and any(not str((a or {}).get("id") or "").startswith("pkg:") for a in body.get("apps") or [] if isinstance(a, dict)):
                raise ValueError("Rollcall hasn't got the winget catalogue yet (it needs internet, or an imported catalogue)")
            # Install options (1.146): new text replaces them, "clear" removes them, otherwise they stay as they were.
            # Never sent back to the page; kept apart from the group, owner-only, left out of exports.
            new_props = {}
            for a in body.get("apps") or []:
                if not isinstance(a, dict):
                    continue
                had = any(x["id"].casefold() == str(a.get("id") or "").casefold() and x.get("props") for x in (old or {}).get("apps") or [])
                text = str(a.get("props_text") or "").strip()
                if text:
                    new_props[str(a.get("id"))] = deploylib.clean_props(text)
                a["props"] = bool(text) or (had and a.get("props_clear") is not True)
            g = monitor.deploy.put(body, user["display"] or "an admin", {k for k, h in monitor.hosts.items() if not h.removed},
                                   monitor.deploy_package)
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        keep = {f"g:{g['id']}:{a['id']}" for a in g["apps"] if a.get("props")}
        for pid, v in new_props.items():
            pkg = monitor.deploy_package(pid)
            monitor.deploy_secrets.set(f"g:{g['id']}:{pkg[0] if pkg else pid}", v)
        monitor.deploy_secrets.set_all({k: v for k, v in monitor.deploy_secrets.v.items() if not k.startswith(f"g:{g['id']}:") or k in keep})
        log.info("%s saved deployment group %s: %d device(s), %d app(s)", user["display"] or "an admin", g["name"], len(g["devices"]), len(g["apps"]))
        monitor._deploy_soon()
        return web.json_response({"ok": True, "id": g["id"]})

    async def deploy_do(req):
        """Pause, Resume, Run now (outside its window, for the next hour), Retry (one device, or all), Delete."""
        g = monitor.deploy.get(req.match_info["id"])
        if not g:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        user = await access.who(req)
        what = str(body.get("do") or "")
        if what == "delete":
            monitor.deploy.delete(g["id"])
            monitor.deploy_secrets.forget(f"g:{g['id']}:")
        elif what in ("pause", "resume"):
            g["paused"] = what == "pause"
        elif what == "run":
            g["paused"], g["run_until"] = False, time.time() + 3600
        elif what == "retry":
            if body.get("key") and str(body["key"]) not in g["devices"]:
                return web.json_response({"error": "That device isn't in this group"}, status=400)
            keys = [str(body["key"])] if body.get("key") else list(g["devices"])
            g.setdefault("retry", {}).update({k: time.time() for k in keys})
        else:
            return web.json_response({"error": "Pause, resume, run, retry or delete"}, status=400)
        if what != "delete":
            monitor.deploy.save()
        log.info("%s: deployment group %s: %s%s", user["display"] or "an admin", g["name"], what, f" {body.get('key')}" if body.get("key") else "")
        if what in ("run", "retry", "resume"):
            monitor._deploy_soon()
        return web.json_response({"ok": True})

    def _incoming(token: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{24}", token or ""):
            raise web.HTTPBadRequest(text="which upload?")
        return PACKAGES_DIR / "incoming" / token

    async def deploy_upload(req):
        """One piece of an installer or transform (1 MB at a time: Home Assistant's ingress refuses large requests).
        The first piece (offset 0, no upload) starts one and says what it is from its first bytes."""
        kind = req.query.get("kind", "")
        if kind not in ("installer", "transform"):
            return web.json_response({"error": "an installer or a transform"}, status=400)
        try:
            offset = int(req.query.get("offset", "-1"))
        except ValueError:
            offset = -1
        token = req.query.get("upload") or (secrets.token_hex(12) if offset == 0 else "")
        path = _incoming(token)
        data = await req.read()
        path.parent.mkdir(parents=True, exist_ok=True)
        for old in path.parent.glob("*"):   # abandoned uploads
            if time.time() - old.stat().st_mtime > 6 * 3600 and old != path:
                old.unlink(missing_ok=True)
        size = path.stat().st_size if path.exists() else 0
        if offset != size:
            return web.json_response({"error": f"piece out of order (have {size} bytes, got offset {offset})", "size": size}, status=409)
        if offset == 0:
            fk = deploylib.file_kind(data[:8])
            if not fk or (kind == "transform" and fk != "ole"):
                return web.json_response({"error": "That isn't an .msi or .exe" if kind == "installer" else "That isn't a transform (.mst)"}, status=400)
        if size + len(data) > (PACKAGE_MAX if kind == "installer" else TRANSFORM_MAX):
            path.unlink(missing_ok=True)
            return web.json_response({"error": "That's too big"}, status=400)
        if shutil.disk_usage(path.parent).free - len(data) < 1024 ** 3:   # always a gigabyte left for Home Assistant
            path.unlink(missing_ok=True)
            return web.json_response({"error": "There isn't room for it: Home Assistant would have under 1 GB free"}, status=400)

        def append():
            with open(path, "ab") as f:
                os.fchmod(f.fileno(), 0o600) if hasattr(os, "fchmod") else None
                f.write(data)
        await asyncio.to_thread(append)
        return web.json_response({"upload": token, "size": size + len(data)})

    def _take_upload(token: str, pid: str, part: str, name: str) -> dict:
        """An upload, finished: hashed, and moved in as this installer's file."""
        src = _incoming(token)
        if not src.exists():
            raise ValueError("That upload has gone: choose the file again")
        import hashlib
        h, n = hashlib.sha256(), 0
        with open(src, "rb") as f:
            head = f.read(8)
            f.seek(0)
            for piece in iter(lambda: f.read(1024 * 1024), b""):
                h.update(piece)
                n += len(piece)
        fk = deploylib.file_kind(head)
        d = PACKAGES_DIR / pid
        d.mkdir(parents=True, exist_ok=True)
        dest = d / part
        os.replace(src, dest)
        return {"name": re.sub(r"[^A-Za-z0-9._ ()+-]", "_", name or part)[:80], "size": n, "sha256": h.hexdigest().upper(),
                "kind": "msi" if fk == "ole" else "exe" if fk == "exe" else ""}

    async def deploy_package_save(req):
        """Save one of your own installers: its details, and any files just uploaded. Install options are kept as a
        secret (never shown again); "props_clear" removes them."""
        body = await _json_body(req)
        user = await access.who(req)
        try:
            old = monitor.deploy.package(str(body.get("id") or "")) if body.get("id") else None
            files = dict((old or {}).get("files") or {})
            if not old and not body.get("installer"):
                raise ValueError("Choose the installer file")
            props = deploylib.clean_props(body.get("props_text") or "") if str(body.get("props_text") or "").strip() else ""
            p = monitor.deploy.put_package({**body, "kind": body.get("kind") or (old or {}).get("kind") or "msi"}, user["display"] or "an admin")
            if body.get("installer"):
                f = await asyncio.to_thread(_take_upload, str(body["installer"]), p["id"], "installer", str(body.get("installer_name") or ""))
                if not f["kind"]:
                    raise ValueError("That isn't an .msi or .exe")
                files["installer"], p["kind"] = f, f["kind"]
                if p["kind"] == "exe" and not deploylib.EXE_ARGS.match(p.get("args") or ""):
                    raise ValueError("An EXE needs its silent switches, e.g. /S or /quiet /norestart")
            if body.get("transform"):
                if p["kind"] != "msi":
                    raise ValueError("A transform goes with an .msi")
                files["transform"] = await asyncio.to_thread(_take_upload, str(body["transform"]), p["id"], "transform", str(body.get("transform_name") or ""))
            elif body.get("transform_clear") is True:
                files.pop("transform", None)
                (PACKAGES_DIR / p["id"] / "transform").unlink(missing_ok=True)
            p["files"] = files
            if props:
                monitor.deploy_secrets.set(f"p:{p['id']}", props)
                p["props"] = True
            elif body.get("props_clear") is True:
                monitor.deploy_secrets.set(f"p:{p['id']}", None)
                p["props"] = False
            monitor.deploy.save()
        except ValueError as err:
            if not old and "p" in locals() and monitor.deploy.package(p["id"]) and not (monitor.deploy.package(p["id"]).get("files") or {}).get("installer"):
                monitor.deploy.packages = [x for x in monitor.deploy.packages if x["id"] != p["id"]]   # not kept half-made
            return web.json_response({"error": str(err)}, status=400)
        log.info("%s saved the installer %s %s (%s%s)", user["display"] or "an admin", p["name"], p["version"], p["kind"],
                 ", with a transform" if files.get("transform") else "")
        monitor._deploy_soon()
        return web.json_response({"ok": True, "id": p["id"]})

    async def deploy_package_delete(req):
        p = monitor.deploy.package(req.match_info["id"])
        if not p:
            raise web.HTTPNotFound()
        used = monitor.deploy.uses(p["id"])
        if used:
            return web.json_response({"error": f"It's in {', '.join(used)}: take it out of those groups first"}, status=409)
        monitor.deploy.delete_package(p["id"])
        monitor.deploy_secrets.set(f"p:{p['id']}", None)
        await asyncio.to_thread(shutil.rmtree, PACKAGES_DIR / p["id"], True)
        user = await access.who(req)
        log.info("%s deleted the installer %s", user["display"] or "an admin", p["name"])
        return web.json_response({"ok": True})

    async def actions_many(req):
        """One action for many devices at once (owner, 11 Dec): each signed for its own device, as one at a time."""
        if not monitor.opts.get("agent_actions"):
            return web.json_response({"error": "Actions are turned off (Configuration → Actions from Rollcall)"}, status=400)
        body = await _json_body(req)
        if body.get("action") in actlib.ONE_AT_A_TIME:
            return web.json_response({"error": "That's done one device at a time"}, status=400)
        keys = [str(k) for k in body.get("keys") or [] if isinstance(k, str)]
        why = {}
        for k in keys:
            h, a = _action_device(k)
            why[k] = "not a device" if not h else _action_why_not(h, a, str(body.get("action") or ""))
        user = await access.who(req)
        try:
            b = monitor.actions.add_many(keys, str(body.get("action") or ""), str(body.get("mode") or ""), int(body.get("warn") or 0),
                                         int(body.get("hours") or 24), user["display"] or "an admin", why, str(body.get("source") or ""))
        except (ValueError, TypeError) as err:
            return web.json_response({"error": str(err)}, status=400)
        sent = [a["key"] for a in monitor.actions.batch_items(b)]
        log.info("%s asked %d device%s to: %s (%s%s)%s", user["display"] or "an admin", len(sent), "" if len(sent) == 1 else "s",
                 actlib.ACTIONS[b["action"]][0], b["mode"], f", {b['warn']} min warning" if b["mode"] == "warn" else "",
                 f"; {len(b['skipped'])} skipped" if b["skipped"] else "")
        now = await monitor.messages_now(sent)
        return web.json_response({"ok": True, "now": now, "batch": _batch_row(b, True)})

    async def actions_batches(req):
        monitor.actions.expire()
        return web.json_response({"batches": [_batch_row(b) for b in reversed(monitor.actions.batches)][:50]})

    async def actions_batch(req):
        monitor.actions.expire()
        b = monitor.actions.batch(req.match_info["id"])
        if not b:
            raise web.HTTPNotFound()
        return web.json_response(_batch_row(b, True))

    async def actions_batch_cancel(req):
        b = monitor.actions.batch(req.match_info["id"])
        if not b:
            raise web.HTTPNotFound()
        user = await access.who(req)
        n = monitor.actions.cancel_batch(b["id"])
        log.info("%s withdrew %s on %d device%s that hadn't started it", user["display"] or "an admin", actlib.ACTIONS[b["action"]][0], n, "" if n == 1 else "s")
        return web.json_response({"ok": True, "withdrawn": n, "batch": _batch_row(b, True)})

    async def actions_list(req):
        """One device's actions and what it can be asked to do (the device page's Actions menu)."""
        key = req.query.get("key") or ""
        h, a = _action_device(key)
        if not h:
            raise web.HTTPNotFound()
        monitor.actions.expire()
        can = bool(a and actlib.agent_can(a))
        return web.json_response({
            "enabled": bool(monitor.opts.get("agent_actions")), "can": can,
            "why": "" if can else ("Only Windows and Linux agents can be asked to do things" if not actlib.agent_os(a)
                                   else actlib.needs(a)[0].upper() + actlib.needs(a)[1:]),
            "live": bool(a and agentlive.state(monitor.live.get(a.get("id") or ""), time.time())[0] == "live"),
            "os": actlib.agent_os(a) if a else None,
            "list": [{"action": k, "label": v[0], "modes": list(v[1])} for k, v in actlib.ACTIONS.items()
                     if (not a or not actlib.agent_os(a) or k in actlib.OS_ACTIONS[actlib.agent_os(a)])
                     and (k not in actlib.DC_ONLY or actlib.is_dc(h.agent_report))
                     and (k not in actlib.RDWEB_ONLY or actlib.has_rdweb(h.agent_report))
                     and (k not in actlib.LAPS_ONLY or actlib.has_windows_laps(h.agent_report))
                     and k not in actlib.SELF_ONLY and k not in actlib.SOFTWARE_ONLY],
            "warn": list(actlib.WARN_MINUTES), "hours": list(actlib.EXPIRY_HOURS),
            "items": [_action_row(x) for x in monitor.actions.for_device(key)[:30]]})

    async def host_dc_health(req):
        """A DC's health checks (1.138): the list it can run, and its last runs with their outcomes (admins)."""
        key = req.match_info["key"]
        h, a = _action_device(key)
        if not h:
            raise web.HTTPNotFound()
        why = "" if monitor.opts.get("agent_actions") else "Actions are turned off (Configuration → Actions from Rollcall)"
        w = actlib.why_not(a, "dc_health")
        why = why or (w and w[0].upper() + w[1:])
        why = why or ("" if actlib.is_dc(h.agent_report) else "It isn't a domain controller")
        live = [_action_row(x) for x in monitor.actions.for_device(key) if x["action"] == "dc_health" and x["state"] not in actlib.FINAL]
        return web.json_response({"name": h.name, "can": not why, "why": why, "waiting": live,
                                  "tests": [{"key": k, "label": v[0], "command": v[1], "default": v[2]} for k, v in dchlib.TESTS.items()],
                                  "runs": monitor.dch.summary(key)})

    async def host_dc_health_run(req):
        """One run with what each check printed, for the log view."""
        run = monitor.dch.output(req.match_info["key"], req.match_info["id"])
        if not run:
            raise web.HTTPNotFound()
        return web.json_response(run)

    async def selfservice_get(_req):
        return web.json_response(monitor.self_service_page())

    async def immich_key_set(req):
        """Set or remove a device's Immich API key (admins). Never sent back."""
        key = req.match_info["key"]
        h = monitor.hosts.get(key)
        if not h or not h.agent_id:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        user = await access.who(req)
        if body.get("remove") is True:
            h.im_key, h.im_key_managed = "", True
            log.info("%s removed the Immich API key for %s", user["display"] or "an admin", h.name)
        else:
            k = str(body.get("key") or "").strip()
            if not agentlib.IMMICH_KEY_RE.match(k):
                return web.json_response({"error": "That doesn't look like an Immich API key (letters, numbers, - and _, 16 to 256)"}, status=400)
            h.im_key, h.im_key_managed = k, True
            log.info("%s set the Immich API key for %s", user["display"] or "an admin", h.name)
        monitor._save_hosts()
        return web.json_response({"ok": True, "immich_key": monitor.immich_key_view(h)})

    async def multiboot_set(req):
        """One PC, several OSes (#29): {"with": other key} lists this device under that one's PC; {"with": ""}
        separates it again. Editors and admins; only how they're shown and alerted on changes."""
        key = req.match_info["key"]
        h = monitor.hosts.get(key)
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        user = await access.who(req)
        other = str(body.get("with") or "")
        if body.get("not_same"):   # a suggestion that's wrong (#29 stage 3): never suggested again
            o = str(body["not_same"])
            if o not in monitor.hosts:
                return web.json_response({"error": "That device isn't there any more"}, status=400)
            monitor.boot.dismiss(key, o)
            monitor.__dict__.pop("_same_pc_cache", None)
            log.info("%s said %s and %s aren't the same PC", user["display"] or "someone", h.name, monitor.hosts[o].name)
            return web.json_response({"ok": True, "boot": monitor.boot_view(h)})
        if body.get("hide"):   # "Not needed here": the offer isn't shown on this device (Settings brings it back)
            monitor.boot.hide(key)
            monitor.__dict__.pop("_same_pc_cache", None)
            return web.json_response({"ok": True, "boot": monitor.boot_view(h)})
        if body.get("hide_all"):   # "Hide on every device": the setting turned off
            try:
                await live.save({"multiboot_offer": False}, user["display"] or "") if live else monitor.opts.update(multiboot_offer=False)
            except (ValueError, RuntimeError) as err:
                return web.json_response({"error": f"Not saved: {err}"}, status=502)
            return web.json_response({"ok": True})
        try:
            if other:
                if other not in monitor.hosts:
                    raise ValueError("That device isn't there any more")
                main = monitor.boot.combine(key, other, lambda k: k in monitor.hosts)
                log.info("%s combined %s into one PC with %s", user["display"] or "someone", h.name, monitor.hosts[main].name)
            else:
                if not monitor.boot.members(key):
                    raise ValueError("It isn't combined with another device")
                monitor.boot.separate(key)
                log.info("%s separated %s from its PC", user["display"] or "someone", h.name)
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        except OSError as err:
            return web.json_response({"error": f"Couldn't save that: {err}"}, status=500)
        for x in monitor.hosts.values():
            x.next_due = 0   # worked out again at once
        monitor.__dict__.pop("_same_pc_cache", None)
        return web.json_response({"ok": True, "boot": monitor.boot_view(h)})

    async def selfservice_set(req):
        body = await _json_body(req)
        try:
            cfg = sslib.clean(body, monitor.ss.cfg)
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        was = monitor.ss.cfg.get("on")
        monitor.ss.cfg = cfg
        monitor.ss.save()
        user = await access.who(req)
        log.info("%s changed Self Service: %s, %d group(s), %d computer(s), %d allowed, %d an hour", user["display"] or "an admin",
                 "on" if cfg["on"] else "off", len(cfg["groups"]), len(cfg["hosts"]), len(cfg["allow"]), cfg["limit"])
        if was != cfg["on"]:
            log.info("Self Service turned %s", "on" if cfg["on"] else "off")
        return web.json_response(monitor.self_service_page())

    async def actions_send(req):
        if not monitor.opts.get("agent_actions"):
            return web.json_response({"error": "Actions are turned off (Configuration → Actions from Rollcall)"}, status=400)
        body = await _json_body(req)
        key = str(body.get("key") or "")
        h, a = _action_device(key)
        if not h:
            raise web.HTTPNotFound()
        why = actlib.why_not(a, str(body.get("action") or ""))
        if not why and body.get("action") in actlib.DC_ONLY and not actlib.is_dc(h.agent_report):
            why = "it isn't a domain controller"
        if not why and body.get("action") in actlib.RDWEB_ONLY and not actlib.has_rdweb(h.agent_report):
            why = "it doesn't have the RD web client"
        if not why and body.get("action") in actlib.LAPS_ONLY and not actlib.has_windows_laps(h.agent_report):
            why = "Windows LAPS doesn't manage its password (legacy LAPS rotates only when its expiry passes)"
        if not why and body.get("action") in actlib.PHYSICAL_ONLY and (h.agent_report or {}).get("virtual"):
            why = "it's a virtual machine: its host starts it, not Wake-on-LAN"
        if not why and body.get("action") in actlib.GROUP_ONLY:
            why = "that's only sent by a deployment group"
        if not why and body.get("action") in actlib.SELF_ONLY:
            why = "that's only offered to the computer's user, through Self Service"
        if why:
            return web.json_response({"error": f"This device can't do that: {why}"}, status=400)
        user = await access.who(req)
        app = None
        if body.get("action") == "app_update":
            # An out-of-date app's newest version, from its winget manifest (1.135, owner 15 Dec)
            pkg = str(body.get("app") or "")
            allow = {str(x).casefold() for x in monitor.opts.get("app_update_allow") or appupdate.DEFAULT_ALLOW}
            if not monitor.opts.get("app_updates"):
                return web.json_response({"error": "App updates are off (Settings, Vulnerabilities and software, Other programs)"}, status=400)
            if pkg.casefold() not in allow:
                return web.json_response({"error": f"{pkg or 'That app'} isn't on the list of apps Rollcall may update"}, status=400)
            latest = monitor.winget.latest(pkg) if monitor.winget else None
            if not latest:
                return web.json_response({"error": "The winget catalogue doesn't know its newest version yet"}, status=400)
            arch = "x86" if body.get("arch") == "x86" else "x64"   # the copy's own kind (1.142): never a second copy
            try:
                async with ClientSession() as session:
                    app = await appupdate.resolve_usable(session, pkg, latest, arch, str(body.get("have") or "")[:60])
            except (ValueError, OSError, asyncio.TimeoutError) as err:
                return web.json_response({"error": f"Can't update {pkg}: {err}"}, status=400)
        if body.get("action") == "app_install":
            # An app from Rollcall's own list (1.143, owner 25 Dec), its newest version's installer from its winget manifest
            entry = appupdate.catalog_entry(str(body.get("app") or ""))
            if not entry:
                return web.json_response({"error": "That app isn't on Rollcall's list of apps it installs"}, status=400)
            latest = monitor.winget.latest(entry[0]) if monitor.winget else None
            if not latest:
                return web.json_response({"error": "The winget catalogue doesn't know its newest version yet (Rollcall needs internet, or an imported catalogue)"}, status=400)
            try:
                async with ClientSession() as session:
                    app = await appupdate.resolve_usable(session, entry[0], latest, install=True)
            except (ValueError, OSError, asyncio.TimeoutError) as err:
                return web.json_response({"error": f"Can't install {entry[1]}: {err}"}, status=400)
        if body.get("action") == "wp_update":
            # A WordPress plugin, theme or WordPress itself (1.144, owner 26 Dec): from the agent's own list, the release
            # downloaded and checked against wordpress.org's checksums here before it's signed
            try:
                wp = monitor.wordpress(h.agent_id).get("sites") or []
                t = wpupdate.target(wp, wplib.updates(wp, monitor.wpdata), str(body.get("dir") or ""), str(body.get("kind") or ""),
                                    str(body.get("slug") or ""))
                async with ClientSession() as session:
                    app = {**t, **await wpupdate.resolve(session, t["kind"], t["slug"], t["to"])}
            except (ValueError, OSError, asyncio.TimeoutError) as err:
                return web.json_response({"error": f"Can't update it: {err}"}, status=400)
        if body.get("action") == "app_uninstall":
            # One program from its Software list (1.143, owner 25 Dec): only what the agent listed, by its Uninstall key
            try:
                app = actlib.uninstall_entry(monitor.software(h.agent_id).get("apps") or [], str(body.get("app") or ""),
                                             str(body.get("code") or ""), str(body.get("arch") or ""))
            except ValueError as err:
                return web.json_response({"error": str(err)}, status=400)
        fix = ""
        if body.get("action") in actlib.FIX_ACTIONS:
            # Turn on a fix (1.135, owner 17 Dec): only one listed for this device, and only once it's been tested
            fix = str(body.get("fix") or "")
            listed = {f["key"] for f in agentlib.fix_findings(h.agent_report or {})}
            if body["action"] == "fix_on" and fix not in listed:
                return web.json_response({"error": "That fix isn't listed as off on this device"}, status=400)
            tested = monitor.agent_settings.setdefault("fixes_tested", {})
            if body["action"] == "fix_on" and body.get("tested") is not True and fix not in tested:
                return web.json_response({"error": "Tick that you've tested it on another computer first"}, status=400)
            if body["action"] == "fix_undo" and not any(x["action"] == "fix_on" and x.get("fix") == fix and x["state"] == "done"
                                                        for x in monitor.actions.for_device(key)):
                return web.json_response({"error": "It wasn't turned on from Rollcall here"}, status=400)
        tests = body.get("tests") if body.get("action") == "dc_health" else None
        if tests is not None and not isinstance(tests, list):
            return web.json_response({"error": "Choose checks from the list"}, status=400)
        try:
            item = monitor.actions.add(key, str(body.get("action") or ""), str(body.get("mode") or ""), int(body.get("warn") or 0),
                                       int(body.get("hours") or 24), user["display"] or "an admin", app=app, fix=fix, tests=tests)
        except (ValueError, TypeError) as err:
            return web.json_response({"error": str(err)}, status=400)
        if item["action"] == "fix_on" and item["fix"] not in monitor.agent_settings.setdefault("fixes_tested", {}):
            # Ticked as tested once: not asked again for this fix, on any device (owner, 17 Dec)
            monitor.agent_settings["fixes_tested"][item["fix"]] = {"by": user["display"] or "an admin", "at": int(time.time())}
            monitor._save_agent_settings()
        log.info("%s asked %s to: %s%s (%s%s)", user["display"] or "an admin", h.name, actlib.ACTIONS[item["action"]][0],
                 f" {item.get('app')} {item.get('version')}" if item.get("app") else f" {item['fix']}" if item.get("fix") else "", item["mode"],
                 f", {item['warn']} min warning" if item["mode"] == "warn" else "")
        now = await monitor.messages_now([key])  # the agent service runs it within a minute; otherwise the next report
        return web.json_response({"ok": True, "id": item["id"], "now": bool(now), "item": _action_row(item)})

    async def actions_cancel(req):
        user = await access.who(req)
        a = monitor.actions.cancel(req.match_info["id"])
        if not a:
            return web.json_response({"error": "It has already started, or finished"}, status=409)
        h = monitor.hosts.get(a["key"])
        log.info("%s withdrew %s on %s", user["display"] or "an admin", actlib.ACTIONS[a["action"]][0], h.name if h else a["key"])
        return web.json_response({"ok": True})

    async def hints_test(req):
        """Settings → AI hints → Test: one tiny question to the chosen provider, to check its key and model."""
        prov, key, model = monitor.ai_settings()
        p = hintlib.PROVIDERS[prov]
        if not key:
            return web.json_response({"error": f"No {p['key_name']} is saved yet."}, status=400)
        try:
            text, used = await hintlib.call(monitor.ha.session, prov, key, model, "Answer in one word.", "Reply with the word OK.", 200)
        except ValueError as e:
            return web.json_response({"error": str(e), "provider": p["name"], "model": model}, status=502)
        user = await access.who(req)
        log.info("%s tested hints from %s (%s): it answered", user["display"] or "an admin", p["name"], used)
        return web.json_response({"ok": True, "provider": p["name"], "model": used, "text": text[:100]})

    async def hints_ask(req):
        """💡 Ask the AI about one amber or red check (or, with preview, just show what would be sent)."""
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            raise web.HTTPBadRequest(text="invalid JSON")
        h = monitor.hosts.get(str((body or {}).get("host") or ""))
        if not h:
            return web.json_response({"error": "No such device"}, status=404)
        try:
            check, sent = monitor.claude_question(h, str(body.get("check") or ""))
        except ValueError as e:
            return web.json_response({"error": str(e)}, status=400)
        opts = monitor.opts
        limit = int(opts.get("claude_hints_per_day") or 30)
        local = datetime.fromtimestamp(time.time(), TZ) if TZ else datetime.now()
        day = local.strftime("%Y-%m-%d")
        base = {"sent": sent, "check": check, "left": monitor.claude.left_today(day, limit), "limit": limit}
        if body.get("preview"):
            return web.json_response(base)
        if not monitor.claude_on():
            return web.json_response({**base, "error": "Hints from AI are off. An admin can turn them on under Settings → AI hints."}, status=409)
        user = await access.who(req)
        prov, key, model = monitor.ai_settings()
        name = hintlib.PROVIDERS[prov]["name"]
        try:
            out = await monitor.claude.ask(monitor.ha.session, key, model, check["label"], sent, day, limit, time.time(), prov)
        except ValueError as e:
            log.warning("Hint from %s for %s / %s: %s", name, h.name, check["label"], e)
            return web.json_response({**base, "left": monitor.claude.left_today(day, limit), "error": str(e)}, status=502)
        if not out["cached"]:
            log.info("%s asked %s about %s on %s", user["display"] or "someone", name, check["label"], h.name)
        return web.json_response({**base, **out, "left": monitor.claude.left_today(day, limit)})

    async def database_info(_req):
        """Manage > Database: sizes, what takes the room, and the last check."""
        out = await asyncio.to_thread(monitor.db_details)
        return web.json_response(out, headers={"Cache-Control": "no-store"})

    async def database_check(_req):
        if monitor.dbh.busy:
            return web.json_response({"error": "A database check or compaction is already running."}, status=409)
        await monitor.db_check()
        return web.json_response(await asyncio.to_thread(monitor.db_details))

    async def database_compact(req):
        """Compact now (VACUUM): admins only, and only with room for the temporary copies."""
        if monitor.dbh.busy:
            return web.json_response({"error": "A database check or compaction is already running."}, status=409)
        room, need, free = dblib.vacuum_room(DB_PATH)
        if not room:
            return web.json_response({"error": f"Not enough free space to compact: it needs about {dblib.fmt_bytes(need)} "
                                               f"and {dblib.fmt_bytes(free)} is free."}, status=409)
        user = await access.who(req)
        log.info("%s compacted the database", user["display"] or "an admin")
        monitor.dbh.busy = "compact"
        try:
            monitor.store.flush()
            with monitor.io.doing("compacting the database"):
                before, after, took = await asyncio.to_thread(_vacuum_own_connection)
        except sqlite3.Error as e:
            log.warning("Couldn't compact the database: %s", e)
            return web.json_response({"error": f"Couldn't compact the database: {e}"}, status=500)
        finally:
            monitor.dbh.busy = ""
        monitor.dbh.record_compact(before, after, took, time.time())
        log.info("Database compacted: %s to %s in %.1f s", dblib.fmt_bytes(before), dblib.fmt_bytes(after), took)
        return web.json_response({"before": before, "after": after, "took": took, **await asyncio.to_thread(monitor.db_details)})

    async def addon_log(req):
        """The add-on's log (Manage > Log), newest last, with secrets masked."""
        try:
            limit = max(100, min(5000, int(req.query.get("lines", 1000))))
        except ValueError:
            limit = 1000
        source, lines = await addonlog.read(monitor.ha.session, SUPERVISOR_API, SUPERVISOR_TOKEN, LOG_BUFFER, limit)
        return web.json_response({"source": source, "lines": lines}, headers={"Cache-Control": "no-store"})

    async def index(_req):
        # The browser may keep a copy but must check it each time (a 304 when unchanged), so the
        # page isn't downloaded again on every visit and an add-on update still shows straight away.
        return web.FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-cache"})

    async def overview_list(req):
        """One Overview card's full list, for its window: disks, backups or certs (everyone who can see the Overview)."""
        card = req.query.get("card", "")
        user = await access.who(req)
        if card in ("disks", "backups", "certs"):
            c = await asyncio.to_thread(monitor.overview_cards, bool(user["can_edit"]))
            return web.json_response({"card": card, "items": c[card] or []})
        if card not in ovlib.CARDS or card == "signins" or card not in ovlib.chosen(monitor.opts.get("overview_cards")):
            return web.json_response({"error": "no such card on the Overview"}, status=400)
        if card == "vulns" and req.query.get("prog"):   # one line of the card: the devices with that program (1.146)
            return web.json_response({"card": card, "prog": req.query["prog"], "items": await asyncio.to_thread(monitor.vuln_program_devices, req.query["prog"])})
        got = (await asyncio.to_thread(monitor.more_cards, [card], bool(user["can_edit"]))).get(card) or {}
        return web.json_response({"card": card, "items": got.get("all") or got.get("rows") or []})

    async def status(req):
        snap = monitor.snapshot()
        user = await access.who(req)
        snap["user"] = user["display"] or None
        snap["can_edit"] = user["can_edit"]
        snap["edit_blocked"] = not user["can_edit"] and access.blocked()  # the user list can't be read: say why
        snap["can_admin"] = await access.is_admin(req)  # Messages, HTTPS for agents
        snap["version"] = os.environ.get("PM_VERSION") or None
        wn = getattr(monitor, "whats_new", None)
        if wn and snap["can_admin"] and user["id"]:
            # What changed since this admin last looked: admins only, once each (closing it marks it seen)
            snap["whats_new"] = wn.unseen(user["id"])
        snap["messages_on"] = bool(monitor.opts.get("messages"))
        snap["actions_on"] = bool(monitor.opts.get("agent_actions"))  # an Actions button on Windows agent devices (admins)
        # The same compromise finding on several devices within a day (1.131): security detail, editors and admins only
        snap["together"] = monitor.compromise_together() if user["can_edit"] else []
        snap["same_pc"] = monitor.same_pc_view() if user["can_edit"] else []   # devices that look like one PC (#29)
        snap["blips"] = monitor.blips_overview()   # devices that keep missing a check together (1.144)
        snap["alerts_open"] = monitor.alerts_open.view()   # red alerts sent: acknowledged, escalated (1.144)
        # This person's dashboard choices (new or classic, light or dark, the tab it opens on), and the new Overview's
        # charts: red alerts in the last 24 hours (times only) and every device's uptime day by day for a week
        snap["ui"] = UI_PREFS.get(user["id"])
        try:
            up = await asyncio.to_thread(monitor.uptime_all)
            snap["overview"] = {"reds": monitor.reds_24h(), "week": up.get("7d") or [], "uptime": up}
            # The cards under it (1.138): disks, backups, certificates, failed sign-ins (names only for editors and admins)
            snap["overview"]["cards"] = await asyncio.to_thread(monitor.overview_summary, bool(user["can_edit"]))
        except Exception as e:  # noqa: BLE001  (never let it stop the dashboard)
            log.debug("Overview charts: %s", e)
        if snap["can_admin"]:   # Get more from Rollcall (1.120): how many things aren't in use yet, for the header chip
            try:
                snap["checklist_todo"] = cklib.view(monitor, monitor.agent_settings.get("checklist_skip"), snap["version"])["todo"]
            except Exception as e:  # noqa: BLE001  (never let it stop the dashboard)
                log.debug("Checklist: %s", e)
        # Agents report over plain HTTP and Rollcall's own HTTPS isn't on: admins are offered it
        snap["tls_prompt"] = bool(not AGENT_TLS.on and not monitor.opts.get("agent_ssl") and monitor.agents and monitor.agents.agents)
        # Rollcall's own HTTPS is on and every agent has moved to it, but plain HTTP is still open: suggest closing it
        if any(sv.kind == "firetv" for h in monitor.hosts.values() for sv in h.services):
            # Rollcall's ADB key as the TV's "Allow USB debugging?" prompt shows it (made the first time it's needed)
            try:
                snap["firetv_key"] = await asyncio.to_thread(FIRETV_KEY.fingerprint)
            except Exception as err:  # noqa: BLE001
                log.warning("Couldn't read Rollcall's Fire TV key: %s", err)
        rd = monitor.tls_readiness()
        snap["tls_plain_prompt"] = bool(monitor.tls_builtin() and AGENT_TLS.plain_http and rd["ready"])
        # Plain HTTP is off and agents that were reporting haven't since: say who, and offer it back
        snap["tls_plain_lost"] = rd["lost"] if monitor.tls_builtin() and not AGENT_TLS.plain_http and snap["can_admin"] else []
        snap["networks"] = await monitor.network_view()
        if user["can_edit"] and monitor.agents:
            snap["agents_pending"] = len(monitor.agents.pending)
        if not user["can_edit"]:
            for h in snap["hosts"]:
                if h.get("agent") and h["agent"].get("users") is not None:
                    h["agent"] = {**h["agent"], "users": [], "users_hidden": True}
                for sv in h["services"]:
                    if sv["key"] in SECURITY_KEYS:
                        sv["detail"] = SECURITY_HIDDEN
        return web.json_response(snap)

    async def ui_set(req):
        """This person's own dashboard choices (uiprefs.py): open to everyone who can see the dashboard, since it
        changes nothing but how it looks to them."""
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            raise web.HTTPBadRequest(text="invalid JSON")
        user = await access.who(req)
        try:
            await asyncio.to_thread(UI_PREFS.set, user["id"], body)
        except ValueError as e:
            return web.json_response({"error": str(e)}, status=400)
        return web.json_response(UI_PREFS.get(user["id"]))

    async def settings_get(req):
        """The add-on's settings for Manage > Settings."""
        notify = []
        services = await monitor.ha.get_json("/services")
        for d in services if isinstance(services, list) else []:
            if isinstance(d, dict) and d.get("domain") == "notify":
                notify = sorted(s for s in (d.get("services") or {}) if s not in ("send_message", "persistent_notification"))
        # Speakers and voices for Voice announcements: Alexa (Alexa Media Player's notify services), media players,
        # Home Assistant Voice devices, and the text-to-speech engines
        states = await monitor.ha.get_json("/states")
        ents = [str(x.get("entity_id") or "") for x in states if isinstance(x, dict)] if isinstance(states, list) else []
        speakers = [f"notify.{n}" for n in notify if n.startswith("alexa_media") and n != "alexa_media"] + sorted(
            e for e in ents if e.startswith(("media_player.", "assist_satellite.")))
        tts = sorted(e for e in ents if e.startswith("tts."))
        return web.json_response({
            "speakers": speakers[:200], "tts": tts[:50], "voice_devices": sum(1 for h in monitor.hosts.values() if h.voice),
            "groups": [{"key": k, "label": v} for k, v in settingslib.GROUPS],
            "sections": settingslib.sections(),
            "fields": settingslib.fields(),
            "values": settingslib.values(monitor.opts),
            "can_admin": await access.is_admin(req),
            "notify_services": notify,
            "winget_found": await asyncio.to_thread(monitor.winget_found),   # for the app update tick boxes (1.144)
            "app_update_default": list(appupdate.DEFAULT_ALLOW),
            "os_releases": monitor.os_releases(),
            "ov_cards": await asyncio.to_thread(monitor.overview_choices),
            "services_seen": monitor.services_seen(),
            "event_logs": monitor.elogs.catalog(set(monitor.hosts)),  # the logs the agents' computers have
            "ssl_files": live.ssl_files() if live else [],
            "agent_port": "HTTPS" if live and live.agent_listener and live.agent_listener.https else "HTTP",
            "agent_tls": _tls_info(),  # Rollcall's own HTTPS (Manage → Agents), so the Agent port note tells the whole story
        })

    async def settings_post(req):
        if not live:
            return web.json_response({"error": "Settings can't be changed here; use the Configuration tab."}, status=503)
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            raise web.HTTPBadRequest(text="invalid JSON")
        changes = body.get("values") if isinstance(body, dict) else None
        if not isinstance(changes, dict):
            raise web.HTTPBadRequest(text="expected {\"values\": {...}}")
        if set(settingslib.ACCESS_KEYS) & changes.keys() and not await access.is_admin(req):
            same = all(monitor.opts.get(k) == changes[k] for k in settingslib.ACCESS_KEYS if k in changes)
            if not same:
                return web.json_response({"error": "Only Home Assistant admins can change who can make changes, messages or hints from Claude.",
                                          "errors": {k: "Only Home Assistant admins can change this"
                                                     for k in settingslib.ACCESS_KEYS if k in changes}}, status=403)
            changes = {k: v for k, v in changes.items() if k not in settingslib.ACCESS_KEYS}
        user = await access.who(req)
        try:
            result = await live.save(changes, user["display"] or "")
            if changes.get("multiboot_offer") is True:   # back on: on every device, those hidden one by one too
                monitor.boot.show_all()
        except ValueError as err:
            problems = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
            return web.json_response({"error": "Some settings need changing first.", "errors": problems}, status=400)
        except RuntimeError as err:
            return web.json_response({"error": f"Not saved: {err}"}, status=502)
        return web.json_response({"ok": True, **result, "values": settingslib.values(monitor.opts)})

    async def exceptions_remove(req):
        """Remove rows of the ignores and exceptions report (owner, 12 Dec): {"undo": [[...], ...]}, each a row's undo.
        Answers what was done and what wasn't (and why)."""
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        items = [u for u in body.get("undo") or [] if isinstance(u, list) and u and all(isinstance(x, str) for x in u)][:500]
        if not items:
            return web.json_response({"error": "nothing to remove"}, status=400)
        user = await access.who(req)
        who, admin = user.get("display") or "", await access.is_admin(req)
        done, failed, opt_drop = 0, [], {}
        rules_gone = set()
        for u in items:
            if u[0] == "opt" and len(u) == 3 and u[1] in ("agent_ignore", "agent_sfc_ignore", "secret_ignore_folders", "vuln_skip_os",
                                                          "vuln_skip_os_programs"):
                opt_drop.setdefault(u[1], set()).add(u[2])
            elif u[0] == "logrule" and len(u) >= 3:
                if "drop" in u[3:] and not admin:
                    failed.append({"undo": u, "why": "only Home Assistant admins can remove a rule that stops events being kept"})
                else:
                    rules_gone.add(u[2])
            else:
                why = await monitor.undo_exception(u, who)
                if why:
                    failed.append({"undo": u, "why": why})
                else:
                    done += 1
        if rules_gone:
            names = {k: h.name for k, h in monitor.hosts.items()}
            rules = monitor.log_rules()
            for r in rules:
                if r["id"] in rules_gone:
                    log.info("%s removed the log hide rule: %s", who or "someone", logsearch.rule_text(r, names))
                    done += 1
            monitor.agent_settings["log_hide"] = [r for r in rules if r["id"] not in rules_gone]
            monitor._save_agent_settings()
        if opt_drop:
            if not live:
                failed += [{"undo": ["opt", k, v], "why": "Settings can't be changed here; use the Configuration tab"} for k, vs in opt_drop.items() for v in vs]
            else:
                changes = {k: [x for x in monitor.opts.get(k) or [] if x not in vs] for k, vs in opt_drop.items()}
                try:
                    await live.save(changes, who)
                    done += sum(len(vs) for vs in opt_drop.values())
                except (ValueError, RuntimeError) as err:
                    failed += [{"undo": ["opt", k, v], "why": f"Settings not saved: {err}"} for k, vs in opt_drop.items() for v in vs]
        return web.json_response({"ok": not failed, "done": done, "failed": failed})

    async def acks_dismiss(req):
        """Dismiss acknowledged items from the Overview's list, or bring them back (undo)."""
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        items = [i for i in body.get("items") or [] if isinstance(i, list) and len(i) == 3 and all(isinstance(x, str) for x in i)][:500]
        if not items:
            return web.json_response({"error": "nothing to dismiss"}, status=400)
        user = await access.who(req)
        return web.json_response({"ok": True, "n": monitor.dismiss_acks(items, bool(body.get("undo")), user.get("display"))})

    async def voice_test(req):
        """Say a test announcement on the speakers in the dialog (saved or not), whatever the time."""
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        vals = body.get("values") if isinstance(body, dict) and isinstance(body.get("values"), dict) else {}
        vals = {k: v for k, v in vals.items() if k in ("voice_targets", "voice_tts")}
        cleaned, errors = settingslib.clean(vals)
        if errors:
            return web.json_response({"error": "Fix these first: " + "; ".join(f"{k}: {v}" for k, v in errors.items())}, status=400)
        targets = cleaned.get("voice_targets", monitor.opts.get("voice_targets")) or []
        if not targets:
            return web.json_response({"error": "Add a speaker first."}, status=400)
        old = monitor.opts.get("voice_tts")
        monitor.opts["voice_tts"] = cleaned.get("voice_tts", old)
        try:
            res = await monitor.announce("Rollcall: this is a test announcement. Alerts for the devices you choose will sound like this.", targets)
        finally:
            monitor.opts["voice_tts"] = old
        return web.json_response({"results": res})

    async def email_test(req):
        """Send a test email with the settings in the dialog (saved or not), so they can be tried first."""
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        vals = body.get("values") if isinstance(body, dict) and isinstance(body.get("values"), dict) else {}
        vals = {k: v for k, v in vals.items() if k.startswith(("email_", "smtp_", "m365_"))}
        cleaned, errors = settingslib.clean(vals)
        if errors:
            return web.json_response({"error": "Fix these first: " + "; ".join(f"{k}: {v}" for k, v in errors.items())}, status=400)
        opts = {**monitor.opts, **cleaned}
        user = await access.who(req)
        sections, summary = monitor.summary_sections()
        text = (f"This is a test from Rollcall, sent by {user['display'] or 'someone'} from the Settings.\n\n"
                f"{emaillib.describe(opts)}\n\n{summary}")
        page = emaillib._page("Rollcall test email", f"<p>This is a test from Rollcall, sent by {html_escape(user['display'] or 'someone')} from the Settings.</p>"
                              f"<p>{html_escape(emaillib.describe(opts))}</p>"
                              f"<p style='color:#4b5563'>{html_escape(summary)}</p>", str(opts.get("notification_url") or ""))
        try:
            await monitor.email.send("Rollcall test email", text + monitor.email._footer_text(), page, opts)
        except emaillib.EmailError as e:
            return web.json_response({"error": str(e)}, status=502)
        return web.json_response({"ok": True, "to": opts["email_to"]})

    # ---- Tools (owner, 12 Dec) -------------------------------------------------------------------------------------
    tool_runs: dict = {}          # who -> times of their recent runs (rate limit)
    TOOL_RATE = (30, 60)          # 30 runs a minute each
    TOOLS_FOR_EDITORS = ("subnet", "mac")   # send nothing anywhere: editors may use these; the rest, admins

    async def tools_info(req):
        wake = [{"key": h.key, "name": h.name, "ip": h.ip or h.host, "macs": macs, "set": bool((monitor.agent_settings["hosts"].get(h.key) or {}).get("wol_mac"))}
                for h in sorted(monitor.hosts.values(), key=lambda x: x.name.lower()) if not h.removed and not monitor.is_vm(h)
                for macs in [monitor.wake_macs(h)]]
        return web.json_response({"sources": monitor.tool_sources(), "admin": await access.is_admin(req), "wake": wake,
                                  "oui_age": monitor.oui.age(), "log_level": monitor.opts.get("log_level", "info")})

    async def tools_allow(req):
        """Let Tools run from a device's agent service, or stop them (admins)."""
        body = await _json_body(req)
        h = monitor.hosts.get(str(body.get("key") or ""))
        if not h or not h.agent_id:
            return web.json_response({"error": "not a device with an agent"}, status=400)
        on = body.get("on") is True
        hs = monitor.agent_settings["hosts"].setdefault(h.key, {})
        if on:
            hs["tools"] = True
        else:
            hs.pop("tools", None)
        monitor._save_agent_settings()
        user = await access.who(req)
        log.info("%s %s Tools from %s", user["display"] or "someone", "allowed" if on else "stopped", h.name)
        await monitor.live_run(h, force=True)   # its next run takes the new setting to its agent service
        return web.json_response({"ok": True, "sources": monitor.tool_sources()})

    def _tool_relay_snmp(rh: Host, ws):
        port = int(os.environ.get("PM_SNMP_PORT", "161"))

        def make(host):
            async def send(packet: bytes, timeout: float) -> bytes | None:
                r = await monitor.probe_via(rh, ws, {"kind": "udp", "host": host, "port": port,
                                                      "data": base64.b64encode(packet).decode()}, timeout)
                if r is None:
                    raise snmplib.SnmpError(f"{rh.name} didn't answer")
                if not r["ok"]:
                    if "not a port this relay" in (r.get("detail") or ""):
                        raise snmplib.SnmpError(tool_relay_detail(r, rh.name))
                    return None
                try:
                    return base64.b64decode(r.get("data") or "", validate=True) or None
                except ValueError:
                    return None
            return send
        return make

    async def tools_run(req):
        body = await _json_body(req)
        tool = str(body.get("tool") or "")
        if tool not in ("ping", "trace", "port", "web", "snmp", "wake", "lookup", "rdns", "whois", "subnet", "mac"):
            return web.json_response({"error": "not a tool"}, status=400)
        user = await access.who(req)
        who = user["display"] or "someone"
        if tool not in TOOLS_FOR_EDITORS and not await access.is_admin(req):
            return web.json_response({"error": "Only Home Assistant admins can run tools that send anything on the network."}, status=403)
        now = time.time()
        recent = [t for t in tool_runs.get(who, []) if now - t < TOOL_RATE[1]]
        if len(recent) >= TOOL_RATE[0]:
            return web.json_response({"error": "That's a lot of tools in a minute; give it a moment."}, status=429)
        tool_runs[who] = recent + [now]
        src = str(body.get("from") or "")
        rh = ws = None
        if src and tool not in TOOLS_FOR_EDITORS + ("lookup", "rdns", "whois"):
            rh = monitor.hosts.get(src)
            if not rh:
                return web.json_response({"error": "that device has gone"}, status=400)
            if not monitor.answers_probes(rh):
                return web.json_response({"error": f"Tools aren't allowed from {rh.name}: allow them first"}, status=400)
            ws = monitor.live_ws_for(rh)
            if ws is None:
                return web.json_response({"error": f"{rh.name}'s agent service isn't connected just now"}, status=400)
        sess = monitor.ha.session
        target = str(body.get("target") or "").strip()
        try:
            if tool == "ping":
                host = toolslib.clean_host(target)
                if rh:
                    r = await monitor.probe_via(rh, ws, {"kind": "ping", "host": host, "count": max(1, min(5, int(body.get("count") or 4)))}, 15)
                    out = {"ok": False, "detail": f"{rh.name} didn't answer"} if r is None else {**r, "detail": tool_relay_detail(r, rh.name)}
                else:
                    out = await toolslib.ping(host, int(body.get("count") or 4))
            elif tool == "trace":
                host = toolslib.clean_host(target)
                if rh:
                    r = await monitor.probe_via(rh, ws, {"kind": "trace", "host": host, "hops": 30}, 60)
                    out = {"ok": False, "detail": f"{rh.name} didn't answer"} if r is None else {**r, "detail": tool_relay_detail(r, rh.name)}
                else:
                    out = await toolslib.trace(host)
            elif tool == "port":
                host, port_no = toolslib.clean_host(target), int(body.get("port") or 0)
                if not 0 < port_no < 65536:
                    raise ValueError("a port is 1 to 65535")
                if rh:
                    r = await monitor.probe_via(rh, ws, {"kind": "tcp", "host": host, "port": port_no}, 8)
                    out = {"ok": False, "detail": f"{rh.name} didn't answer"} if r is None else {**r, "detail": tool_relay_detail(r, rh.name)}
                else:
                    out = await toolslib.port(host, port_no)
            elif tool == "web":
                if rh:
                    url = target if re.match(r"^https?://", target, re.I) else "https://" + target
                    r = await monitor.probe_via(rh, ws, {"kind": "http", "url": url[:2000]}, 15)
                    out = {"ok": False, "detail": f"{rh.name} didn't answer"} if r is None else {**r, "url": url, "detail": tool_relay_detail(r, rh.name)}
                else:
                    out = await toolslib.web(sess, target)
            elif tool == "snmp":
                host = toolslib.clean_host(target)
                known = next((h for h in monitor.hosts.values() if host in (h.host, h.ip)), None)
                community = str(body.get("community") or "") or (known.snmp_community if known and known.snmp_community else "public")
                relay = _tool_relay_snmp(rh, ws)(host) if rh else None
                out = await toolslib.snmp(host, community[:100], str(body.get("oid") or ""), 1 if str(body.get("version")) == "1" else 2, relay)
            elif tool == "wake":
                mac = toolslib.clean_mac(body.get("mac"))
                bc = str(body.get("broadcast") or "").strip()
                if rh:
                    if not bc:
                        nets = monitor.agent_networks(rh)
                        bc = str(ipaddress.ip_network(nets[0]).broadcast_address) if nets else "255.255.255.255"
                    out = await monitor.wake(mac, {"via": rh.key, "name": rh.name, "broadcast": bc})
                else:
                    out = await toolslib.wake(mac, bc or "255.255.255.255")
            elif tool == "lookup":
                name = target.rstrip(".")
                if not name or len(name) > 253 or any(c.isspace() or c in "/:@" for c in name):
                    raise ValueError("a name, e.g. mail.example.local (no http://, port or spaces)")
                r = await asyncio.to_thread(emaillib.lookup, name)
                out = {"ok": not r.get("error"), **r, "resolver": emaillib.resolver_settings(),
                       "detail": ", ".join(r.get("addresses") or []) or r.get("error") or ""}
            elif tool == "rdns":
                out = await toolslib.reverse_dns(target)
            elif tool == "whois":
                out = await toolslib.whois(sess, target)
            elif tool == "subnet":
                out = {"ok": True, **toolslib.subnet(target, [{"key": h.key, "name": h.name, "ip": h.ip or h.host}
                                                               for h in monitor.hosts.values() if not h.removed])}
            elif tool == "mac":
                mac = toolslib.clean_mac(target)
                why = await monitor.oui.ensure(sess)
                kind = toolslib.mac_kind(mac)
                maker = "" if kind else monitor.oui.lookup(mac)
                mine = [{"key": h.key, "name": h.name} for h in monitor.hosts.values() if not h.removed and mac in monitor.wake_macs(h)]
                out = {"ok": bool(maker), "mac": mac, "maker": maker, "kind": kind, "devices": mine,
                       "detail": maker or kind or why or "not in the IEEE's list"}
            else:
                return web.json_response({"error": "not a tool"}, status=400)
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        log.info("%s ran %s %s%s: %s", who, tool, target[:120] if tool not in ("wake", "mac") else (body.get("mac") or target),
                 f" from {rh.name}" if rh else "", str(out.get("detail") or "")[:160])
        return web.json_response({"tool": tool, "from": rh.name if rh else "Rollcall", **out})

    async def host_wake(req):
        """Wake a device that's off (edit rights): its MAC, through Rollcall or an agent service on its network."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        macs = monitor.wake_macs(h)
        if not macs:
            return web.json_response({"error": f"Rollcall doesn't know {h.name}'s MAC address. Set it in Manage → Tools → Wake-on-LAN."}, status=400)
        routes = await monitor.wake_routes(h.ip or h.host, skip=h.key)
        if isinstance(routes, dict):
            return web.json_response({"error": f"Can't reach {h.name}'s network: {routes['error']}"}, status=400)
        user = await access.who(req)
        # From Rollcall and from computers on the same network at once (1.134): one may get through where another doesn't
        got = await asyncio.gather(*(monitor.wake(m, rt) for rt in routes for m in macs))
        sent, failed = [], []
        for i, rt in enumerate(routes):
            res = got[i * len(macs):(i + 1) * len(macs)]
            (sent if any(r.get("ok") for r in res) else failed).append(
                (rt["name"], "; ".join(str(r.get("detail") or "") for r in res)))
        ok = bool(sent)
        names = [n for n, _d in sent] or [n for n, _d in failed]
        via = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
        detail = "; ".join(f"{n}: {d}" if len(routes) > 1 else d for n, d in sent + failed if d)
        log.info("%s woke %s (%s) through %s: %s", user["display"] or "someone", h.name, ", ".join(macs), via, detail)
        monitor.exc_note(f"wake|{h.key}", user["display"], True)
        # Kept on the device, so its details still say who woke it, when and from where after a reload (1.134)
        last = {"at": int(time.time()), "by": (user["display"] or "")[:100], "ok": ok,
                "sent": [n for n, _d in sent][:5], "failed": [n for n, _d in failed][:5]}
        monitor.agent_settings["hosts"].setdefault(h.key, {})["last_wake"] = last
        monitor._save_agent_settings()
        return web.json_response({"ok": ok, "via": via, "sent": [n for n, _d in sent], "failed": [n for n, _d in failed],
                                  "macs": macs, "detail": detail, "last_wake": last}, status=200 if ok else 502)

    async def host_wake_mac(req):
        """Remember the MAC to wake a device with (blank: back to what its agent reports)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        hs = monitor.agent_settings["hosts"].setdefault(h.key, {})
        if str(body.get("mac") or "").strip():
            try:
                hs["wol_mac"] = toolslib.clean_mac(body.get("mac"))
            except ValueError as err:
                return web.json_response({"error": str(err)}, status=400)
        else:
            hs.pop("wol_mac", None)
        monitor._save_agent_settings()
        return web.json_response({"ok": True, "macs": monitor.wake_macs(h)})

    async def name_lookup(req):
        """Settings > Troubleshooting: what Rollcall's own container makes of a name, and how long it took."""
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        name = str((body or {}).get("name") or "").strip().rstrip(".")
        if not name or len(name) > 253 or any(c.isspace() or c in "/:@" for c in name):
            return web.json_response({"error": "Enter a name, e.g. mail.example.local (no http://, port or spaces)"}, status=400)
        r = await asyncio.to_thread(emaillib.lookup, name)
        log.info("Looked up %s: %s (%s s)", name, ", ".join(r["addresses"]) or r["error"], r["seconds"])
        return web.json_response({"name": name, **r, "resolver": emaillib.resolver_settings()})

    async def export_data(req):
        passphrase = ""
        if req.method == "POST":   # with the Configuration tab's passwords and keys, sealed with this
            passphrase = str((await _json_body(req)).get("passphrase") or "")
            if len(passphrase) < 10:
                return web.json_response({"error": "Choose a passphrase of at least 10 characters"}, status=400)
        with monitor.io.doing("an export"):
            data = await asyncio.to_thread(make_backup, os.environ.get("PM_VERSION"), passphrase)
            if passphrase:   # the whole export locked with it, not just the secrets (1.140, owner 22 Dec)
                data = await asyncio.to_thread(exportcrypt.lock, data, passphrase)
        name = time.strftime("rollcall-export-%Y%m%d-%H%M") + (".rcx" if passphrase else ".zip")
        log.info("Exported data (%d KB%s)", len(data) // 1024, ", locked with a passphrase" if passphrase else "")
        return web.Response(body=data, content_type="application/octet-stream" if passphrase else "application/zip",
                            headers={"Content-Disposition": f'attachment; filename="{name}"'})

    # Home Assistant's ingress proxy refuses large request bodies (HTTP 413), so the
    # dashboard uploads an export in pieces and then asks for it to be imported.
    upload_dir = DB_PATH.parent / "uploads"

    def _upload_path(req) -> Path:
        uid = req.query.get("upload", "")
        if not re.match(r"^[a-z0-9]{8,32}$", uid):
            raise web.HTTPBadRequest(text=json.dumps({"error": "bad upload id"}), content_type="application/json")
        return upload_dir / f"{uid}.zip"

    async def import_chunk(req):
        path = _upload_path(req)
        try:
            offset = int(req.query.get("offset", "-1"))
        except ValueError:
            offset = -1
        data = await req.read()
        upload_dir.mkdir(parents=True, exist_ok=True)
        for old in upload_dir.glob("*.zip"):  # tidy abandoned uploads
            if time.time() - old.stat().st_mtime > 3600 and old != path:
                old.unlink(missing_ok=True)
        size = path.stat().st_size if path.exists() else 0
        if offset != size:
            return web.json_response({"error": f"piece out of order (have {size} bytes, got offset {offset})", "size": size}, status=409)
        room = restore_room()
        if size + len(data) > room:
            path.unlink(missing_ok=True)
            return web.json_response({"error": _too_large(size + len(data), room)}, status=400)
        def append():
            with open(path, "ab") as f:
                f.write(data)
        await asyncio.to_thread(append)  # off the event loop (review F14)
        return web.json_response({"size": size + len(data)})

    async def import_data(req):
        # The export is read from a file, never whole into memory (review F11): a Raspberry Pi has little to spare
        if req.query.get("upload"):
            path = _upload_path(req)
            if not path.exists():
                return web.json_response({"error": "Upload not found; try again"}, status=400)
        else:
            upload_dir.mkdir(parents=True, exist_ok=True)
            path = upload_dir / f"direct-{secrets.token_hex(8)}.zip"
            written = 0
            with open(path, "wb") as f:
                async for piece in req.content.iter_chunked(1024 * 1024):
                    written += len(piece)
                    if written > restore_room():
                        f.close()
                        path.unlink(missing_ok=True)
                        return web.json_response({"error": _too_large(written, restore_room())}, status=400)
                    await asyncio.to_thread(f.write, piece)
        # A locked export (1.140): unlocked with its passphrase into a file beside it first, a piece at a time
        staged_from = path
        if await asyncio.to_thread(exportcrypt.is_locked, path):
            staged_from = path.with_name(path.stem + "-open.zip")
            try:
                await asyncio.to_thread(exportcrypt.unlock_file, path, staged_from,
                                        unquote(req.headers.get("X-Rollcall-Passphrase", "")), restore_room())
            except ValueError as err:
                path.unlink(missing_ok=True)
                return web.json_response({"error": str(err)}, status=400)
        try:
            manifest = await asyncio.to_thread(stage_restore, staged_from)
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        finally:
            path.unlink(missing_ok=True)
            staged_from.unlink(missing_ok=True)
        log.info("Import staged (%s hosts, %s agents, exported from version %s); restarting to apply it",
                 manifest.get("hosts"), manifest.get("agents"), manifest.get("addon_version"))
        # Passwords and keys, if the export has them sealed: opened with the passphrase before anything changes
        sealed, secrets_note, restore_enrol_key = {}, None, None
        if (RESTORE_DIR / "sealed.json").exists():   # 1.132 on: keys, device passwords and the Configuration tab's
            passphrase = unquote(req.headers.get("X-Rollcall-Passphrase", ""))
            if passphrase:
                try:
                    opened = await asyncio.to_thread(open_blob, (RESTORE_DIR / "sealed.json").read_bytes(), passphrase)
                except ValueError as err:
                    shutil.rmtree(RESTORE_DIR, ignore_errors=True)
                    return web.json_response({"error": str(err)}, status=400)
                for name, data in opened["files"].items():
                    privfile.write(RESTORE_DIR / name, data)
                if opened["hosts"] and (RESTORE_DIR / "hosts.json").exists():
                    entries = json.loads((RESTORE_DIR / "hosts.json").read_text())
                    privfile.write(RESTORE_DIR / "hosts.json", json.dumps(merge_host_secrets(entries, opened["hosts"]), indent=2))
                sealed = opened["options"]
                restore_enrol_key = opened["enrol_key"]
                if not sealed:
                    secrets_note = "keys and device passwords restored"
            else:
                secrets_note = ("not restored (the export has them, locked: enter its passphrase to bring them over). "
                                "This install's own keys and device passwords are kept")
            (RESTORE_DIR / "sealed.json").unlink(missing_ok=True)
        elif (RESTORE_DIR / "secrets.json").exists():
            passphrase = unquote(req.headers.get("X-Rollcall-Passphrase", ""))
            if passphrase:
                try:
                    sealed = await asyncio.to_thread(open_secrets, (RESTORE_DIR / "secrets.json").read_bytes(), passphrase)
                except ValueError as err:
                    shutil.rmtree(RESTORE_DIR, ignore_errors=True)   # nothing's been changed: try again with the right one
                    return web.json_response({"error": str(err)}, status=400)
            else:
                secrets_note = "not restored (the export has them, locked: enter its passphrase to bring them over)"
        # The enrolment key (1.140, review R1): exports from 1.140 on have it only sealed. Without it (no passphrase, or
        # an export without one), this install keeps its own; installers made before then won't enrol new devices.
        if (RESTORE_DIR / "agents.json").exists():
            try:
                ag = json.loads((RESTORE_DIR / "agents.json").read_text())
                if isinstance(ag, dict) and (restore_enrol_key or not ag.get("enrol_key")):
                    ag["enrol_key"] = restore_enrol_key or (monitor.agents.enrol_key if monitor.agents else secrets.token_urlsafe(24))
                    privfile.write(RESTORE_DIR / "agents.json", json.dumps(ag, indent=2))
            except (OSError, ValueError):
                pass
        options_note = None
        to_apply = {}
        if req.query.get("options") == "1" and (RESTORE_DIR / "options.json").exists():
            to_apply.update(json.loads((RESTORE_DIR / "options.json").read_text()))
        to_apply.update(sealed)
        applied = await monitor.ha.restore_options(to_apply) if to_apply else None
        if req.query.get("options") == "1" and (RESTORE_DIR / "options.json").exists():
            options_note = applied
        if sealed:
            secrets_note = f"{len(sealed)} restored" if applied == "applied" else f"not restored ({applied})"
        restarting = await monitor.ha.restart_self()
        return web.json_response({"ok": True, "manifest": manifest, "restarting": restarting, "options": options_note,
                                  "secrets": secrets_note})

    async def offline_status(req):
        wm = {}
        try:
            wm = json.loads(WINGET_PATH.with_suffix(".json").read_text())
        except (OSError, ValueError):
            pass
        vi = monitor.vulnfeeds.info
        return web.json_response({"offline": monitor.offline(), "bundle": monitor.offline_bundle(),
                                  "vulns": {"msrc_at": vi.get("msrc_at"), "kev_at": vi.get("kev_at"), "osv_at": vi.get("osv_at"),
                                            "msrc_months": vi.get("msrc_months"), "osv_releases": vi.get("osv_releases")},
                                  "winget": {"fetched": wm.get("fetched"), "packages": len(monitor.winget.packages) if monitor.winget else 0},
                                  "badlist": {"ips": len(monitor.__dict__.get("badlist") or {}), "hashes": len(monitor.__dict__.get("badhashes") or {}),
                                              "at": max([int(v.get("at") or 0) for v in (monitor.__dict__.get("badlist_info") or {}).values() if isinstance(v, dict)] or [0]) or None}})

    async def offline_export(req):
        upload_dir.mkdir(parents=True, exist_ok=True)
        path = upload_dir / f"offline-{secrets.token_hex(8)}.zip"
        user = await access.who(req)
        wm = {}
        try:
            wm = json.loads(WINGET_PATH.with_suffix(".json").read_text())
        except (OSError, ValueError):
            pass
        try:
            with monitor.io.doing("an offline data export"):
                m = await asyncio.to_thread(offlib.export_bundle, path, VULN_DIR, WINGET_PATH, wm, os.environ.get("PM_VERSION") or "", BADLIST_PATH)
        except OSError as err:
            path.unlink(missing_ok=True)
            return web.json_response({"error": f"Couldn't make the bundle: {err}"}, status=500)
        log.info("Offline data bundle exported by %s", user.get("display") or "someone")
        name = "rollcall-offline-data-" + time.strftime("%Y-%m-%d", time.gmtime(m["made"])) + ".zip"
        resp = web.FileResponse(path, headers={"Content-Disposition": f'attachment; filename="{name}"', "Content-Type": "application/zip"})
        asyncio.get_running_loop().call_later(600, lambda: path.unlink(missing_ok=True))
        return resp

    async def offline_import(req):
        path = _upload_path(req)
        if not req.query.get("upload") or not path.exists():
            return web.json_response({"error": "Upload not found; try again"}, status=400)
        user = await access.who(req)
        try:
            info = await monitor.import_offline(path, user.get("display"))
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        finally:
            path.unlink(missing_ok=True)
        return web.json_response({"ok": True, "bundle": info})

    async def ha_entities(req):
        """Home Assistant sensors for the Edit dialog's search, best matches first."""
        q = (req.query.get("q") or "").strip().lower()
        states = await monitor.ha.get_json("/states")
        if not isinstance(states, list):
            return web.json_response({"error": "Couldn't read Home Assistant's entities", "entities": []})
        words = [w for w in re.split(r"[\s_.\-]+", q) if w]
        out = []
        for st in states:
            eid = str(st.get("entity_id") or "")
            if not eid.startswith(("sensor.", "binary_sensor.")) or eid.startswith("sensor.ping_monitor_"):
                continue
            attrs = st.get("attributes") or {}
            name = str(attrs.get("friendly_name") or eid)
            hay = (eid + " " + name).lower().replace("_", " ")
            if words and not all(w in hay for w in words):
                continue
            score = sum(k in hay for k in ("cpu", "memory", "temperature", "uptime", "load"))
            out.append({"entity_id": eid, "name": name, "state": st.get("state"),
                        "unit": attrs.get("unit_of_measurement") or "", "score": score})
        out.sort(key=lambda e: (-e["score"], e["entity_id"]))
        return web.json_response({"entities": out[:60], "total": len(out)})

    async def ha_devices(req):
        """Home Assistant devices for the Edit dialog's "link a device" search."""
        q = (req.query.get("q") or "").strip().lower()
        reg = await monitor.ha.registry()
        if reg is None:
            return web.json_response({"error": "Couldn't read Home Assistant's devices", "devices": []})
        words = [w for w in re.split(r"[\s_.\-]+", q) if w]
        out = []
        for dev_id, dev in reg["devices"].items():
            ents = reg["entities"].get(dev_id, [])
            if not ents or dev.get("disabled_by"):
                continue
            name = dev.get("name_by_user") or dev.get("name") or ""
            platforms = sorted({e.get("platform") or "" for e in ents} - {""})
            hay = " ".join([name, dev.get("manufacturer") or "", dev.get("model") or "", " ".join(platforms)]).lower().replace("_", " ")
            if words and not all(w in hay for w in words):
                continue
            out.append({"id": dev_id, "name": name, "manufacturer": dev.get("manufacturer") or "", "model": dev.get("model") or "",
                        "integration": hadevice.integration_name(platforms), "entities": len(ents),
                        "known": any(p in hadevice.KNOWN for p in platforms)})
        out.sort(key=lambda d: (not d["known"], d["name"].lower()))
        return web.json_response({"devices": out[:50], "total": len(out)})

    async def host_ha(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        return web.json_response({"name": h.name, "device_id": h.ha_device, "device_name": h.ha_device_name, "more": h.ha_more, "data": h.ha_data})

    async def host_ha_action(req):
        """Press a button or turn a switch on or off on the device linked to this device. Only its
        own buttons and switches, as Rollcall last read them, can be used."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        eid, action = str(body.get("entity_id") or ""), str(body.get("action") or "")
        ent = next((e for e in ((h.ha_data or {}).get("entities") or []) if e.get("entity_id") == eid), None)
        allowed = {"button": ("press",), "switch": ("turn_on", "turn_off")}
        domain = eid.split(".", 1)[0]
        if not ent or action not in allowed.get(domain, ()):
            raise web.HTTPBadRequest(text=json.dumps({"error": "That control isn't on this device"}), content_type="application/json")
        user = await access.who(req)
        err = await monitor.ha.run_service(domain, action, {"entity_id": eid})
        log.info("%s: %s %s %s%s", h.name, user["display"] or "someone", action.replace("_", " "), eid, f" failed: {err}" if err else "")
        if err:
            return web.json_response({"error": err}, status=502)
        h.next_due = 0  # read it again soon so the new state shows
        return web.json_response({"ok": True})

    async def views_get(_req):
        return web.json_response({"views": load_views()})

    async def views_put(req):
        try:
            body = await req.json()
            views = clean_views(body.get("views") if isinstance(body, dict) else None)
        except (json.JSONDecodeError, ValueError) as err:
            msg = str(err) if isinstance(err, ValueError) and not isinstance(err, json.JSONDecodeError) else "Invalid JSON"
            return web.json_response({"error": msg}, status=400)
        save_views(views)
        log.info("Saved %d dashboard tab(s)", len(views))
        return web.json_response({"views": views})

    async def host_details(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        user = await access.who(req)
        d = monitor.details(h, include_security=user["can_edit"])
        # The names of the addresses failed sign-ins came from (owner, 25 Dec), by a reverse DNS lookup, cached
        try:
            tops = [t for x in ((d.get("history") or {}).get("failed_logons") or []) for t in (x.get("top") or []) if isinstance(t, dict)]
            names = await monitor.ptr_names([t.get("source") for t in tops])
            for t in tops:
                if names.get(t.get("source")):
                    t["source_name"] = names[t["source"]]
        except Exception as err:  # noqa: BLE001
            log.debug("Reverse lookups for failed sign-ins: %s", err)
        return web.json_response(d)

    async def agent_ignore(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        try:
            item = agentlib.clean_ignore_item(body.get("kind"), body.get("value"))
        except (ValueError, AttributeError) as err:
            return web.json_response({"error": str(err)}, status=400)
        scope = "all" if body.get("scope") == "all" else "host"
        user = await access.who(req)
        await monitor.set_ignore(h, item, scope, bool(body.get("remove")), user.get("display"))
        return web.json_response({"ok": True, "item": item, "scope": scope})

    async def host_merge(req):
        """Move the agent from another entry for the same device onto this one, and remove that entry."""
        h = monitor.hosts.get(req.match_info["key"])
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        other = monitor.hosts.get(str(body.get("from") or ""))
        if not h or not other or other is h:
            raise web.HTTPNotFound()
        if monitor.same_computer(h) is not other:
            return web.json_response({"error": f"{other.name} doesn't look like the same device as {h.name}"}, status=400)
        user = await access.who(req)
        try:
            await monitor.merge_agent_into(h, other, user.get("display"))
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        return web.json_response({"ok": True})

    async def agent_sec_filter(req):
        """Add, remove or widen a security filter (events that match don't alert)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        action = body.get("action")
        if action not in ("add", "remove", "promote"):
            return web.json_response({"error": "action must be add, remove or promote"}, status=400)
        scope = "all" if body.get("scope") == "all" else "host"
        user = await access.who(req)
        try:
            flt = agentlib.clean_sec_filter(body.get("filter")) if action == "add" else None
            done = await monitor.set_sec_filter(h, action, scope, flt, str(body.get("id") or ""), user.get("display"))
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        if not done:
            return web.json_response({"error": "That filter isn't there any more"}, status=404)
        return web.json_response({"ok": True, "filter": done})

    async def search_view(req):
        """GET /api/search?q=: devices matching on anything Rollcall knows about them (1.144), and where."""
        q = req.query.get("q", "")
        return web.json_response({"q": q, "hits": await asyncio.to_thread(monitor.search_all, q)})

    async def alert_ack(req):
        """Acknowledge a device's open red alerts (as the phone notification's button does): no escalation (1.144)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        user = await access.who(req)
        n = await monitor.ack_alerts(monitor.alerts_open.for_device(h.key), user.get("display") or "someone")
        return web.json_response({"ok": True, "acknowledged": n})

    async def agent_ack(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        kind = body.get("kind")
        user = await access.who(req)
        if kind == "check":  # any other check, until it gets worse or clears
            try:
                await monitor.acknowledge_check(h, str(body.get("check") or ""), user.get("display"), bool(body.get("undo")))
            except ValueError as e:
                return web.json_response({"error": str(e)}, status=400)
            return web.json_response({"ok": True})
        if kind not in TIME_ACK_KINDS:
            return web.json_response({"error": "kind must be check, " + ", ".join(TIME_ACK_KINDS)}, status=400)
        await monitor.acknowledge(h, kind, user.get("display"), bool(body.get("undo")))
        return web.json_response({"ok": True})

    async def agent_backup_ack(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        key = str(body.get("id") or "")
        if not key or len(key) > 200:
            return web.json_response({"error": "invalid job"}, status=400)
        user = await access.who(req)
        what = "overdue" if body.get("what") == "overdue" else "warning"
        if not await monitor.ack_backup_job(h, key, user.get("display"), body.get("undo") is True, what):
            return web.json_response({"error": "that job has no warning to acknowledge in the last report"}, status=404)
        return web.json_response({"ok": True})

    async def agent_backup_manual(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        key = str(body.get("id") or "")
        if not key or len(key) > 200:
            return web.json_response({"error": "invalid job"}, status=400)
        user = await access.who(req)
        if not await monitor.manual_backup_job(h, key, body.get("on") is True, user.get("display")):
            return web.json_response({"error": "that job isn't in the last report"}, status=404)
        return web.json_response({"ok": True})

    async def host_ip_change(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        action, addr = body.get("action"), str(body.get("address") or "")[:45]
        if action not in ("accept", "keep"):
            return web.json_response({"error": "action is accept or keep"}, status=400)
        user = await access.who(req)
        if not await monitor.resolve_ip_change(h, action, addr, user.get("display")):
            return web.json_response({"error": "that address change isn't waiting any more"}, status=404)
        return web.json_response({"ok": True, "host": h.host})

    async def exceptions(req):
        """The ignores and exceptions report: everything switched off, ignored or acknowledged."""
        return web.json_response({"rows": monitor.exceptions_report(), "now": time.time()})

    async def action1_status(req):
        """Action1: whether it can be read, and the devices either side doesn't know."""
        return web.json_response(monitor.action1_status())

    async def action1_now(req):
        """Read Action1 now (Settings, Check now)."""
        if not monitor.a1_on():
            return web.json_response({"error": "Set the region, client ID and secret first (and save)."}, status=400)
        if await monitor.a1_read():
            for h in list(monitor.hosts.values()):
                if h.agent_id and h.agent_report:
                    await monitor.reevaluate(h)
        return web.json_response(monitor.action1_status())

    async def agent_watch(req):
        """Watch a service on just this device: {name, watch: true|false}."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        name = body.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 120 or not name.isprintable():
            return web.json_response({"error": "a service name, up to 120 characters"}, status=400)
        user = await access.who(req)
        await monitor.set_watch(h, name.strip(), body.get("watch") is not False, user.get("display"))
        return web.json_response({"ok": True, "watch": (monitor.agent_settings["hosts"].get(h.key) or {}).get("watch") or []})

    async def agent_sfc(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        mode = body.get("mode")
        if mode is not None and mode not in ("default", "on", "off"):
            return web.json_response({"error": "mode is default, on or off"}, status=400)
        dism = body.get("dism") if isinstance(body.get("dism"), bool) else None
        repair = body.get("repair") is True
        ign, unign = body.get("ignore"), body.get("unignore")
        for v in (ign, unign):
            if v is not None and (not isinstance(v, str) or not v.strip() or len(v) > 200 or "\n" in v):
                return web.json_response({"error": "a file name, up to 200 characters"}, status=400)
        if ign or unign:
            user = await access.who(req)
            await monitor.set_sfc(h, None, None, False, user.get("display"), ignore=ign and ign.strip(), unignore=unign and unign.strip())
            return web.json_response({"ok": True})
        if repair:
            # Only for a Windows agent new enough, and only when its last check found something to repair
            ag = monitor.agents.agents.get(h.agent_id) if h.agent_id else None
            sf = (((h.agent_report or {}).get("checks") or {}).get("sfc")) or {}
            dm = (sf.get("dism") or {}).get("state")
            if not ag or ag.get("os_family") not in (None, "windows") or ag.get("agent_kind") == "sh":
                return web.json_response({"error": "only a Windows agent can repair system files"}, status=400)
            if not actlib.agent_can(ag):
                return web.json_response({"error": f"Can't repair yet: {actlib.needs(ag)}"}, status=400)
            if sf.get("state") == "running":
                return web.json_response({"error": "a check or repair is already running"}, status=409)
            left = [f for f in sf.get("files") or [] if not agentlib.sfc_ignored(f, monitor.opts.get("agent_sfc_ignore"),
                                                                                 ((monitor.agent_settings["hosts"].get(h.key) or {}).get("sfc") or {}).get("ignore"))]
            only_ign = (sf.get("state") == "violations" and bool(sf.get("files")) and (sf.get("count") or 0) <= len(sf.get("files") or [])
                        and not left)   # with no file named, Windows still found something: Repair stays on offer
            if (sf.get("state") != "violations" or only_ign) and dm not in ("repairable", "not_repairable", "no_source"):
                return web.json_response({"error": "the last check found nothing to repair"}, status=400)
        user = await access.who(req)
        await monitor.set_sfc(h, mode, dism, body.get("run_now") is True, user.get("display"), repair=repair)
        return web.json_response({"ok": True})

    async def agent_service(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        mode = body.get("mode")
        if mode not in ("default", "on", "off"):
            return web.json_response({"error": "mode is default, on or off"}, status=400)
        ag = monitor.agents.agents.get(h.agent_id) if h.agent_id else None
        if not ag or ag.get("os_family") not in (None, "windows", "linux") or ag.get("agent_kind") == "sh":
            return web.json_response({"error": "only a Windows or Linux agent can run the agent service"}, status=400)
        user = await access.who(req)
        monitor.set_service(h, mode, user.get("display"))
        return web.json_response({"ok": True, "service": monitor.service_config({**ag, "host_key": h.key})})

    async def checklist_get(req):
        return web.json_response(cklib.view(monitor, monitor.agent_settings.get("checklist_skip"), os.environ.get("PM_VERSION")))

    async def checklist_skip(req):
        """Not needed (or Show again) for one item of Get more from Rollcall."""
        try:
            body = await req.json()
        except ValueError:
            raise web.HTTPBadRequest(text="not JSON")
        ids = {i["id"] for i in cklib.items(monitor)}
        if not isinstance(body, dict) or body.get("id") not in ids:
            raise web.HTTPBadRequest(text="no such item")
        sk = [x for x in monitor.agent_settings.get("checklist_skip") or [] if x in ids and x != body["id"]]
        if body.get("skip", True):
            sk.append(body["id"])
        monitor.agent_settings["checklist_skip"] = sk
        monitor._save_agent_settings()
        return web.json_response(cklib.view(monitor, sk, os.environ.get("PM_VERSION")))

    async def whats_new_seen(req):
        wn = getattr(monitor, "whats_new", None)
        user = await access.who(req)
        if wn:
            await asyncio.to_thread(wn.mark_seen, user["id"])
        return web.json_response({"ok": True})

    async def changelog(req):
        wn = getattr(monitor, "whats_new", None)
        user = await access.who(req)
        text = wn.changelog_text() if wn else ""
        return web.json_response({"text": text, "version": os.environ.get("PM_VERSION") or None,
                                  "last_seen": wn.last_seen(user["id"]) if wn else None})

    async def agent_backup_forget(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        key = str(body.get("id") or "")
        if not key or len(key) > 200:
            return web.json_response({"error": "invalid job"}, status=400)
        if not await monitor.forget_backup_job(h, key, body.get("forget") is not False):
            return web.json_response({"error": "that job isn't in the last report"}, status=404)
        return web.json_response({"ok": True})

    async def software_top(req):
        return web.json_response({"top": monitor.software_top(10)})

    async def software_search(req):
        q = (req.query.get("q") or "").strip()
        if len(q) < 2 or len(q) > 100:
            return web.json_response({"error": "search for at least 2 characters"}, status=400)
        user = await access.who(req)
        return web.json_response({"results": monitor.software_search(q, include_security=user["can_edit"])})

    async def agent_secret_scan(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        mode = str(body.get("mode") or "default")
        if mode not in ("default", "on", "off"):
            return web.json_response({"error": "invalid setting"}, status=400)
        raw = body.get("paths") or []
        if isinstance(raw, str):
            raw = raw.splitlines()
        paths = []
        for p in raw if isinstance(raw, list) else []:
            p = str(p).strip()
            if not p:
                continue
            if len(p) > 260 or not p.isprintable() or not re.match(r"^(/|[A-Za-z]:\\|\\\\)", p):
                return web.json_response({"error": f"not a full folder path: {p[:80]}"}, status=400)
            if p not in paths:
                paths.append(p)
        if len(paths) > 20:
            return web.json_response({"error": "20 folders at most"}, status=400)
        try:
            hours = int(body.get("hours") or 24)
        except (TypeError, ValueError):
            hours = 0
        if not 1 <= hours <= 720:
            return web.json_response({"error": "how often must be 1 to 720 hours"}, status=400)
        user = await access.who(req)
        await monitor.set_secret_scan(h, mode, paths, hours, user["display"])
        return web.json_response({"ok": True})

    async def agent_nic(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        name = str(body.get("name") or "").strip()
        if not name or len(name) > 80 or not name.isprintable():
            return web.json_response({"error": "invalid adapter name"}, status=400)
        await monitor.set_nic_watch(h, name, body.get("watch") is True)
        return web.json_response({"ok": True})

    async def agent_disk(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        disk = str(body.get("disk") or "").strip()
        if not re.match(r"^([A-Za-z]:?\\?|/[^\x00-\x1f]{0,200})$", disk):
            return web.json_response({"error": "invalid disk"}, status=400)

        def num(v):
            if v in (None, ""):
                return None
            v = float(v)
            if not 0 <= v <= 95:
                raise ValueError("thresholds must be between 0 and 95%")
            return v
        try:
            warn, crit = num(body.get("warn")), num(body.get("crit"))
        except (TypeError, ValueError) as err:
            return web.json_response({"error": str(err) if "between" in str(err) else "thresholds must be numbers"}, status=400)
        if warn is not None and crit is not None and warn and crit > warn:
            return web.json_response({"error": "the red level can't be above the amber level"}, status=400)
        await monitor.set_disk(h, disk, warn, crit)
        return web.json_response({"ok": True})

    async def agent_resources(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        if not isinstance(body, dict):
            return web.json_response({"error": "expected an object"}, status=400)
        res = {}
        try:
            for k in ("mem_warn", "mem_crit", "cpu_warn"):
                v = body.get(k)
                if v not in (None, ""):
                    v = float(v)
                    if not 0 <= v <= 100:
                        raise ValueError
                    res[k] = int(v) if v.is_integer() else v
        except (TypeError, ValueError):
            return web.json_response({"error": "limits must be numbers from 0 to 100 (0 turns one off)"}, status=400)
        if res.get("mem_warn") and res.get("mem_crit") and res["mem_crit"] < res["mem_warn"]:
            return web.json_response({"error": "the red level can't be below the amber level"}, status=400)
        if body.get("off") is True:
            res["off"] = True
        await monitor.set_resources(h, res or None)
        return web.json_response({"ok": True})

    # -- Agents (admin) ---------------------------------------------------
    def _agent_row(a):
        h = monitor.hosts.get(a.get("host_key") or "")
        return {"id": a["id"], "hostname": a["hostname"], "fqdn": a.get("fqdn"), "ips": a.get("ips") or [],
                "os": a.get("os"), "version": a.get("agent_version"), "roles": a.get("roles") or [],
                "os_family": a.get("os_family") or "windows", "agent_kind": a.get("agent_kind"),
                "approved_at": a.get("approved_at"), "last_report": a.get("last_report"),
                "sent_to": a.get("sent_to"), "source_ip": a.get("source_ip"), "forwarded_for": a.get("forwarded_for"),
                "host_key": h.key if h else None, "host_name": h.name if h else None,
                **monitor.agent_side(a),
                "update_queued": a["id"] in (monitor.agent_settings.get("update_now") or []),
                "usign": bool(a.get("usign")),   # a router agent that can update itself (1.133)
                "sigcheck": bool(a.get("sigcheck")),   # ...and a firewall agent (1.133)
                # too old to check updates with Rollcall's key (review F5): only updated over HTTPS, or when allowed
                "too_old": actlib.too_old_to_update(a)}

    async def agents_list(_req):
        st = monitor.agents
        return web.json_response({
            "port": AGENT_PORT, "ssl": bool(monitor.opts.get("agent_ssl")),
            "stale_minutes": monitor.opts.get("agent_stale_minutes", 15),
            "key_hint": "…" + st.enrol_key[-4:],
            "agents": sorted((_agent_row(a) for a in st.agents.values()), key=lambda r: r["hostname"]),
            "pending": sorted(({k: p.get(k) for k in ("id", "hostname", "fqdn", "ips", "os", "agent_version",
                                                       "requested_at", "source_ip", "os_family")}
                               | {"replaces": bool(p.get("replaces")),
                                  # where the agent it would replace last reported from, to compare with the sender
                                  "replaces_from": (st.agents.get(p.get("replaces")) or {}).get("source_ip")
                                  or (st.agents.get(p.get("replaces")) or {}).get("enrolled_from")}
                               for p in st.pending.values()),
                              key=lambda r: r["requested_at"]),
            "latest_version": _script_version(),
            "latest_linux_version": _linux_script_version(), "latest_sh_version": _sh_script_version(), "latest_bsd_version": _sh_script_version(BSD_AGENT_SCRIPT),
            "latest_mac_version": _sh_script_version(MAC_AGENT_SCRIPT),
            "auto_update": {k: bool((monitor.agent_settings.get("auto_update") or {}).get(k)) for k in ("windows", "linux", "openwrt", "freebsd", "macos")},
            "rollout": {k: v for k, v in (monitor.agent_settings.get("rollout") or {}).items()
                        if v.get("version") == (_linux_script_version() if k == "linux" else _script_version())},
            "servers": monitor.agent_settings.get("servers") or {},
            "internal_networks": monitor.internal_networks(),
            "suggested_networks": await _suggested_networks(),
            "tls": _tls_info(),
        })

    def _tls_info() -> dict:
        rows = [a for a in monitor.agents.agents.values()] if monitor.agents else []
        rd = monitor.tls_readiness()  # judged by the port each report arrived on
        tp = getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT) or AGENT_HTTPS_PORT
        https = [a for a in rows if str(a.get("sent_to") or "").startswith("https://") and str(a.get("sent_to") or "").rstrip("/").endswith(f":{tp}")]
        plain = [a for a in rows if str(a.get("sent_to") or "").startswith("http://")]
        port = getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT)
        return {"on": AGENT_TLS.on, "builtin": monitor.tls_builtin(), "own_cert": bool(monitor.opts.get("agent_ssl")),
                "plain_http": AGENT_TLS.plain_http, "port": port or AGENT_HTTPS_PORT, "port_off": not port, "http_port": AGENT_PORT,
                "pin": AGENT_TLS.pin() if AGENT_TLS.on else "", "names": AGENT_TLS.names() if AGENT_TLS.on else [],
                "agents_https": len(rd["https"]), "agents_http": sorted(a.get("hostname") or "?" for a in plain),
                "readiness": rd,
                # moving to the authority with its own key (1.140, review R6)
                "ca_phase": AGENT_TLS.ca_phase if AGENT_TLS.on else "", "ca_waiting": monitor.ca_waiting()}

    async def agents_tls(req):
        """Turn Rollcall's own HTTPS for agents on or off, or plain HTTP off once agents have moved (admins only)."""
        body = await _json_body(req)
        user = await access.who(req)
        listener = getattr(monitor, "agent_listener", None)
        if not listener:
            return web.json_response({"error": "The agent port isn't running (see the log)"}, status=503)
        if monitor.opts.get("agent_ssl"):
            return web.json_response({"error": "The agent port already uses HTTPS with your own certificate (Settings → Agents → Agent port)"}, status=400)
        if body.get("ca_switch") is True:   # move to the new authority now, whoever still waits (review R6)
            if not AGENT_TLS.on or AGENT_TLS.ca_phase != "both":
                return web.json_response({"error": "Rollcall's HTTPS already uses its new authority"}, status=400)
            waiting = [w["name"] for w in monitor.ca_waiting()]
            await monitor.ca_check(force=True)
            log.info("%s moved agent HTTPS to the new authority; still to download again: %s", user["display"] or "an admin",
                     ", ".join(waiting) or "none")
            return web.json_response({"ok": True, "tls": _tls_info()})
        try:
            if "https" in body:
                on = body["https"] is True
                if on:
                    await asyncio.to_thread(AGENT_TLS.ensure_cert, monitor.tls_hosts())
                    AGENT_TLS.set(https=True)
                    await listener.set_builtin(True)
                    await monitor.ca_check()
                else:
                    AGENT_TLS.state.pop("plain_off_at", None)
                    AGENT_TLS.set(https=False, plain_http=True)
                    await listener.set_plain(True)
                    await listener.set_builtin(False)
                log.info("%s turned Rollcall's own HTTPS for agents %s", user["display"] or "an admin", "on" if on else "off")
            if "plain_http" in body:
                keep = body["plain_http"] is not False
                if not keep and not AGENT_TLS.on:
                    return web.json_response({"error": "Turn on HTTPS first"}, status=400)
                rd = monitor.tls_readiness()
                if not keep and (rd["http"] or rd["unknown"] or rd["no_tls"]) and body.get("force") is not True:
                    return web.json_response({"error": "Some agents haven't reported over Rollcall's own HTTPS yet",
                                              "readiness": rd}, status=409)
                if keep:
                    AGENT_TLS.state.pop("plain_off_at", None)
                    AGENT_TLS.set(plain_http=True)
                else:
                    AGENT_TLS.set(plain_http=False, plain_off_at=time.time())
                await listener.set_plain(keep)
                log.info("%s turned plain HTTP for agents %s", user["display"] or "an admin", "back on" if keep else "off")
        except Exception as err:  # noqa: BLE001
            log.exception("Changing agent HTTPS failed")
            return web.json_response({"error": f"That didn't work: {err}"}, status=500)
        return web.json_response({"ok": True, "tls": _tls_info()})

    async def _suggested_networks() -> list[str]:
        """Home Assistant's own networks, offered as a starting point for the internal networks."""
        out = []
        for i in await monitor.interfaces():
            for a in i.get("addresses") or []:
                try:
                    n = str(ipaddress.ip_interface(a).network)
                except ValueError:
                    continue
                if n not in out:
                    out.append(n)
        return out

    async def agents_networks(req):
        """Set the internal networks: agents on one try the inside address first, the rest the outside one."""
        body = await req.json()
        raw = body.get("networks")
        if isinstance(raw, str):
            raw = re.split(r"[\s,;]+", raw)
        out, errors = [], []
        for x in raw or []:
            x = str(x).strip()
            if not x:
                continue
            try:
                n = ipaddress.ip_network(x, strict=False)
            except ValueError:
                errors.append(x)
                continue
            if n.version != 4:
                errors.append(x)
                continue
            if str(n) not in out:
                out.append(str(n))
        if errors:
            return web.json_response({"error": "Enter each network as an IPv4 subnet like 10.0.1.0/24 ("
                                      + ", ".join(errors[:3]) + (" isn't" if len(errors) == 1 else " aren't") + ")"}, status=400)
        if len(out) > 50:
            return web.json_response({"error": "At most 50 networks"}, status=400)
        monitor.agent_settings["internal_networks"] = out
        monitor._save_agent_settings()
        user = await access.who(req)
        log.info("Internal networks for agents set to %s by %s", ", ".join(out) or "none", user["display"] or "someone")
        return web.json_response({"internal_networks": out})

    async def agents_approve(req):
        pid = req.match_info["pid"]
        if pid not in monitor.agents.pending:
            raise web.HTTPNotFound()
        a = await monitor.approve_agent(pid)
        return web.json_response({"approved": a["id"]})

    async def agents_approve_all(req):
        """Approve the requests the admin was shown (the page sends their ids), not whatever is pending now: one
        that arrived after the page loaded, or one that would replace an existing agent, needs its own Approve
        (review F3)."""
        try:
            body = await req.json()
        except (ValueError, UnicodeDecodeError):
            body = None
        seen = body.get("ids") if isinstance(body, dict) else None
        if not isinstance(seen, list) or not all(isinstance(x, str) for x in seen):
            return web.json_response({"error": "Send the ids of the requests to approve"}, status=400)
        ids = [pid for pid in dict.fromkeys(seen) if pid in monitor.agents.pending
               and not monitor.agents.pending[pid].get("replaces")]
        for pid in ids:
            await monitor.approve_agent(pid)
        skipped = len(seen) - len(ids)
        return web.json_response({"approved": len(ids), "skipped": skipped})

    async def agents_reject(req):
        pid = req.match_info["pid"]
        if pid not in monitor.agents.pending:
            raise web.HTTPNotFound()
        await monitor.reject_agent(pid)
        return web.json_response({"rejected": pid})

    async def agents_revoke(req):
        aid = req.match_info["aid"]
        if aid not in monitor.agents.agents:
            raise web.HTTPNotFound()
        await monitor.revoke_agent(aid)
        return web.json_response({"revoked": aid})

    async def agents_rotate(_req):
        monitor.agents.rotate_key()
        log.info("Rotated the agent enrolment key")
        return web.json_response({"key_hint": "…" + monitor.agents.enrol_key[-4:]})

    async def agents_script(req):
        server = clean_servers(req.query.get("server") or "")
        if not server:
            raise web.HTTPBadRequest(text=json.dumps({"error": "Enter each address as http://host:port (up to 4)"}),
                                     content_type="application/json")
        os_name = req.query.get("os") if req.query.get("os") in ("linux", "openwrt", "freebsd", "macos") else "windows"
        body = build_agent_script(os_name, server, monitor.agents.enrol_key, req.query.get("ignore_cert") == "1",
                                     getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT))
        name = {"linux": "rollcall-agent.py", "openwrt": "rollcall-agent.sh", "freebsd": "rollcall-agent-freebsd.sh",
                "macos": "rollcall-agent-macos.sh"}.get(os_name, "RollcallAgent.ps1")
        return web.Response(body=body, content_type="application/octet-stream", headers={
            "Content-Disposition": f'attachment; filename="{name}"'})

    async def agents_msi(req):
        """A Windows installer with the addresses and enrolment key built in: for people who just double-click."""
        server = clean_servers(req.query.get("server") or "") or ",".join(monitor.agent_servers())
        if not server:
            raise web.HTTPBadRequest(text=json.dumps({"error": "Enter the address first"}), content_type="application/json")
        if not msilib.available():
            return web.json_response({"error": "This add-on build can't make installers (msitools is missing)"}, status=501)
        script = build_agent_script("windows", server, monitor.agents.enrol_key, req.query.get("ignore_cert") == "1")
        version = _script_version() or "1.0.0"
        try:
            body = await msilib.build(script, version)
        except (RuntimeError, OSError, asyncio.TimeoutError) as err:
            log.error("Couldn't build the agent installer: %s", err)
            return web.json_response({"error": "Couldn't build the installer; see the add-on log"}, status=500)
        log.info("Built the Windows agent installer (version %s) for %s", version, server)
        return web.Response(body=body, content_type="application/x-msi", headers={
            "Content-Disposition": f'attachment; filename="RollcallAgent-{version}.msi"'})

    async def agents_servers(req):
        body = await req.json()
        out = {}
        for k in ("inside", "outside"):
            v = str(body.get(k) or "").strip().rstrip("/")
            if v and not _ONE_SERVER.match(v):
                return web.json_response({"error": f"Enter the {k} address as http://host:port"}, status=400)
            out[k] = v
        if not out["inside"] and not out["outside"]:
            return web.json_response({"error": "Enter at least one address"}, status=400)
        # Two easy mistakes, caught before every agent is told (owner, 13 Dec)
        https_port = int(getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT) or 0)
        saved = monitor.agent_settings.get("servers") or {}
        for k, v in out.items():
            u = urlsplit(v) if v else None
            if u and u.scheme == "https" and monitor.tls_builtin() and https_port and (u.port or 443) == https_port:
                # Rollcall's own HTTPS typed in: agents would check it against the usual authorities, not Rollcall's key
                plain = next((urlsplit(x).port for x in saved.values() if x and x.startswith("http://")), None) or AGENT_PORT
                host = f"[{u.hostname}]" if ":" in (u.hostname or "") else u.hostname
                return web.json_response({
                    "error": f"Leave this as http://, not Rollcall's own HTTPS: agents use https://{host}:{https_port} from the "
                             f"http:// address by themselves, trusting only Rollcall's own key. Given https:// here they'd check "
                             f"its certificate against the usual authorities instead, and Rollcall's isn't one of them.",
                    "suggest": {k: f"http://{host}:{plain}"}}, status=400)
        if not body.get("confirm"):
            # A new address is tried from Rollcall itself first: one that doesn't lead back here would leave every agent
            # unable to report once they've picked it up
            new = [v for k, v in out.items() if v and v != saved.get(k)]
            bad = []
            async with ClientSession(timeout=ClientTimeout(total=6)) as session:
                for v in new:
                    try:
                        async with session.get(v + "/agent/ping", ssl=False) as r:
                            ok = r.status == 200 and (await r.json(content_type=None)).get("service") == "ping-monitor-agent-api"
                    except Exception:  # noqa: BLE001
                        ok = False
                    if not ok:
                        bad.append(v)
            if bad:
                return web.json_response({"unreached": bad, "warn": (
                    f"Rollcall couldn't reach itself at {' or '.join(bad)}. Agents pick saved addresses up at their next "
                    "report, so if they can't reach it either they'll stop reporting. An outside address often can't be "
                    "reached from inside (no hairpin NAT): if that's why, save it anyway.")}, status=409)
        monitor.agent_settings["servers"] = out
        monitor._save_agent_settings()
        log.info("Agents will report to %s", " then ".join(v for v in (out["inside"], out["outside"]) if v))
        return web.json_response({"servers": out})

    async def agents_auto_update(req):
        body = await req.json()
        os_name = body.get("os")
        if os_name not in ("windows", "linux", "openwrt", "freebsd", "macos"):
            return web.json_response({"error": "os must be windows, linux, openwrt, freebsd or macos"}, status=400)
        au = monitor.agent_settings.setdefault("auto_update", {})
        au[os_name] = bool(body.get("enabled"))
        monitor._save_agent_settings()
        log.info("Automatic %s agent updates %s", os_title(os_name), "on" if au[os_name] else "off")
        return web.json_response({"auto_update": au})

    async def agents_rollout(req):
        body = await req.json()
        os_name, action = body.get("os"), body.get("action")
        if os_name not in ("windows", "linux") or action not in ("retry", "go"):
            return web.json_response({"error": "invalid request"}, status=400)
        latest = _linux_script_version() if os_name == "linux" else _script_version()
        r = monitor.rollout(os_name, latest)
        if action == "go":
            r.update(state="ok", done=time.time())
        else:  # try again, on a different device
            r.update(state="waiting", skip=(r.get("skip") or []) + ([r["pilot"]] if r.get("pilot") else []),
                     pilot=None, pilot_name=None, chosen=None, sent=None, waiting_since=time.time())
        monitor._save_agent_settings()
        user = await access.who(req)
        log.info("%s agent %s rollout: %s by %s", os_name.capitalize(), latest, "update the rest" if action == "go" else "retry",
                 user["display"] or "someone")
        return web.json_response({"ok": True})

    async def agents_update_now(req):
        aid = req.match_info["aid"]
        if aid not in monitor.agents.agents:
            raise web.HTTPNotFound()
        now = set(monitor.agent_settings.get("update_now") or [])
        now.add(aid)
        monitor.agent_settings["update_now"] = sorted(now)
        monitor._save_agent_settings()
        log.info("Agent on %s will update at its next report", monitor.agents.agents[aid].get("hostname"))
        return web.json_response({"ok": True})

    async def check_now(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        # Open to every viewer, so at most once every 5 seconds per device: pressing it repeatedly (or a script)
        # can't keep a device checking flat out (review F14)
        if time.time() - getattr(h, "check_asked", 0) < 5:
            return web.json_response({"queued": h.key, "already": True})
        h.check_asked = time.time()
        h.next_due = 0
        h.snmp_rediscover = True     # someone wants it fresh: re-read the port names too (normally every 6 hours)
        # With an agent service connected, its agent runs the checks now too (at most once a minute)
        agent = await monitor.live_run(h)
        return web.json_response({"queued": h.key, **({"agent": agent} if agent else {})})

    async def host_live(req):
        """The graphs' Live view (1.120): CPU and memory as the agent service sends them, every 30 seconds, for the
        last two hours (kept in memory, so they start again when Rollcall restarts)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        rec = monitor.live.get(h.agent_id or "") if h.agent_id else None
        now = time.time()
        return web.json_response({"series": agentlive.live_series((rec or {}).get("recent"), now), "step": 30,
                                  "live": agentlive.state(rec, now)[0] == "live" if rec else False, "now": now,
                                  "via": (rec or {}).get("via") or "ws"})

    async def host_metrics(req):
        """History for graphs: ?series=disk|C:|used,disk|C:|size&range=30d (24h, 7d, 30d, 90d, 1y).
        A disk's used space comes with when it's likely to be full, going by the last 30 days or more."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        rng = req.query.get("range", "24h")
        if rng not in metricslib.RANGES:
            raise web.HTTPBadRequest(text="range must be one of " + ", ".join(metricslib.RANGES))
        names = [s for s in req.query.get("series", "").split(",") if s][:8]
        now = time.time()
        out = await asyncio.to_thread(monitor.metrics.view, h.key, names, rng, now)
        out["keep_days"] = int(monitor.opts.get("metrics_days") or 365)
        fc = {}
        for s in names:
            if s.startswith("disk|") and s.endswith("|used"):
                # The same forecast as the Disks card, whatever range the graph shows (owner, 24 Dec: they disagreed)
                base = s[:-len("used")]
                pts = await asyncio.to_thread(monitor.metrics.query, h.key, s, now - ovlib.DISK_DAYS * 86400, now, 86400)
                size = await asyncio.to_thread(monitor.metrics.query, h.key, base + "size", now - 3 * 86400, now, 3 * 86400)
                f = ovlib.disk_forecast(pts, size[-1][1] if size else None, now) if size else None
                if f and f.get("state") != "new":
                    fc[s] = {"gb_per_day": f["rate"], "full_in_days": f["days"], "state": f["state"],
                             "based_on_days": f["based_on_days"], "since": f["since"], "cleanup": f["cleanup"]}
        out["forecast"] = fc
        if metricslib.RANGES[rng] <= 8 * 86400:  # backup windows in the range, shaded on the graph
            wins, _ = monitor.bw_windows(h, now)
            out["backups"] = [[w[0], w[1] or now, w[2]] for w in wins if (w[1] or now) >= out.get("start", now - metricslib.RANGES[rng])]
        return web.json_response(out)

    async def reset(req):
        key = req.match_info.get("key")
        if key is not None and key not in monitor.hosts:
            raise web.HTTPNotFound()
        targets = [monitor.hosts[key]] if key else list(monitor.hosts.values())
        removed = monitor.store.clear(key) if key else monitor.store.clear()
        for h in targets:
            h.last_change = None
            for s in h.services:
                s.last_change = None
            await monitor.publish(h)
        log.info("Reset uptime history for %s (%d rows removed)",
                 targets[0].name if key else "all hosts", removed)
        return web.json_response({"reset": key or "all", "rows": removed})

    async def maintenance(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        try:
            body = await req.json() if req.can_read_body else {}
        except json.JSONDecodeError:
            body = {}
        open_ended = body.get("open") is True
        minutes = 0 if open_ended else _pause_minutes(body)
        user = await access.who(req)
        await monitor.start_maintenance(h, minutes, hold=bool(body.get("hold")), by=user["display"] or "",
                                        reason=str(body.get("reason") or ""), open_ended=open_ended)
        return web.json_response({"paused": h.key, "until": h.maint_until})

    def _pause_minutes(body: dict) -> int:
        try:
            raw = body.get("minutes")
            minutes = int(monitor.opts["maintenance_minutes"] if raw is None else raw)
        except (TypeError, ValueError):
            raise web.HTTPBadRequest(text="minutes must be a whole number")
        if not 1 <= minutes <= 1440:
            raise web.HTTPBadRequest(text="minutes must be between 1 and 1440")
        return minutes

    async def _bulk_hosts(req) -> tuple[list, dict]:
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            raise web.HTTPBadRequest(text="expected JSON")
        keys = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(keys, list) or not keys or len(keys) > 1000:
            raise web.HTTPBadRequest(text="keys must be a list of devices")
        hosts = [monitor.hosts[k] for k in dict.fromkeys(str(k) for k in keys) if str(k) in monitor.hosts]
        return hosts, body

    async def maintenance_bulk(req):
        """Pause several devices at once, e.g. everything in a tab."""
        hosts, body = await _bulk_hosts(req)
        open_ended = body.get("open") is True
        minutes = 0 if open_ended else _pause_minutes(body)
        user = await access.who(req)
        for h in hosts:
            await monitor.start_maintenance(h, minutes, hold=bool(body.get("hold")), by=user["display"] or "",
                                            reason=str(body.get("reason") or ""), open_ended=open_ended)
        log.info("Paused %d device(s) together %s", len(hosts), "with no time limit" if open_ended else f"for {minutes} min")
        return web.json_response({"paused": [h.key for h in hosts]})

    async def resume_bulk(req):
        hosts, _ = await _bulk_hosts(req)
        done = [h for h in hosts if h.maint_until]
        user = await access.who(req)
        for h in done:
            await monitor.resume(h, user["display"] or "")
        return web.json_response({"resumed": [h.key for h in done]})

    async def resume(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        user = await access.who(req)
        await monitor.resume(h, user["display"] or "")
        return web.json_response({"resumed": h.key})

    async def presets(_req):
        return web.json_response({
            "presets": [{"name": n, "title": t, "group": g, "summary": preset_summary(n), "note": PRESET_NOTES.get(n, "")}
                        for n, t, g in PRESET_INFO],
            "aliases": ALIASES,
        })

    async def read_entry(req) -> dict:
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            raise web.HTTPBadRequest(text=json.dumps({"error": "Invalid JSON"}),
                                     content_type="application/json")
        try:
            return validate_entry(body)
        except ValueError as err:
            raise web.HTTPBadRequest(text=json.dumps({"error": str(err)}),
                                     content_type="application/json")

    def check_v3(entry: dict, h: Host | None) -> None:
        """SNMP v3 passwords: needed when adding; left blank when editing keeps the saved ones."""
        if entry.get("snmp_version") != "3":
            return
        v, old = entry["snmp_v3"], (h.snmp_v3 if h else {})
        for proto, pw, what in (("auth", "auth_pass", "authentication"), ("priv", "priv_pass", "privacy")):
            if v.get(proto) and not v.get(pw) and not old.get(pw):
                raise web.HTTPBadRequest(text=json.dumps({"error": f"Enter the SNMP v3 {what} password"}),
                                         content_type="application/json")

    async def same_machine(a: str, b: str) -> bool:
        """Two addresses on the same machine: the same name or IP, or names that look up to the same address."""
        if jflib.same_server(a, b):
            return True
        loop = asyncio.get_running_loop()
        ips = []
        for url in (a, b):
            try:
                host = urlparse(url).hostname or ""
                infos = await asyncio.wait_for(loop.getaddrinfo(host, None), 5)
                ips.append({i[4][0] for i in infos})
            except (OSError, ValueError, asyncio.TimeoutError):
                return False
        return bool(ips[0] & ips[1])

    async def check_media_keys(entry: dict, h: Host) -> None:
        """A Jellyfin key or Plex token only goes to the machine it was entered for. Left blank, it's kept while
        the address stays on that machine (http/https, the port, or its name for its IP can change); moved to
        another machine, the form asks for it again rather than quietly dropping it."""
        for url_k, key_k, saved, old, default, what in (
                ("jellyfin_url", "jellyfin_key", h.jf_key, h.jf_url, jflib.default_url, "Jellyfin API key"),
                ("plex_url", "plex_token", h.px_key, h.px_url, pxlib.default_url, "Plex token"),
                *[(f"{a}_url", f"{a}_key", h.ma_key.get(a), h.ma_url.get(a), (lambda host, a=a: malib.default_url(host, a)),
                   f"{malib.name(a)} API key") for a in malib.APPS],
                ("vmware_url", "vmware_pass", h.vm_pass, h.vm_url, vmlib.default_url, "VMware password"),
                ("opnsense_url", "opnsense_key", h.op_key, h.op_url, opnlib.default_url, "OPNsense API key")):
            if url_k not in entry or entry.get(key_k) or not saved:
                continue
            new_base, old_base = entry[url_k] or default(entry["host"]), old or default(h.host)
            if await same_machine(old_base, new_base):
                entry[key_k] = saved  # the same machine: keep it
            else:
                raise web.HTTPBadRequest(text=json.dumps({"error": f"That address is on a different machine, so enter the {what} "
                                                          "again (it's only ever sent to the server it was entered for)."}),
                                         content_type="application/json")

    def check_moved_secrets(entry: dict, h: Host) -> None:
        """The iLO password and SNMP community or v3 passwords were entered for this device's address. A new address
        (written differently at all) needs them typed again rather than having them sent there (1.132, security review
        R3: an editor could point a device at a machine of theirs and have Rollcall send them)."""
        if str(entry.get("host") or "").strip().lower() == str(h.host or "").strip().lower():
            return
        need = []
        if h.ilo_pass and not entry.get("ilo_pass"):
            if entry.get("ilo_user", h.ilo_user):
                need.append("the iLO password")
            else:
                h.ilo_pass = ""          # not in use: not kept for the new address either
        snmp_on = "snmp" in json.dumps(entry.get("checks", h.checks))
        if h.snmp_community and not entry.get("snmp_community") and entry.get("snmp_version", h.snmp_version) != "3":
            if snmp_on:
                need.append("the SNMP community")
            else:
                h.snmp_community = None
        if entry.get("snmp_version") == "3":
            v = entry.get("snmp_v3") or {}
            for proto, pw in (("auth", "auth_pass"), ("priv", "priv_pass")):
                if v.get(proto) and not v.get(pw) and (h.snmp_v3 or {}).get(pw):
                    need.append("the SNMP v3 %s password" % ("authentication" if proto == "auth" else "privacy"))
        if need:
            raise web.HTTPBadRequest(text=json.dumps({"error": "The address has changed, so enter " + " and ".join(need) + " again "
                                                      "(they're only ever sent to the address they were entered for)."}),
                                     content_type="application/json")

    def check_parent(entry: dict, h: Host | None) -> None:
        try:
            monitor.check_parent(h.key if h else None, entry.get("parent") or "")
        except ValueError as err:
            raise web.HTTPBadRequest(text=json.dumps({"error": str(err)}), content_type="application/json")

    async def starlink_dishes(req):
        """The dishes on a Starlink account, for the Edit form: from the cookie typed in, or the one a device has."""
        try:
            raw = await req.json()
        except ValueError:
            raw = {}
        cookie, h = str((raw or {}).get("cookie") or "").strip(), monitor.hosts.get(str((raw or {}).get("key") or ""))
        try:
            cookie = sllib.clean_cookie(cookie) if cookie else (h.sl_cookie if h else "")
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        if not cookie:
            return web.json_response({"error": "Paste the starlink.com cookie first."}, status=400)
        acct = sllib.Account(cookie, h.sl_state if h and cookie == h.sl_cookie else {}, health_tls_context())
        try:
            async with ClientSession() as session:
                dishes = await acct.dishes(session)
        except sllib.StarlinkError as err:
            return web.json_response({"error": str(err)}, status=400)
        if h and cookie == h.sl_cookie and acct.changed:
            h.sl_cookie = acct.cookie
            monitor._save_hosts()
        return web.json_response({"dishes": dishes})

    async def add_host(req):
        entry = await read_entry(req)
        if entry.get("web_ports") and not await access.is_admin(req):
            entry.pop("web_ports")  # only administrators turn on opening a device's web page (1.135)
        check_v3(entry, None)
        check_parent(entry, None)
        h = await monitor.add_host(entry)
        return web.json_response({"added": h.key}, status=201)

    async def update_host(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        entry = await read_entry(req)
        if entry.get("web_ports", "") != h.web_ports and not await access.is_admin(req):
            entry.pop("web_ports", None)  # only administrators change it (1.135): an editor's save keeps it as it was
            if h.web_ports:
                entry["web_ports"] = h.web_ports
        check_moved_secrets(entry, h)
        check_v3(entry, h)
        check_parent(entry, h)
        await check_media_keys(entry, h)
        raw = await req.json()
        behind = None
        if isinstance(raw.get("downstream"), list):  # the devices behind it, ticked in its Edit
            try:
                behind = monitor.check_downstream(h, raw["downstream"][:2000], entry.get("parent", h.parent) or "")
            except ValueError as err:
                raise web.HTTPBadRequest(text=json.dumps({"error": str(err)}), content_type="application/json")
        await monitor.update_host(h, entry)
        if behind is not None:
            monitor.set_downstream(h, behind)
        return web.json_response({"updated": h.key})

    async def host_snmp(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        svc = next((s for s in h.services if s.kind == "snmp"), None)
        return web.json_response({"name": h.name, "ip": h.ip, "host": h.host, "polled": h.snmp_polled,
                                  "data": h.snmp_data, "items": h.snmp_items, "watch": h.snmp_watch,
                                  "vpn_ignore": h.snmp_vpn_ignore, "ignore": h.snmp_ignore, "ups_limits": monitor.ups_limits(h),
                                  "ups_defaults": monitor.ups_defaults(), "ups_custom": h.ups_limits, "mem_link": monitor.mem_link(h),
                                  "status": svc.status if svc else None, "detail": svc.detail if svc else None,
                                  "links": snmp_links(h)})

    def snmp_links(h: Host) -> dict:
        """Ports that are also the agent's network adapters (1.133): their one Alert tick is the adapter's."""
        links = monitor.port_links(h)
        if not links:
            return {}
        names = {agentlib.nic_key(a["name"]): a["name"] for a in (((h.agent_report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or []}
        nw, fresh = monitor.nic_watch_merged(h), monitor.agent_fresh(h)
        return {str(i): {"adapter": names.get(k, k), "watched": k in nw, "agent": fresh} for i, k in links.items()}

    async def host_ups_limits(req):
        """Set this UPS's own runtime and load limits; a blank value goes back to the add-on's."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        # Each form sends only its own limits (the UPS's, or a switch's memory and CPU): the others are kept
        mine = [k for k in UPS_LIMIT_KEYS if k in body] if body else list(UPS_LIMIT_KEYS)
        try:
            lim = clean_ups_limits({**{k: v for k, v in (h.ups_limits or {}).items() if k not in mine},
                                    **{k: body.get(k) for k in mine if body.get(k) not in (None, "")}}, strict=True)
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        both = {**monitor.ups_defaults(), **lim}
        if both["runtime_crit"] and both["runtime_warn"] and both["runtime_crit"] > both["runtime_warn"]:
            return web.json_response({"error": "the red runtime can't be above the amber one"}, status=400)
        if "mem_warn" in mine and monitor.mem_link_from_pct(h, lim.get("mem_warn")):
            lim.pop("mem_warn", None)     # kept once, as the logs' free-memory reading (one limit for both)
        h.ups_limits = lim
        monitor._save_hosts()
        log.info("%s: UPS limits %s", h.name, lim or "back to the add-on's")
        if h.snmp_data:  # re-evaluate straight away
            svc = next((s for s in h.services if s.kind == "snmp"), None)
            worst, items = monitor.snmp_eval(h, h.snmp_data, None)
            h.snmp_items = items
            if svc and svc.status != UNKNOWN:
                h.next_due = 0
        return web.json_response({"ups_limits": monitor.ups_limits(h), "ups_custom": h.ups_limits})

    async def host_snmp_watch(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        try:
            idx = int(body.get("index"))
        except (TypeError, ValueError):
            raise web.HTTPBadRequest(text="index must be a port number")
        linked = monitor.port_links(h).get(idx)
        if linked:   # one of the agent's adapters too: its one Alert tick is the adapter's (1.133)
            ad = next((a["name"] for a in (((h.agent_report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or []
                       if agentlib.nic_key(a["name"]) == linked), linked)
            await monitor.set_nic_watch(h, ad, bool(body.get("watch")))
            return web.json_response({"watch": h.snmp_watch, "adapter": ad})
        watch = set(h.snmp_watch)
        (watch.add if body.get("watch") else watch.discard)(idx)
        h.snmp_watch = sorted(watch)
        monitor._save_hosts()
        log.info("%s: port %s %s", h.name, idx, "watched" if body.get("watch") else "no longer watched")
        if h.snmp_data:  # re-evaluate straight away
            svc = next((s for s in h.services if s.kind == "snmp"), None)
            worst, items = monitor.snmp_eval(h, h.snmp_data, None)
            h.snmp_items = items
            if svc and svc.status != UNKNOWN:
                h.next_due = 0
        return web.json_response({"watch": h.snmp_watch})

    async def host_snmp_vpn_ignore(req):
        """Ignore a Sophos VPN connection (e.g. one that's only up on demand), or stop ignoring it."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        name = str(body.get("name") or "").strip()[:100]
        if not name:
            raise web.HTTPBadRequest(text="name is required")
        keep = [x for x in h.snmp_vpn_ignore if x.lower() != name.lower()]
        h.snmp_vpn_ignore = keep + [name] if body.get("ignore") else keep
        monitor._save_hosts()
        log.info("%s: VPN %s %s", h.name, name, "ignored" if body.get("ignore") else "no longer ignored")
        if h.snmp_data:  # re-evaluate straight away
            svc = next((s for s in h.services if s.kind == "snmp"), None)
            worst, items = monitor.snmp_eval(h, h.snmp_data, None)
            h.snmp_items = items
            if svc and svc.status != UNKNOWN:
                h.next_due = 0
        return web.json_response({"vpn_ignore": h.snmp_vpn_ignore})

    async def host_snmp_ignore(req):
        """Never alert on an SNMP problem on this device (e.g. "Server": powered off, for a server that's
        often off), or stop ignoring it. {what, ignore}"""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        what = str(body.get("what") or "").strip()[:100]
        if not what or what == "SNMP":
            return web.json_response({"error": "That can't be ignored"}, status=400)
        keep = [x for x in h.snmp_ignore if x.lower() != what.lower()]
        h.snmp_ignore = keep + [what] if body.get("ignore") else keep
        if body.get("ignore"):
            h.snmp_acks = {k: v for k, v in (h.snmp_acks or {}).items() if k.lower() != what.lower()}
        monitor._save_hosts()
        user = await access.who(req)
        monitor.exc_note(f"snmp|{h.key}|{what}", user["display"], bool(body.get("ignore")))
        monitor._save_agent_settings()
        log.info("%s: SNMP %s %s by %s", h.name, what, "ignored" if body.get("ignore") else "no longer ignored", user["display"] or "someone")
        if h.snmp_data:  # re-evaluate straight away
            worst, items = monitor.snmp_eval(h, h.snmp_data, None)
            h.snmp_items = items
            svc = next((s for s in h.services if s.kind == "snmp"), None)
            if svc and svc.status != UNKNOWN:
                h.next_due = 0
        return web.json_response({"ignore": h.snmp_ignore})

    async def host_snmp_ack_item(req):
        """Acknowledge an SNMP problem (e.g. a server that's meant to be off): it stops counting while it
        is there and no worse. {what, undo}, or {all: true} for everything it shows now (the Overview)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        what = str(body.get("what") or "")
        item = next((i for i in h.snmp_items if i["what"] == what and i.get("ack") != "restart"), None)
        acks = dict(h.snmp_acks or {})
        user = await access.who(req)
        if body.get("all"):
            for i in h.snmp_items:
                if i.get("ack") == "restart":
                    h.snmp_restart_ack = snmplib.boot_time(h.snmp_data, h.snmp_polled) or h.snmp_restart_ack
                elif i["what"] != "SNMP" and not i.get("acked") and not i.get("ignored"):
                    acks[i["what"]] = i["level"]
            log.info("%s: all SNMP problems acknowledged by %s", h.name, user["display"] or "someone")
        elif body.get("undo"):
            acks.pop(what, None)
            log.info("%s: %s no longer acknowledged (%s)", h.name, what, user["display"] or "someone")
        else:
            if not item:
                return web.json_response({"error": "That problem has cleared"}, status=400)
            acks[what] = item["level"]
            log.info("%s: %s (%s) acknowledged by %s", h.name, what, item["detail"], user["display"] or "someone")
        h.snmp_acks = acks
        monitor._save_hosts()
        if h.snmp_data:
            worst, items = monitor.snmp_eval(h, h.snmp_data, None)
            h.snmp_items = items
            svc = next((s for s in h.services if s.kind == "snmp"), None)
            if svc and svc.status != UNKNOWN:
                h.next_due = 0  # re-check so the status updates
        return web.json_response({"acks": h.snmp_acks})

    def _ilo_redo(h):
        """Re-judge the last iLO reading now (after an acknowledgement or ignore) and re-check soon."""
        if h.ilo_data and not h.ilo_err:
            h.ilo_result = monitor.ilo_result(h)
            svc = next((s for s in h.services if s.kind == "ilo"), None)
            if svc and svc.status != UNKNOWN:
                h.next_due = 0

    async def host_starlink_map(req):
        """The dish's obstruction map, for the Starlink tab: read when it's opened (at most every 5 minutes)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h or not any(s.kind == "starlink" for s in h.services):
            raise web.HTTPNotFound()
        try:
            m = await monitor.starlink_map(h, fresh=req.query.get("fresh") == "1")
        except sllib.StarlinkError as err:
            return web.json_response({"error": str(err)}, status=502)
        except Exception as err:  # noqa: BLE001 - always answer the tab in JSON, with the details in the log
            log.exception("Reading the Starlink obstruction map for %s failed", h.name)
            return web.json_response({"error": f"something went wrong reading it ({type(err).__name__}); the add-on's log has the details"}, status=500)
        return web.json_response(m, headers={"Cache-Control": "no-store"})

    async def host_readings(req):
        """Edit → Readings as chips: what this device's integrations read now, to add as checks."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        ents = []
        for d in ((h.ha_data or {}).get("devices") or []):
            for e in d.get("entities") or []:
                if str(e.get("entity_id") or "").split(".")[0] in ("sensor", "binary_sensor") and not e.get("category"):
                    ents.append({"entity_id": e["entity_id"], "name": e.get("name") or e["entity_id"], "state": e.get("state"),
                                 "unit": e.get("unit") or "", "device": d["device"].get("name") or ""})
        return web.json_response({"readings": readlib.available(h), "ha": ents[:200]}, headers={"Cache-Control": "no-store"})

    async def host_ilo(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        svc = next((s for s in h.services if s.kind == "ilo"), None)
        return web.json_response({"name": h.name, "polled": h.ilo_polled, "data": h.ilo_data, "items": h.ilo_items,
                                  "ignore": h.ilo_ignore, "every": monitor.ILO_EVERY,
                                  "status": svc.status if svc else None, "detail": svc.detail if svc else None})

    async def host_ilo_ack(req):
        """Acknowledge an iLO problem (e.g. a drive that's on order): it stops counting while it's there
        and no worse. {what, undo}, or {all: true} for everything it shows now (the Overview)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        what = str(body.get("what") or "")
        acks = dict(h.ilo_acks or {})
        user = await access.who(req)
        if body.get("all"):
            for i in h.ilo_items:
                if i["what"] != "iLO" and not i.get("acked") and not i.get("ignored"):
                    acks[i["what"]] = i["level"]
            log.info("%s: all iLO problems acknowledged by %s", h.name, user["display"] or "someone")
        elif body.get("undo"):
            acks.pop(what, None)
            log.info("%s: iLO %s no longer acknowledged (%s)", h.name, what, user["display"] or "someone")
        else:
            item = next((i for i in h.ilo_items if i["what"] == what and what != "iLO"), None)
            if not item:
                return web.json_response({"error": "That problem has cleared"}, status=400)
            acks[what] = item["level"]
            log.info("%s: iLO %s (%s) acknowledged by %s", h.name, what, item["detail"], user["display"] or "someone")
        h.ilo_acks = acks
        monitor._save_hosts()
        _ilo_redo(h)
        return web.json_response({"acks": h.ilo_acks})

    async def host_ilo_ignore(req):
        """Never alert on an iLO problem on this server (e.g. power redundancy on a server that's only
        ever had one power supply), or stop ignoring it. {what, ignore}"""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        what = str(body.get("what") or "").strip()[:100]
        if not what or what == "iLO":
            return web.json_response({"error": "That can't be ignored"}, status=400)
        keep = [x for x in h.ilo_ignore if x.lower() != what.lower()]
        h.ilo_ignore = keep + [what] if body.get("ignore") else keep
        if body.get("ignore"):
            h.ilo_acks = {k: v for k, v in (h.ilo_acks or {}).items() if k.lower() != what.lower()}
        monitor._save_hosts()
        monitor.exc_note(f"ilo|{h.key}|{what}", (await access.who(req))["display"], bool(body.get("ignore")))
        monitor._save_agent_settings()
        user = await access.who(req)
        log.info("%s: iLO %s %s by %s", h.name, what, "ignored" if body.get("ignore") else "no longer ignored", user["display"] or "someone")
        _ilo_redo(h)
        return web.json_response({"ignore": h.ilo_ignore})

    async def host_notes(req):
        """Save a device's notes (admins and editors; anyone who can open Rollcall can read them)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        raw = body.get("notes")
        if not isinstance(raw, str):
            return web.json_response({"error": "expected {\"notes\": \"...\"}"}, status=400)
        if len(raw) > NOTES_MAX * 2:
            return web.json_response({"error": f"Notes can be up to {NOTES_MAX} characters"}, status=413)
        text = clean_notes(raw)
        if len(raw.strip()) > NOTES_MAX:
            return web.json_response({"error": f"Notes can be up to {NOTES_MAX} characters"}, status=400)
        user = await access.who(req)
        if text != h.notes:
            h.notes = text
            h.notes_by = (user.get("display") or "")[:100] if text else ""
            h.notes_at = time.time() if text else None
            monitor._save_hosts()
            log.info("%s: notes %s by %s", h.name, "changed" if text else "cleared", user.get("display") or "someone")
            monitor.publish_soon(h)
        return web.json_response({"ok": True, "notes": h.notes, "notes_by": h.notes_by, "notes_at": h.notes_at})

    async def host_vuln_skip(req):
        """Exclude this device's vulnerabilities from alerting (an end-of-life system kept on purpose), or undo it."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        user = await access.who(req)
        prog = body.get("programs")
        await monitor.set_vuln_skip(h, bool(body.get("skip")), user.get("display"), None if prog is None else bool(prog))
        return web.json_response({"ok": True, "excluded": monitor.vuln_skipped(h), "programs_excluded": monitor.vuln_skipped_programs(h)})

    async def host_compromise(req):
        """Compromise check: mark findings Expected {keys, everywhere}, or start this device's normal again {reset}."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h or not h.agent_id:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        user = await access.who(req)
        if body.get("reset"):
            monitor.ioc.forget(h.agent_id)
            monitor.want_ioc.add(h.agent_id)
            log.info("%s: compromise check: normal started again by %s", h.name, user.get("display") or "someone")
            if h.agent_report:
                await monitor.reevaluate(h)
            monitor.publish_soon(h)
            return web.json_response({"ok": True})
        keys = [str(k)[:700] for k in body.get("keys") or []][:500]
        n = await monitor.compromise_expect(h, keys, bool(body.get("everywhere")), user.get("display"))
        return web.json_response({"ok": True, "expected": n})

    async def host_compromise_everywhere(req):
        """The list of what's expected on every device: {remove: "service:Veeam*"}."""
        body = await _json_body(req)
        rm = str(body.get("remove") or "").lower()
        monitor.agent_settings["ioc_everywhere"] = [x for x in monitor.agent_settings.get("ioc_everywhere") or [] if x.lower() != rm]
        monitor._save_agent_settings()
        return web.json_response({"ok": True, "everywhere": monitor.agent_settings["ioc_everywhere"]})

    async def host_vuln_quiet(req):
        """Don't alert on one program's (or WordPress item's) vulnerabilities on this device, or alert again. {what, quiet}"""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        what = str(body.get("what") or "").strip()
        if not what or len(what) > 200:
            return web.json_response({"error": "which program?"}, status=400)
        user = await access.who(req)
        await monitor.set_vuln_quiet(h, what, bool(body.get("quiet")), user.get("display"))
        return web.json_response({"ok": True, "quiet": sorted(monitor.vuln_quiet(h))})

    async def host_vmware_ignore(req):
        """Never alert on a VMware problem on this device (e.g. a datastore of ISOs that's always nearly full),
        or stop ignoring it. {what, ignore}"""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await _json_body(req)
        what = str(body.get("what") or "").strip()[:200]
        if not what or what in vmlib.PRODUCTS.values():
            return web.json_response({"error": "That can't be ignored"}, status=400)
        keep = [x for x in h.vm_ignore if x.lower() != what.lower()]
        h.vm_ignore = (keep + [what])[-200:] if body.get("ignore") else keep
        monitor._save_hosts()
        user = await access.who(req)
        monitor.exc_note(f"vmware|{h.key}|{what}", user["display"], bool(body.get("ignore")))
        monitor._save_agent_settings()
        log.info("%s: VMware %s %s by %s", h.name, what, "ignored" if body.get("ignore") else "no longer ignored", user["display"] or "someone")
        if h.vm_data and not h.vm_data.get("_error"):
            h.vm_result = monitor.vmware_result(h)
            h.next_due = 0
        monitor.publish_soon(h)
        return web.json_response({"ignore": h.vm_ignore})

    async def host_snmp_ack(req):
        """Acknowledge a restart (e.g. a planned one): it stops showing amber. A later restart still shows."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        booted = snmplib.boot_time(h.snmp_data, h.snmp_polled) if h.snmp_data else None
        if not booted:
            raise web.HTTPBadRequest(text=json.dumps({"error": "No restart to acknowledge"}), content_type="application/json")
        h.snmp_restart_ack = booted
        monitor._save_hosts()
        user = await access.who(req)
        log.info("%s: restart acknowledged by %s", h.name, user["display"] or "someone")
        h.snmp_items = [i for i in h.snmp_items if i.get("ack") != "restart"]
        svc = next((s for s in h.services if s.kind == "snmp"), None)
        if svc and svc.status != UNKNOWN:
            h.next_due = 0  # re-check so the chip updates
        return web.json_response({"ok": True})

    async def host_syslog(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        try:
            max_sev = max(0, min(7, int(req.query.get("sev", "7"))))
            limit = max(1, min(2000, int(req.query.get("limit", "300"))))
        except ValueError:
            raise web.HTTPBadRequest(text="bad filter")
        now = time.time()
        rows = monitor.logs.query(h.key, 0, max_sev, (req.query.get("q") or "").strip()[:100], limit)
        hidden = 0
        if monitor.log_rules() and req.query.get("hidden") != "1":  # hide rules (Search logs)
            keep = [r for r in rows if not monitor.log_hidden(logsearch.row_for("syslog", h.key, r.get("app") or "", 0, r.get("msg") or ""))]
            hidden, rows = len(rows) - len(keep), keep
        since = max(now - DAY, h.syslog_ack)
        for r in rows:
            r["alert"] = sysloglib.alert_level(r, h.syslog_alert, h.syslog_keywords, h.syslog_ignore) if r["ts"] >= since else None
            r["acked"] = bool(h.syslog_ack and r["ts"] < h.syslog_ack and r["ts"] >= now - DAY and
                              sysloglib.alert_level(r, h.syslog_alert, h.syslog_keywords, h.syslog_ignore))
        n, last = monitor.logs.stats(h.key, now - DAY)
        svc = next((s for s in h.services if s.kind == "syslog"), None)
        pending = sum(1 for r in monitor.logs.query(h.key, since=since, max_sev=7, limit=5000)
                      if sysloglib.alert_level(r, h.syslog_alert, h.syslog_keywords, h.syslog_ignore))
        try:
            found = syslogreadings.readings(monitor.logs, h.key, now, h.readings_cfg)
        except Exception:  # noqa: BLE001 - readings are extra; never break the Logs tab
            log.exception("%s: couldn't work out readings from syslog", h.name)
            found = {"sensors": [], "status": []}
        return web.json_response({"name": h.name, "pending": pending, "ip": h.ip, "host": h.host, "rows": rows, "count_24h": n, "last": last,
                                  "hidden_by_rules": hidden,
                                  "readings": found, "fw_events": monitor.fw.has(h.key),
                                  "alert": h.syslog_alert, "keywords": h.syslog_keywords, "ignore": h.syslog_ignore,
                                  "ack": h.syslog_ack, "status": svc.status if svc else None,
                                  "detail": svc.detail if svc else None, "port": monitor.syslog_port, "now": now})

    async def wg_list(req):
        """Remote PCs over WireGuard (#24, 1.135): admins only."""
        return web.json_response({"why_not": wgremote.check_settings(monitor.opts),
                                  "pcs": [{k: x.get(k) for k in ("id", "name", "peer", "ip", "made", "by")} for x in monitor.agent_settings.get("wg_pcs") or []]})

    async def wg_make(req):
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        if not getattr(monitor, "agents", None):
            return web.json_response({"error": "Agents are turned off in Rollcall's settings"}, status=409)
        pcs = monitor.agent_settings.setdefault("wg_pcs", [])
        port = AGENT_PORT
        try:
            server = clean_servers(f"http://{monitor.opts.get('wg_rollcall_addr')}:{port}")
            script = build_agent_script("windows", server, monitor.agents.enrol_key, False)
            rec, blob, peer, peer_conf = wgremote.make(str(body.get("name") or "").strip(), monitor.opts, [p["ip"] for p in pcs], script, port)
        except ValueError as err:
            return web.json_response({"error": str(err)}, status=400)
        user = await access.who(req)
        rec["by"] = user["display"] or ""
        pcs.append(rec)
        monitor._save_agent_settings()
        log.info("%s made a WireGuard bundle for %s (%s)", user["display"] or "someone", rec["name"], rec["ip"])
        return web.json_response({"ok": True, "pc": rec, "peer": peer, "peer_conf": peer_conf, "zip": base64.b64encode(blob).decode(),
                                  "file": f"Rollcall for {re.sub(r'[^A-Za-z0-9 ._-]', '', rec['name'])}.zip"})

    async def wg_remove(req):
        pcs = monitor.agent_settings.setdefault("wg_pcs", [])
        left = [x for x in pcs if x.get("id") != req.match_info["id"]]
        if len(left) == len(pcs):
            raise web.HTTPNotFound()
        gone = next(x for x in pcs if x.get("id") == req.match_info["id"])
        monitor.agent_settings["wg_pcs"] = left
        monitor._save_agent_settings()
        user = await access.who(req)
        log.info("%s removed WireGuard PC %s", user["display"] or "someone", gone["name"])
        return web.json_response({"ok": True, "peer": gone["peer"]})

    async def api_keys_list(req):
        """The read-only API's keys (#25, 1.135): names, made when and by whom, last used. Never the keys."""
        ks = monitor.agent_settings.get("api_keys") or []
        return web.json_response({"on": bool(monitor.opts.get("api_enabled", False)), "http_port": AGENT_PORT, "https_port": AGENT_HTTPS_PORT,
                                  "keys": [{k: x.get(k) for k in ("id", "name", "made", "by", "last_used")} | {"can": x.get("can") or "read"} for x in ks]})

    async def api_keys_add(req):
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        name = str(body.get("name") or "").strip()[:60] or "API key"
        can = "pause" if body.get("can") == "pause" else "read"   # read only, or read and pause (#26)
        ks = monitor.agent_settings.setdefault("api_keys", [])
        if len(ks) >= apiv1.MAX_KEYS:
            return web.json_response({"error": f"At most {apiv1.MAX_KEYS} keys: remove one first"}, status=400)
        key, digest = apiv1.new_key()
        user = await access.who(req)
        ks.append({"id": secrets.token_hex(6), "name": name, "hash": digest, "made": int(time.time()), "by": user["display"] or "", "can": can})
        monitor._save_agent_settings()
        log.info("%s made API key %r (%s)", user["display"] or "someone", name, "read and pause" if can == "pause" else "read only")
        return web.json_response({"ok": True, "key": key})   # shown once, never again

    async def api_keys_remove(req):
        ks = monitor.agent_settings.setdefault("api_keys", [])
        kid = req.match_info["id"]
        left = [x for x in ks if x.get("id") != kid]
        if len(left) == len(ks):
            raise web.HTTPNotFound()
        monitor.agent_settings["api_keys"] = left
        monitor._save_agent_settings()
        user = await access.who(req)
        log.info("%s removed an API key", user["display"] or "someone")
        return web.json_response({"ok": True})

    async def host_rdp(req):
        """A .rdp file for the device (1.135, owner 14 Dec): Windows opens it in Remote Desktop Connection. Only its
        name or address, and the RD Gateway if one is set: never a user name or password."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        target = monitor.rdp_target(h)
        if not target or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,253}", target):
            return web.json_response({"error": f"{h.name} has no Remote Desktop to connect to"}, status=404)
        gw = str(monitor.opts.get("rdp_gateway") or "").strip()
        lines = [f"full address:s:{target}", "prompt for credentials:i:1", "screen mode id:i:2", "use multimon:i:0",
                 "redirectclipboard:i:1", "authentication level:i:2"]
        if gw and re.fullmatch(r"[A-Za-z0-9.\-:]{1,253}", gw):
            lines += [f"gatewayhostname:s:{gw}", "gatewayusagemethod:i:1", "gatewaycredentialssource:i:4",
                      "gatewayprofileusagemethod:i:1"]
        user = await access.who(req)
        log.info("%s opened a Remote Desktop file for %s", user["display"] or "someone", h.name)
        name = re.sub(r"[^A-Za-z0-9._-]+", "-", h.name).strip("-") or "device"
        return web.Response(body=("\r\n".join(lines) + "\r\n").encode("utf-8"), content_type="application/x-rdp",
                            headers={"Content-Disposition": f'attachment; filename="{name}.rdp"', "Cache-Control": "no-store"})

    async def host_app_catalog(req):
        """The apps Rollcall can install on this device (1.143, owner 25 Dec): each with what's installed now and the newest."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h or not h.agent_id:
            raise web.HTTPNotFound()
        apps = monitor.software(h.agent_id).get("apps") or []
        return web.json_response({"apps": [{"id": c[0], "name": c[1], "group": c[2], "installed": appupdate.installed_as(apps, c),
                                            "latest": (monitor.winget.latest(c[0]) if monitor.winget else None) or ""}
                                           for c in appupdate.CATALOG]})

    async def host_agent_logs(req):
        """This device's agent logs, fetched now through its agent service (1.135, owner 17 Dec): admins only."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h or not h.agent_id:
            raise web.HTTPNotFound()
        ag0 = monitor.agents.agents.get(h.agent_id) if monitor.agents else None
        if ag0 and agent_os_key(ag0) == "macos":
            # A Mac (1.143): no connection kept open, so its log comes with a report. The page asks again until it has.
            if not agentlib.version_at_least(ag0.get("agent_version"), "1.2.0"):
                return web.json_response({"error": f"{h.name}'s logs can't be fetched yet: it needs macOS agent 1.2.0 or later (it updates itself)"}, status=409)
            now = time.time()
            got = monitor.agent_logs.get(h.agent_id)
            if got and now - (monitor.logs_asked.get(h.agent_id) or 0) < MAC_LOG_WAIT and got["at"] >= monitor.logs_asked[h.agent_id]:
                user = await access.who(req)
                log.info("%s read %s's agent logs", user["display"] or "someone", h.name)
                return web.json_response({"name": h.name, "files": got["files"], "at": got["at"]})
            if not monitor.mac_logs_wanted(h.agent_id, now):
                monitor.logs_asked[h.agent_id] = now
                monitor.agent_logs.pop(h.agent_id, None)
            live = await monitor.live_run(h, force=True)
            return web.json_response({"pending": True, "name": h.name, "detail":
                                      f"Asked {h.name} for its logs: they come with its next report" +
                                      (", in a few seconds (its agent service is connected)" if live else ", within 5 minutes")}, status=202)
        ws = monitor.live_ws_for(h)
        if ws is None:
            return web.json_response({"error": f"{h.name}'s agent service isn't connected just now, so its logs can't be fetched"}, status=409)
        ag = monitor.agents.agents.get(h.agent_id) if monitor.agents and h.agent_id else None
        if not actlib.agent_can({**(ag or {}), "agent_version": (h.agent_report or {}).get("agent_version")}):
            return web.json_response({"error": f"{h.name}'s logs can't be fetched yet: {actlib.needs(ag)}"}, status=409)
        r = await monitor.probe_via(h, ws, {"kind": "logs"}, 45)   # a laptop over the internet can be slow (owner 19 Dec)
        if r is None:
            return web.json_response({"error": f"{h.name} didn't answer in time"}, status=504)
        if "files" not in r:
            return web.json_response({"error": r.get("detail") or "It sent no logs"}, status=502)
        user = await access.who(req)
        log.info("%s read %s's agent logs", user["display"] or "someone", h.name)
        return web.json_response({"name": h.name, "files": r["files"], "at": time.time()})

    web_opened = webproxy.Opened()

    async def host_web(req):
        """The device's own web page, fetched by its relay's agent service (1.135, owner 15 Dec): admins only, and only
        where the device's Web page ports are set. Each request is signed for that relay with the exact address."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        if not h.web_ports:
            return web.Response(status=403, text=f"Opening {h.name}'s web page is off. Turn it on in its settings.")
        rh, ws = monitor.relay_for(h)
        if not h.relay:
            return web.Response(status=409, text=f"{h.name} isn't checked through an agent, so its page can't be opened this way.")
        if ws is None or rh is None:
            return web.Response(status=503, text=f"{h.name}'s agent isn't connected just now.")
        tm = re.fullmatch(r"([sp])(\d{1,5})", req.match_info["target"])   # s443: https on 443, p80: http on 80
        if not tm:
            raise web.HTTPNotFound()
        port = tm.group(2)
        if port not in h.web_ports.split(","):
            return web.Response(status=403, text=f"Port {port} isn't allowed for {h.name}.")
        scheme = "https" if tm.group(1) == "s" else "http"
        addr = h.ip or h.host
        if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}|\[[0-9A-Fa-f:]+\]", addr):
            return web.Response(status=400, text="Not a device address")
        default = (scheme == "https" and port == "443") or (scheme == "http" and port == "80")
        origin = f"{scheme}://{addr}" + ("" if default else f":{port}")
        path = "/" + req.match_info["path"]
        if req.query_string:
            path += "?" + req.query_string
        if len(path) > 3000 or any(c in path for c in "\r\n"):
            return web.Response(status=400, text="Address too long")
        prefix = req.headers.get("X-Ingress-Path", "") + f"/api/hosts/{h.key}/web/{tm.group(1)}{port}"
        site_host = req.headers.get("X-Forwarded-Host") or req.headers.get("Host") or ""
        site = f"{req.headers.get('X-Forwarded-Proto') or req.scheme}://{site_host}" if site_host else ""
        user = await access.who(req)
        who = user["name"] or user["id"] or "someone"
        if web_opened.first(who, h.key):
            log.info("%s opened %s's web page through %s", user["display"] or "someone", h.name, rh.name)
            monitor.exc_note(f"web|{h.key}", user["display"], True)
        msg = {"kind": "web", "url": origin + path, "method": req.method if req.method in ("POST", "PUT", "PATCH", "DELETE") else "GET",
               "cookie": webproxy.device_cookies(req.headers.get("Cookie", "")), "accept": req.headers.get("Accept", "")[:400],
               "headers": webproxy.to_device(req.headers, origin, site, prefix)}
        if req.method != "GET":
            body = await req.read()
            if len(body) > 4 * 1024 * 1024:
                return web.Response(status=413, text="Too much to send")
            msg["body"] = base64.b64encode(body).decode()
            msg["ctype"] = req.headers.get("Content-Type", "")[:200]
        r = await monitor.probe_via(rh, ws, msg, 25)
        if r is None:
            return web.Response(status=504, text=f"{rh.name} didn't answer in time.")
        if not r.get("status"):
            why = r.get("detail") or "no answer"
            if why == "not a host name or address":
                why = f"{rh.name}'s agent needs updating (Windows agent service 1.8.1, Linux agent 1.0.36 or later)"
            return web.Response(status=502, text=f"Couldn't open {h.name}'s page: {why}")
        if r.get("thumb"):
            seen = monitor.agent_settings["hosts"].setdefault(h.key, {})
            if not seen.get("web_cert"):
                seen["web_cert"] = r["thumb"]
                monitor._save_agent_settings()
            elif seen["web_cert"] != r["thumb"]:
                log.warning("%s's web page certificate has changed since it was first opened through %s", h.name, rh.name)
        data = base64.b64decode(r.get("data") or "")
        ctype = r.get("ctype") or "application/octet-stream"
        headers = {"Cache-Control": "no-store", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "no-referrer",
                   "Content-Security-Policy": webproxy.csp(prefix, site)}
        if 300 <= r["status"] < 400 and r.get("location"):
            loc = r["location"]
            u = urlparse(loc)
            if u.scheme in ("http", "https") and (u.hostname or "").lower() == addr.strip("[]").lower():
                p2 = str(u.port or (443 if u.scheme == "https" else 80))
                if p2 in h.web_ports.split(","):   # e.g. a printer's http page sending you to https: still through Rollcall
                    base = req.headers.get("X-Ingress-Path", "") + f"/api/hosts/{h.key}/web/{'s' if u.scheme == 'https' else 'p'}{p2}"
                    loc = base + (u.path or "/") + (("?" + u.query) if u.query else "")
            headers["Location"] = loc if loc.startswith(req.headers.get("X-Ingress-Path", "") + f"/api/hosts/{h.key}/web/") \
                else webproxy.rewrite_location(loc, prefix, origin)
        low = ctype.lower()
        if "text/html" in low or "text/css" in low:
            cs = re.search(r"charset=([\w-]+)", low)
            try:
                text = data.decode(cs.group(1) if cs else "utf-8", errors="replace")
            except LookupError:
                text = data.decode("latin-1")
            text = webproxy.rewrite_html(text, prefix, origin) if "html" in low else webproxy.rewrite_css(text, prefix, origin)
            data = text.encode("utf-8")
            ctype = ("text/html" if "html" in low else "text/css") + "; charset=utf-8"
        resp = web.Response(status=r["status"], body=data, headers={**headers, "Content-Type": ctype})
        for c in webproxy.to_browser(r.get("setcookie") or "", prefix, site.startswith("https:")):
            resp.headers.add("Set-Cookie", c)   # the device's cookies, kept in this browser under its path only
        return resp

    async def host_known_bad(req):
        """The firewall's log lines naming known-bad addresses, last day or week (?days=1|7): editors and admins."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        days = 7 if req.query.get("days") == "7" else 1
        return web.json_response(monitor.fwbad.view(h.key, days))

    async def host_known_bad_ack(req):
        """Acknowledge one known-bad address that got through (it stays listed, no longer amber)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        user = await access.who(req)
        if not monitor.fwbad.ack(h.key, str(body.get("id") or ""), user.get("display")):
            raise web.HTTPNotFound()
        monitor.publish_soon(h)
        return web.json_response({"ok": True})

    async def host_fw_events(req):
        """Sophos firewall mail or attack events from its syslog (?kind=mail|attack&q=&days=). Admins and editors
        only: mail details (sender, recipient, subject) are personal data."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        kind = req.query.get("kind", "mail")
        if kind not in ("mail", "attack"):
            raise web.HTTPBadRequest(text="bad kind")
        try:
            days = max(1, min(int(monitor.opts.get("history_days", 7)), int(req.query.get("days") or monitor.opts.get("history_days", 7))))
        except ValueError:
            raise web.HTTPBadRequest(text="bad filter")
        now = time.time()
        skip = (lambda ts, d: bool(monitor.log_hidden(logsearch.fw_row(ts, h.key, kind, d)))) if monitor.log_rules() else None
        got = await asyncio.to_thread(monitor.fw.query, h.key, kind, now - days * DAY, (req.query.get("q") or "")[:100], 500, now, skip)
        return web.json_response({**got, "days": days, "history_days": int(monitor.opts.get("history_days", 7))})

    async def logs_search(req):
        """Manage > Logs: one search over every device's logs. ?q=&since=&until=&sources=a,b&levels=a,b&format=csv
        Admins and editors; security events and failed logons for admins only, as on each device's page."""
        now = time.time()
        qs = req.query
        try:
            since = float(qs.get("since") or now - DAY)
            until = float(qs.get("until") or now)
        except ValueError:
            return web.json_response({"error": "since and until are times in seconds"}, status=400)
        q = (qs.get("q") or "")[:500]
        split = lambda k: {x for x in (qs.get(k) or "").lower().split(",") if x}  # noqa: E731
        names = {k: h.name for k, h in monitor.hosts.items()}
        admin = await access.is_admin(req)
        for st in (monitor.agentlog, monitor.elogs, monitor.logs, monitor.fw):
            st.flush()
        csvout = qs.get("format") == "csv"
        try:
            pick = logsearch.clean_pick(json.loads(qs.get("pick") or "null"))
        except ValueError:
            return web.json_response({"error": "bad tick boxes"}, status=400)
        res = await asyncio.to_thread(lambda *a: logsearch.search(monitor.store.conn(), *a), names, q, since, until, split("sources") or None,
                                      split("levels") or None, admin, 10000 if csvout else 500, now, monitor.log_rules(),
                                      qs.get("hidden") == "1", pick)
        if csvout:
            stamp = time.strftime("%Y%m%d-%H%M", time.localtime(now))
            return web.Response(text=logsearch.to_csv(res["rows"]), content_type="text/csv", charset="utf-8",
                                headers={"Content-Disposition": f'attachment; filename="rollcall-logs-{stamp}.csv"'})
        res["history_days"] = int(monitor.opts.get("history_days", 7))
        res["source_names"] = {k: v[0] for k, v in logsearch.SOURCES.items()}
        res["admin"] = admin
        return web.json_response(res)

    def logs_setup_data(admin: bool) -> dict:
        names = {k: h.name for k, h in monitor.hosts.items()}
        prov = monitor.ai_settings()[0]
        return {"saved": monitor.agent_settings.get("log_saved") or [],
                "rules": [{**r, "said": logsearch.rule_text(r, names)} for r in monitor.log_rules()],
                "ai": {"on": monitor.claude_on(), "name": hintlib.PROVIDERS[prov]["name"]}, "admin": admin,
                "devices": sorted(([k, h.name] for k, h in monitor.hosts.items()), key=lambda x: x[1].lower())}

    async def logs_setup(req):
        """Search logs: the saved searches, hide rules, and whether asking an AI is on."""
        return web.json_response(logs_setup_data(await access.is_admin(req)))

    async def logs_saved(req):
        """Save a search (by name: the same name replaces it), or delete one ({"delete": id})."""
        body = await req.json()
        saved = list(monitor.agent_settings.get("log_saved") or [])
        user = await access.who(req)
        if body.get("delete"):
            saved = [x for x in saved if x.get("id") != body["delete"]]
        else:
            name = str(body.get("name") or "").strip()[:60]
            if not name:
                return web.json_response({"error": "Give the search a name"}, status=400)
            qy = body.get("query") if isinstance(body.get("query"), dict) else {}
            t = str(qy.get("t") or "86400")
            if t not in ("3600", "86400", "604800", "all"):
                t = "86400"
            entry = {"id": secrets.token_hex(4), "name": name, "q": str(qy.get("q") or "")[:500], "t": t,
                     "sources": [x for x in qy.get("sources") or [] if x in logsearch.SOURCES],
                     "levels": [x for x in qy.get("levels") or [] if x in logsearch.LEVELS],
                     "pick": logsearch.clean_pick(qy.get("pick")), "by": user["display"] or "", "at": time.time()}
            saved = [x for x in saved if x.get("name", "").lower() != name.lower()] + [entry]
            if len(saved) > 50:
                return web.json_response({"error": "Up to 50 saved searches"}, status=400)
            log.info("%s saved the log search \"%s\"", user["display"] or "someone", name)
        monitor.agent_settings["log_saved"] = saved
        monitor._save_agent_settings()
        return web.json_response(logs_setup_data(await access.is_admin(req)))

    async def logs_rules(req):
        """Add a hide rule, or delete one ({"delete": id}). One that also stops events being kept: admins only."""
        body = await req.json()
        rules = monitor.log_rules()
        user = await access.who(req)
        admin = await access.is_admin(req)
        names = {k: h.name for k, h in monitor.hosts.items()}
        if body.get("delete"):
            gone = next((r for r in rules if r["id"] == body["delete"]), None)
            if gone and gone.get("drop") and not admin:
                return web.json_response({"error": "Only Home Assistant admins can remove a rule that stops events being kept"}, status=403)
            rules = [r for r in rules if r["id"] != body["delete"]]
            if gone:
                log.info("%s removed the log hide rule: %s", user["display"] or "someone", logsearch.rule_text(gone, names))
        else:
            try:
                rule = logsearch.clean_rule(body.get("rule") or {}, names)
            except ValueError as e:
                return web.json_response({"error": str(e)}, status=400)
            if rule["drop"] and not admin:
                return web.json_response({"error": "Only Home Assistant admins can stop events being kept"}, status=403)
            if len(rules) >= 100:
                return web.json_response({"error": "Up to 100 hide rules"}, status=400)
            rule.update(id=secrets.token_hex(4), by=user["display"] or "", at=time.time())
            rules.append(rule)
            log.info("%s added a log hide rule%s: %s", user["display"] or "someone", " (not kept)" if rule["drop"] else "",
                     logsearch.rule_text(rule, names))
        monitor.agent_settings["log_hide"] = rules
        monitor._save_agent_settings()
        return web.json_response(logs_setup_data(admin))

    def _ai_day():
        local = datetime.fromtimestamp(time.time(), TZ) if TZ else datetime.now()
        return local.strftime("%Y-%m-%d")

    async def _ai_answer(req, label: str, sent: str, preview: bool, what: str, red=None):
        opts = monitor.opts
        limit = int(opts.get("claude_hints_per_day") or 30)
        day = _ai_day()
        base = {"sent": sent, "left": monitor.claude.left_today(day, limit), "limit": limit}
        if preview:
            return web.json_response(base)
        if not monitor.claude_on():
            return web.json_response({**base, "error": "Hints from AI are off. An admin can turn them on under Settings → AI hints."}, status=409)
        prov, key, model = monitor.ai_settings()
        name = hintlib.PROVIDERS[prov]["name"]
        try:
            out = await monitor.claude.ask(monitor.ha.session, key, model, label, sent, day, limit, time.time(), prov,
                                           hintlib.LOGS_SYSTEM, 1600)
        except ValueError as e:
            log.warning("Asking %s about %s: %s", name, what, e)
            return web.json_response({**base, "left": monitor.claude.left_today(day, limit), "error": str(e)}, status=502)
        if not out["cached"]:
            user = await access.who(req)
            log.info("%s asked %s about %s", user["display"] or "someone", name, what)
        if red is not None:  # real names back in, for showing here; "What was sent" keeps the stand-ins
            out = {**out, "text": hintlib.unredact(out["text"], red), "names_back": True}
        return web.json_response({**base, **out, "left": monitor.claude.left_today(day, limit)})

    async def logs_ask(req):
        """Ask the AI about one event from Search logs (with preview, just show what would be sent). Never a
        security event or failed logon."""
        body = await req.json()
        r = body.get("row") if isinstance(body.get("row"), dict) else {}
        src = str(r.get("src") or "")
        if src not in logsearch.SOURCES:
            return web.json_response({"error": "Unknown source"}, status=400)
        # The entry as Rollcall has it, not as the browser sent it (1.132, security review R9): found again by its
        # time, device and source, so only a real log entry, with its real source and log, can be sent
        try:
            ts = float(r.get("ts"))
        except (TypeError, ValueError):
            return web.json_response({"error": "That isn't a log entry"}, status=400)
        hk = str(r.get("host") or "")
        names = {hk: monitor.hosts[hk].name} if hk in monitor.hosts else {}
        admin = await access.is_admin(req)
        found = await asyncio.to_thread(lambda: logsearch.search(monitor.store.conn(), names, "", ts - 1, ts + 1, {src}, None, admin,
                                                                 2000, time.time(), None, True, None))
        same = [x for x in found.get("rows") or [] if x.get("host") == hk and abs(float(x.get("ts") or 0) - ts) < 0.001
                and int(x.get("id") or 0) == int(r.get("id") or 0) and str(x.get("message") or "") == str(r.get("message") or "")]
        if not names or not same:
            return web.json_response({"error": "That entry isn't in the logs (any more)"}, status=400)
        r = same[0]
        src = str(r.get("src") or src)
        if src == "security" or str(r.get("log") or "").lower() in ("security", "failed logons"):
            return web.json_response({"error": "Security events are never sent to an AI"}, status=400)
        h = monitor.hosts.get(str(r.get("host") or ""))
        red = monitor.redactor()
        rep_ = (h.agent_report or {}) if h else {}
        lines = [f"Source: {logsearch.SOURCES[src][0]}" + (f" ({red(str(r.get('log')))})" if r.get("log") else ""),
                 f"Event ID: {int(r.get('id') or 0)}" if r.get("id") else "", f"Level: {str(r.get('level') or '')[:20]}",
                 f"Device: {red(str(rep_.get('os') or (h.model if h else '') or ''))}" if h else "",
                 f"Message: {red(str(r.get('message') or ''))[:1500]}"]
        fields = r.get("fields") if isinstance(r.get("fields"), dict) else {}
        if fields:
            lines.append("Details: " + "; ".join(f"{str(k)[:40]}={red(str(v))[:200]}" for k, v in list(fields.items())[:14]))
        sent = "What does this log entry mean, and does it need doing anything about?\n" + "\n".join(x for x in lines if x)
        return await _ai_answer(req, "log entry", sent, bool(body.get("preview")), "a log entry", red)

    async def logs_summary(req):
        """Ask the AI to sum up what a search found: each distinct event once, with counts, never security events."""
        body = await req.json()
        now = time.time()
        try:
            since, until = float(body.get("since") or now - DAY), float(body.get("until") or now)
        except (TypeError, ValueError):
            return web.json_response({"error": "since and until are times in seconds"}, status=400)
        names = {k: h.name for k, h in monitor.hosts.items()}
        for st in (monitor.agentlog, monitor.elogs, monitor.logs, monitor.fw):
            st.flush()
        srcs = {x for x in body.get("sources") or [] if x in logsearch.SOURCES} or set(logsearch.SOURCES)
        srcs.discard("security")  # never sent
        if not srcs:
            return web.json_response({"error": "Nothing to sum up (security events are never sent)."}, status=400)
        res = await asyncio.to_thread(lambda *a: logsearch.search(monitor.store.conn(), *a), names, str(body.get("q") or "")[:500], since, until,
                                      srcs, {x for x in body.get("levels") or [] if x in logsearch.LEVELS} or None, False,
                                      20000, now, monitor.log_rules(), False, logsearch.clean_pick(body.get("pick")))
        groups = logsearch.digest(res["rows"], names)
        if not groups:
            return web.json_response({"error": "Nothing to sum up (security events are never sent)."}, status=400)
        red = monitor.redactor()
        when = lambda t: datetime.fromtimestamp(t, TZ).strftime('%d %b %H:%M') if TZ else datetime.fromtimestamp(t).strftime('%d %b %H:%M')  # noqa: E731
        span = f"{when(since)} to {when(until)}"
        ndev = len({d for g in groups for d in g["devices"]})
        lines = [f"Search: {red(str(body.get('q') or '(everything)'))}", f"Time: {span}",
                 f"Found: {res['total']} entries from {ndev} device(s); each distinct one below, most serious and most frequent first:"]
        for g in groups:
            lines.append(f"- {g['count']}x {g['source']}{' / ' + red(g['log']) if g['log'] and g['log'] != g['source'] else ''}"
                         f"{' event ' + str(g['id']) if g['id'] else ''} [{g['level']}] on {len(g['devices'])} device(s), "
                         f"{when(g['first'])} to {when(g['last'])}: "
                         f"{red(g['message'])[:300]}")
        sent = ("Sum up what these logs show: what's going on, what stands out or needs attention, and what to check "
                "first. Say what looks like routine noise.\n" + "\n".join(lines))
        return await _ai_answer(req, "log summary", sent, bool(body.get("preview")), f"{res['total']} log entries", red)

    async def host_event_logs(req):
        """Other event logs from a Windows device (?log=&q=): the chosen ones with events kept, the logs it has, and
        one log's events. Admins and editors only: event text can name users, files and commands."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        now, hd = time.time(), int(monitor.opts.get("history_days", 7))
        counts = await asyncio.to_thread(monitor.elogs.counts, h.key)
        chosen = [c["log"] for c in eventlogs.chosen(monitor.opts)]
        logs = [{"log": n, "short": eventlogs.short(n), "count": counts.get(n, 0), "chosen": n in chosen}
                for n in chosen + sorted(k for k in counts if k not in chosen)]
        out = {"logs": logs, "history_days": hd, "has": len(await asyncio.to_thread(monitor.elogs.host_list, h.key)),
               "can_admin": await access.is_admin(req)}
        want = (req.query.get("log") or "")[:200]
        if want:
            skip = (lambda d: bool(monitor.log_hidden(logsearch.row_for("eventlogs", h.key, want, int(d.get("id") or 0),
                                                                         d.get("message") or "", d.get("fields") or {})))) if monitor.log_rules() else None
            out["view"] = {"log": want, "short": eventlogs.short(want),
                           **await asyncio.to_thread(monitor.elogs.query, h.key, want, (req.query.get("q") or "")[:100], now - hd * DAY, 300, now, skip)}
        return web.json_response(out)

    async def host_reading_set(req):
        """Name a log reading and set its alert limits (blank clears them)."""
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        body = await req.json()
        k = str(body.get("key") or "")
        if not re.fullmatch(r"[a-z0-9_]{1,24}", k):
            raise web.HTTPBadRequest(text=json.dumps({"error": "Unknown reading"}), content_type="application/json")
        try:
            c = clean_reading_setting(body)
        except ValueError as err:
            raise web.HTTPBadRequest(text=json.dumps({"error": str(err)}), content_type="application/json")
        if c:
            h.readings_cfg[k] = c
        else:
            h.readings_cfg.pop(k, None)
        if k == "memfree" and (h.ups_limits or {}).get("mem_warn") is not None:
            h.ups_limits = {x: v for x, v in h.ups_limits.items() if x != "mem_warn"}   # SNMP follows this one now
        monitor._save_hosts()
        svc = next((s for s in h.services if s.kind == "syslog"), None)
        if svc and svc.status != UNKNOWN:
            h.next_due = 0
        return web.json_response({"ok": True, "setting": c})

    async def host_syslog_ack(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        h.syslog_ack = time.time()
        monitor._save_hosts()
        log.info("%s: syslog alerts acknowledged", h.name)
        h.next_due = 0
        return web.json_response({"ack": h.syslog_ack})

    async def discovery_get(_req):
        return web.json_response(await monitor.discovery_view())

    async def discovery_scan(req):
        body = await req.json()
        user = await access.who(req)
        res = await monitor.start_scan(str(body.get("ranges") or "")[:2000], str(body.get("community") or "public")[:64], user["display"] or "")
        return web.json_response(res, status=400 if res.get("error") else 200)

    async def discovery_networks(req):
        body = await req.json()
        names = body.get("networks")
        if names is not None:
            known = {i["name"] for i in await monitor.interfaces()}
            names = [str(n) for n in names if str(n) in known] if isinstance(names, list) else []
            if not names:
                return web.json_response({"error": "pick at least one network"}, status=400)
            if set(names) == known:
                names = None  # all of them, including any added later
        user = await access.who(req)
        await monitor.set_networks(names, user["display"] or "")
        return web.json_response({"ok": True})

    async def discovery_cancel(_req):
        if monitor.scan and monitor.scan.finished is None:
            monitor.scan.cancelled = True
        return web.json_response({"ok": True})

    async def discovery_hide(req):
        body = await req.json()
        ip, hide = str(body.get("ip") or ""), bool(body.get("hide", True))
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return web.json_response({"error": "invalid address"}, status=400)
        hidden = set(monitor.discovery["hidden"])
        (hidden.add if hide else hidden.discard)(ip)
        monitor.discovery["hidden"] = sorted(hidden)[:2000]
        monitor._save_discovery()
        return web.json_response({"ok": True})

    async def syslog_forget(req):
        body = await req.json()
        monitor.syslog_unknown.pop(str(body.get("ip")), None)
        return web.json_response({"ok": True})

    def icons_list() -> list[dict]:
        if not ICONS_DIR.exists():
            return []
        meta = {}
        try:
            meta = json.loads((ICONS_DIR / "names.json").read_text())
        except (OSError, ValueError):
            pass
        return [{"id": "u:" + f.name, "name": meta.get(f.name) or f.stem, "url": "icons/" + f.name}
                for f in sorted(ICONS_DIR.iterdir(), key=lambda f: f.stat().st_mtime) if ICON_FILE.match(f.name)]

    async def icons_get(req):
        return web.json_response({"icons": icons_list()})

    async def icon_upload(req):
        """Body: the image itself. Header X-Icon-Name: a label for it."""
        ext = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "image/svg+xml": "svg"}.get(
            (req.content_type or "").lower())
        if not ext:
            return web.json_response({"error": "Use a PNG, JPEG, WebP or SVG image"}, status=400)
        data = await req.read()
        if not data or len(data) > 300 * 1024:
            return web.json_response({"error": "Images must be under 300 KB"}, status=400)
        magic = {"png": data[:8] == b"\x89PNG\r\n\x1a\n", "jpg": data[:3] == b"\xff\xd8\xff",
                 "webp": data[:4] == b"RIFF" and data[8:12] == b"WEBP",
                 "svg": b"<svg" in data[:2048].lower()}
        if not magic[ext]:
            return web.json_response({"error": "That file isn't the image type it says it is"}, status=400)
        if len(icons_list()) >= 200:
            return web.json_response({"error": "Up to 200 uploaded icons; delete some first"}, status=400)
        ICONS_DIR.mkdir(parents=True, exist_ok=True)
        fname = secrets.token_hex(6) + "." + ext
        (ICONS_DIR / fname).write_bytes(data)
        label = re.sub(r"[^\w .()+-]", "", (req.headers.get("X-Icon-Name") or "").strip())[:40] or "Uploaded"
        try:
            meta = json.loads((ICONS_DIR / "names.json").read_text())
        except (OSError, ValueError):
            meta = {}
        meta[fname] = label
        (ICONS_DIR / "names.json").write_text(json.dumps(meta))
        log.info("Uploaded icon %s (%s)", label, fname)
        return web.json_response({"id": "u:" + fname, "name": label, "url": "icons/" + fname}, status=201)

    async def icon_delete(req):
        fname = req.match_info["file"]
        if not ICON_FILE.match(fname):
            raise web.HTTPNotFound()
        (ICONS_DIR / fname).unlink(missing_ok=True)
        changed = False
        for h in list(monitor.hosts.values()):
            if h.icon == "u:" + fname:
                h.icon, changed = "", True
        if changed:
            monitor._save_hosts()
        return web.json_response({"ok": True})

    async def icon_file(req):
        fname = req.match_info["file"]
        path = ICONS_DIR / fname
        if not ICON_FILE.match(fname) or not path.exists():
            raise web.HTTPNotFound()
        # SVGs can carry script: shown through <img> it never runs, and this blocks it if opened directly.
        return web.Response(body=path.read_bytes(), content_type=ICON_TYPES[fname.rsplit(".", 1)[1]], headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox",
            "X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=86400"})

    async def delete_host(req):
        h = monitor.hosts.get(req.match_info["key"])
        if not h:
            raise web.HTTPNotFound()
        await monitor.delete_host(h)
        return web.json_response({"deleted": h.key})

    # Only Home Assistant's ingress gateway (and Rollcall itself) may use the dashboard's port: who's viewing comes
    # from a header the gateway sets, so anything else on Home Assistant's internal network could otherwise claim to
    # be an admin (review F4). Off outside Home Assistant, and can be turned off in the add-on's Configuration tab.
    ingress_from = {x.strip() for x in os.environ.get("PM_INGRESS_FROM", "172.30.32.2,127.0.0.1,::1").split(",") if x.strip()}
    refused_from: set = set()

    @web.middleware
    async def ingress_only(req, handler):
        if SUPERVISOR_TOKEN and monitor.opts.get("ingress_only", True) and req.remote not in ingress_from:
            if req.remote not in refused_from and len(refused_from) < 50:
                refused_from.add(req.remote)
                log.warning("Refused a request to the dashboard from %s: only Home Assistant's ingress may use it "
                            "(the add-on option 'Dashboard only through Home Assistant')", req.remote)
            raise web.HTTPForbidden(text="Open Rollcall from Home Assistant")
        return await handler(req)

    @web.middleware
    async def no_store(req, handler):
        resp = await handler(req)
        if req.path.startswith("/api/") and "Cache-Control" not in resp.headers:
            resp.headers["Cache-Control"] = "no-store"
        # Browser hardening that can't break the panel (1.132, security review N-04). Framing and a Content Security
        # Policy are left alone: Home Assistant shows the dashboard in a frame, and the page has inline script
        if not resp.prepared:
            resp.headers.setdefault("X-Content-Type-Options", "nosniff")
            resp.headers.setdefault("Referrer-Policy", "same-origin")
            # Compressed for a browser or API client that asks (1.141, review P1): the dashboard's refresh is about 8 KB
            # a device, every 10 s, and compresses to about a fiftieth. Through Home Assistant's ingress it's compressed
            # at the border instead (ingress doesn't ask for it), so this is for the dashboard's port opened directly
            if (isinstance(resp, web.Response) and "gzip" in req.headers.get("Accept-Encoding", "").lower()
                    and resp.body is not None and len(resp.body) >= COMPRESS_MIN
                    and resp.content_type in ("application/json", "text/html", "text/plain", "text/css", "application/javascript", "text/csv")
                    and "Content-Encoding" not in resp.headers):
                resp.enable_compression(web.ContentCoding.gzip)
        return resp

    # Request bodies read whole (settings, devices, a piece of an upload, a picture) are at most 4 MB. An export being
    # imported comes in 1 MB pieces (import/chunk), or streams straight to disk with its own 1 GB cap (import), so
    # nothing needs more (security and performance review of 1.112.2: was 512 MB for every request)
    app = web.Application(middlewares=[ingress_only, no_store], client_max_size=DASHBOARD_BODY_MAX)
    app.router.add_get("/api/presets", presets)
    app.router.add_post("/api/hosts", editor_only(add_host))
    app.router.add_put("/api/hosts/{key}", editor_only(update_host))
    app.router.add_get("/api/hosts/{key}/snmp", host_snmp)
    app.router.add_get("/api/icons", icons_get)
    app.router.add_post("/api/icons", editor_only(icon_upload))
    app.router.add_delete("/api/icons/{file}", editor_only(icon_delete))
    app.router.add_get("/icons/{file}", icon_file)
    app.router.add_get("/api/hosts/{key}/syslog", editor_only(host_syslog))   # raw logs: editors (1.140, review R5)
    app.router.add_get("/api/hosts/{key}/firewall-events", editor_only(host_fw_events))
    app.router.add_get("/api/hosts/{key}/known-bad", editor_only(host_known_bad))
    app.router.add_get("/api/hosts/{key}/rdp", editor_only(host_rdp))
    app.router.add_get("/api/hosts/{key}/agent-logs", admin_only(host_agent_logs))
    app.router.add_get("/api/hosts/{key}/app-catalog", admin_only(host_app_catalog))
    app.router.add_get("/api/hosts/{key}/dc-health", admin_only(host_dc_health))
    app.router.add_get("/api/hosts/{key}/dc-health/{id}", admin_only(host_dc_health_run))
    app.router.add_route("GET", "/api/hosts/{key}/web/{target}/{path:.*}", admin_only(host_web))
    for _m in ("POST", "PUT", "PATCH", "DELETE"):
        app.router.add_route(_m, "/api/hosts/{key}/web/{target}/{path:.*}", admin_only(host_web))
    app.router.add_get("/api/api-keys", admin_only(api_keys_list))
    app.router.add_get("/api/wg", admin_only(wg_list))
    app.router.add_post("/api/wg", admin_only(wg_make))
    app.router.add_delete("/api/wg/{id}", admin_only(wg_remove))
    app.router.add_post("/api/api-keys", admin_only(api_keys_add))
    app.router.add_delete("/api/api-keys/{id}", admin_only(api_keys_remove))
    app.router.add_post("/api/hosts/{key}/known-bad/ack", editor_only(host_known_bad_ack))
    app.router.add_get("/api/hosts/{key}/event-logs", editor_only(host_event_logs))
    app.router.add_get("/api/logs/search", editor_only(logs_search))
    app.router.add_get("/api/logs/setup", editor_only(logs_setup))
    app.router.add_post("/api/logs/saved", editor_only(logs_saved))
    app.router.add_post("/api/logs/rules", editor_only(logs_rules))
    app.router.add_post("/api/logs/ask", editor_only(logs_ask))
    app.router.add_post("/api/logs/summary", editor_only(logs_summary))
    app.router.add_post("/api/hosts/{key}/syslog/ack", editor_only(host_syslog_ack))
    app.router.add_post("/api/syslog/forget", editor_only(syslog_forget))
    app.router.add_get("/api/discovery", editor_only(discovery_get))
    app.router.add_post("/api/discovery/scan", editor_only(discovery_scan))
    app.router.add_post("/api/discovery/networks", editor_only(discovery_networks))
    app.router.add_post("/api/discovery/cancel", editor_only(discovery_cancel))
    app.router.add_post("/api/discovery/hide", editor_only(discovery_hide))
    app.router.add_post("/api/hosts/{key}/snmp/watch", editor_only(host_snmp_watch))
    app.router.add_post("/api/hosts/{key}/merge", editor_only(host_merge))
    app.router.add_post("/api/hosts/{key}/snmp/vpn-ignore", editor_only(host_snmp_vpn_ignore))
    app.router.add_post("/api/hosts/{key}/snmp/ignore", editor_only(host_snmp_ignore))
    app.router.add_post("/api/hosts/{key}/snmp/ack", editor_only(host_snmp_ack_item))
    app.router.add_post("/api/hosts/{key}/snmp/ups-limits", editor_only(host_ups_limits))
    app.router.add_post("/api/hosts/{key}/snmp/ack-restart", editor_only(host_snmp_ack))
    app.router.add_get("/api/hosts/{key}/ilo", host_ilo)
    app.router.add_get("/api/hosts/{key}/readings/available", host_readings)
    app.router.add_get("/api/hosts/{key}/starlink/map", host_starlink_map)
    app.router.add_post("/api/hosts/{key}/ilo/ack", editor_only(host_ilo_ack))
    app.router.add_post("/api/hosts/{key}/ilo/ignore", editor_only(host_ilo_ignore))
    app.router.add_post("/api/hosts/{key}/vmware/ignore", editor_only(host_vmware_ignore))
    app.router.add_post("/api/hosts/{key}/agent/vuln-skip", editor_only(host_vuln_skip))
    app.router.add_post("/api/hosts/{key}/agent/vuln-quiet", editor_only(host_vuln_quiet))
    app.router.add_post("/api/hosts/{key}/agent/compromise", editor_only(host_compromise))
    app.router.add_post("/api/compromise/everywhere", editor_only(host_compromise_everywhere))
    app.router.add_post("/api/hosts/{key}/notes", editor_only(host_notes))
    app.router.add_post("/api/hosts/{key}/readings", editor_only(host_reading_set))
    app.router.add_delete("/api/hosts/{key}", editor_only(delete_host))
    app.router.add_get("/", index)
    app.router.add_get("/api/status", status)
    app.router.add_get("/api/overview/list", overview_list)
    app.router.add_get("/api/views", views_get)
    app.router.add_post("/api/ui", ui_set)  # this person's own dashboard choices only, so open to all viewers
    app.router.add_get("/api/settings", editor_only(settings_get))
    app.router.add_post("/api/settings", editor_only(settings_post))
    app.router.add_get("/api/export", admin_only(export_data))  # holds the update-signing and HTTPS private keys
    app.router.add_post("/api/export", admin_only(export_data))  # the same, with passwords and keys sealed by a passphrase
    app.router.add_post("/api/starlink/dishes", editor_only(starlink_dishes))
    app.router.add_post("/api/import", admin_only(import_data))  # replaces everything, keys included
    app.router.add_post("/api/import/chunk", admin_only(import_chunk))
    app.router.add_get("/api/ha/entities", editor_only(ha_entities))
    app.router.add_get("/api/ha/devices", editor_only(ha_devices))
    app.router.add_get("/api/hosts/{key}/ha", editor_only(host_ha))   # a linked device's entities: editors (review R5)
    app.router.add_post("/api/hosts/{key}/ha/action", editor_only(host_ha_action))
    app.router.add_put("/api/views", editor_only(views_put))
    app.router.add_post("/api/check/{key}", check_now)  # harmless, so open to all viewers
    app.router.add_post("/api/reset", editor_only(reset))
    app.router.add_post("/api/reset/{key}", editor_only(reset))
    app.router.add_post("/api/maintenance-bulk", editor_only(maintenance_bulk))
    app.router.add_post("/api/resume-bulk", editor_only(resume_bulk))
    app.router.add_post("/api/maintenance/{key}", editor_only(maintenance))
    app.router.add_post("/api/resume/{key}", editor_only(resume))
    app.router.add_get("/api/hosts/{key}/details", host_details)
    app.router.add_get("/api/hosts/{key}/metrics", host_metrics)
    app.router.add_get("/api/hosts/{key}/live", host_live)
    app.router.add_post("/api/hosts/{key}/agent/ignore", editor_only(agent_ignore))
    app.router.add_post("/api/hosts/{key}/agent/sec-filter", editor_only(agent_sec_filter))
    app.router.add_post("/api/hosts/{key}/agent/disk", editor_only(agent_disk))
    app.router.add_post("/api/hosts/{key}/agent/resources", editor_only(agent_resources))
    app.router.add_post("/api/agents/tls", admin_only(agents_tls))
    app.router.add_get("/api/messages", admin_only(messages_list))
    app.router.add_post("/api/messages", admin_only(messages_send))
    app.router.add_post("/api/messages/included", admin_only(messages_included))
    app.router.add_post("/api/messages/{id}/cancel", admin_only(messages_cancel))
    app.router.add_get("/api/selfservice", admin_only(selfservice_get))     # Self Service (1.141): admins only
    app.router.add_post("/api/selfservice", admin_only(selfservice_set))
    app.router.add_post("/api/hosts/{key}/immich_key", admin_only(immich_key_set))
    app.router.add_post("/api/hosts/{key}/multiboot", editor_only(multiboot_set))
    app.router.add_get("/api/actions", admin_only(actions_list))  # actions from Rollcall (1.130): admins only
    app.router.add_post("/api/actions", admin_only(actions_send))
    app.router.add_post("/api/actions/{id}/cancel", admin_only(actions_cancel))
    app.router.add_get("/api/actions/devices", admin_only(actions_devices))   # on many devices at once (1.131)
    app.router.add_get("/api/deploy", admin_only(deploy_get))                  # deployment groups (1.146)
    app.router.add_get("/api/deploy/devices", admin_only(deploy_devices))
    app.router.add_get("/api/deploy/apps", admin_only(deploy_apps))
    app.router.add_post("/api/deploy", admin_only(deploy_save))
    app.router.add_post("/api/deploy/upload", admin_only(deploy_upload))           # your own installers (1.146)
    app.router.add_post("/api/deploy/packages", admin_only(deploy_package_save))
    app.router.add_delete("/api/deploy/packages/{id}", admin_only(deploy_package_delete))
    app.router.add_post("/api/deploy/{id}", admin_only(deploy_do))
    app.router.add_post("/api/actions/many", admin_only(actions_many))
    app.router.add_get("/api/actions/batches", admin_only(actions_batches))
    app.router.add_get("/api/actions/batches/{id}", admin_only(actions_batch))
    app.router.add_post("/api/actions/batches/{id}/cancel", admin_only(actions_batch_cancel))
    app.router.add_post("/api/hosts/{key}/agent/nic", editor_only(agent_nic))
    app.router.add_post("/api/hosts/{key}/agent/secret-scan", editor_only(agent_secret_scan))
    app.router.add_get("/api/software", software_search)
    app.router.add_get("/api/software/top", software_top)
    app.router.add_post("/api/hosts/{key}/agent/backup-forget", editor_only(agent_backup_forget))
    app.router.add_post("/api/hosts/{key}/agent/backup-ack", editor_only(agent_backup_ack))
    app.router.add_post("/api/hosts/{key}/agent/backup-manual", editor_only(agent_backup_manual))
    app.router.add_post("/api/hosts/{key}/ip-change", editor_only(host_ip_change))
    app.router.add_post("/api/whats-new/seen", admin_only(whats_new_seen))
    app.router.add_get("/api/checklist", admin_only(checklist_get))
    app.router.add_post("/api/checklist/skip", admin_only(checklist_skip))
    app.router.add_post("/api/hosts/{key}/agent/sfc", editor_only(agent_sfc))
    app.router.add_post("/api/hosts/{key}/agent/service", editor_only(agent_service))
    app.router.add_post("/api/hosts/{key}/agent/watch", editor_only(agent_watch))
    app.router.add_get("/api/exceptions", editor_only(exceptions))
    app.router.add_post("/api/exceptions/remove", editor_only(exceptions_remove))
    app.router.add_get("/api/action1", editor_only(action1_status))
    app.router.add_post("/api/action1/check", editor_only(action1_now))
    app.router.add_get("/api/changelog", admin_only(changelog))
    app.router.add_get("/api/offline", admin_only(offline_status))
    app.router.add_get("/api/offline/export", admin_only(offline_export))
    app.router.add_post("/api/offline/import", admin_only(offline_import))
    app.router.add_post("/api/hosts/{key}/agent/ack", editor_only(agent_ack))
    app.router.add_post("/api/hosts/{key}/alert-ack", editor_only(alert_ack))
    app.router.add_get("/api/search", search_view)
    app.router.add_get("/api/agents", editor_only(agents_list))
    app.router.add_post("/api/agents/approve-all", editor_only(agents_approve_all))
    app.router.add_post("/api/agents/approve/{pid}", editor_only(agents_approve))
    app.router.add_post("/api/agents/reject/{pid}", editor_only(agents_reject))
    app.router.add_delete("/api/agents/{aid}", editor_only(agents_revoke))
    app.router.add_post("/api/agents/rotate-key", editor_only(agents_rotate))
    app.router.add_get("/api/agents/script", editor_only(agents_script))
    app.router.add_post("/api/agents/auto-update", editor_only(agents_auto_update))
    app.router.add_post("/api/agents/rollout", editor_only(agents_rollout))
    app.router.add_post("/api/agents/servers", editor_only(agents_servers))
    app.router.add_post("/api/agents/networks", editor_only(agents_networks))
    app.router.add_post("/api/email/test", editor_only(email_test))
    app.router.add_post("/api/voice/test", editor_only(voice_test))
    app.router.add_post("/api/lookup", editor_only(name_lookup))
    app.router.add_get("/api/tools", editor_only(tools_info))
    app.router.add_post("/api/tools/run", editor_only(tools_run))
    app.router.add_post("/api/tools/allow", admin_only(tools_allow))
    app.router.add_post("/api/hosts/{key}/wake", editor_only(host_wake))
    app.router.add_post("/api/hosts/{key}/wake-mac", editor_only(host_wake_mac))
    app.router.add_get("/api/log", editor_only(addon_log))
    app.router.add_get("/api/database", editor_only(database_info))
    app.router.add_post("/api/hints/ask", editor_only(hints_ask))
    app.router.add_post("/api/hints/test", admin_only(hints_test))
    app.router.add_post("/api/database/check", editor_only(database_check))
    app.router.add_post("/api/database/compact", admin_only(database_compact))
    app.router.add_post("/api/acks/dismiss", editor_only(acks_dismiss))
    app.router.add_get("/api/agents/msi", editor_only(agents_msi))
    app.router.add_post("/api/agents/{aid}/update-now", editor_only(agents_update_now))
    return app


# --------------------------------------------------------------------------
# Dashboard tabs ("views"): saved filters shared by everyone who opens the panel
# --------------------------------------------------------------------------
VIEW_FIELDS = {
    "name": {"begins", "contains", "ends", "is", "not", "notcontains", "regex"},
    "address": {"begins", "contains", "ends", "is", "not", "notcontains", "regex"},
    "ip": {"in", "notin"},
    "os": {"is", "not"},
    "status": {"is", "not"},
    "role": {"contains", "notcontains"},
    "check": {"contains", "notcontains"},
    "uptime": {"below", "above"},
    "hardware": {"is", "not"},
    "group": {"is", "not"},
    "user": {"contains", "notcontains"},
}
VIEW_HARDWARE = {"physical", "virtual", "hyperv", "vmware", "kvm", "container", "unknown"}
VIEW_OS = {"windows", "linux", "none"}
VIEW_STATUS = {"green", "amber", "red", "degraded", "maintenance", "unknown", "problem", "offschedule"}
IP_RANGE_RE = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}(/\d{1,2}|-\d{1,3}(\.\d{1,3}){3}|-\d{1,3})?|\d{1,3}(\.(\d{1,3}|\*)){1,3})$")


def clean_views(raw) -> list[dict]:
    """Validate the tab list sent by the dashboard."""
    if not isinstance(raw, list) or len(raw) > 50:
        raise ValueError("expected a list of up to 50 tabs")
    out, ids = [], set()
    for v in raw:
        if not isinstance(v, dict):
            raise ValueError("invalid tab")
        name = str(v.get("name") or "").strip()
        if not name or len(name) > 40:
            raise ValueError("each tab needs a name of up to 40 characters")
        vid = str(v.get("id") or "").strip() or secrets.token_hex(4)
        if not re.match(r"^[a-z0-9]{1,16}$", vid) or vid in ids or vid in ("home", "all", "problems", "windows", "linux", "noagent"):
            vid = secrets.token_hex(4)
        ids.add(vid)
        rules = v.get("rules") or []
        if not isinstance(rules, list) or len(rules) > 20:
            raise ValueError(f"'{name}': up to 20 conditions")
        clean = []
        for r in rules:
            if not isinstance(r, dict):
                raise ValueError(f"'{name}': invalid condition")
            field, op = str(r.get("field") or ""), str(r.get("op") or "")
            value = str(r.get("value") if r.get("value") is not None else "").strip()
            if field not in VIEW_FIELDS or op not in VIEW_FIELDS[field]:
                raise ValueError(f"'{name}': unknown condition {field} {op}")
            if not value or len(value) > 200:
                raise ValueError(f"'{name}': every condition needs a value")
            if field == "ip":
                for part in re.split(r"[,\s]+", value):
                    if part and not IP_RANGE_RE.match(part):
                        raise ValueError(f"'{name}': '{part}' isn't an IP range (use 10.0.1.0/24, 10.0.1.10-50 or 10.0.1.*)")
            if field == "os" and value not in VIEW_OS:
                raise ValueError(f"'{name}': unknown OS '{value}'")
            if field == "hardware" and value not in VIEW_HARDWARE:
                raise ValueError(f"'{name}': unknown hardware type '{value}'")
            if field == "status" and value not in VIEW_STATUS:
                raise ValueError(f"'{name}': unknown status '{value}'")
            if field == "uptime":
                try:
                    if not 0 <= float(value) <= 100:
                        raise ValueError
                except ValueError:
                    raise ValueError(f"'{name}': uptime must be a percentage")
            if op == "regex":
                try:
                    re.compile(value)
                except re.error:
                    raise ValueError(f"'{name}': '{value}' isn't a valid pattern")
            clean.append({"field": field, "op": op, "value": value})
        # Devices left out by hand, whatever the conditions say (owner, 11 Dec): their keys
        excl = v.get("exclude") or []
        if not isinstance(excl, list) or len(excl) > 500:
            raise ValueError(f"'{name}': up to 500 devices left out")
        excl = sorted({str(k)[:100] for k in excl if str(k).strip()})
        out.append({"id": vid, "name": name, "match": "any" if v.get("match") == "any" else "all", "rules": clean,
                    **({"exclude": excl} if excl else {}),
                    **({"overview": False} if v.get("overview") is False else {})})  # its health bar on the new Overview
    return out


def load_views() -> list[dict]:
    try:
        return clean_views(json.loads(VIEWS_PATH.read_text()))
    except FileNotFoundError:
        return []
    except Exception as err:  # noqa: BLE001
        log.error("Could not read %s: %s", VIEWS_PATH, err)
        return []


def save_views(views: list[dict]) -> None:
    privfile.write(VIEWS_PATH, json.dumps(views, indent=2))


# --------------------------------------------------------------------------
# Export / import: everything the add-on has learnt, to move it to a new install
# --------------------------------------------------------------------------
BACKUP_FORMAT = "ping_monitor_backup"
RESTORE_DIR = DB_PATH.parent / "restore_pending"
BODY_TOKEN_MAX = 512 * 1024  # a router report (token in the body) is a few KB; read before it's known who sent it
REPORT_NAME = re.compile(r"^agent_reports/[0-9a-f]{6,32}\.json\Z")


def backup_files() -> dict[str, Path]:
    return {"hosts.json": HOSTS_PATH, "maintenance.json": MAINT_PATH, "agents.json": AGENTS_PATH,
            "agent_settings.json": AGENT_SETTINGS, "views.json": VIEWS_PATH, "ui_prefs.json": UI_PREFS_PATH, "imported_options.json": IMPORT_MARK,
            # the key that signs agent updates: restored with everything else, agents keep trusting updates
            "update_key.pem": UPDATE_KEY_PATH, "router_key.json": ROUTER_KEY_PATH,
            # built-in HTTPS: the same key, so agents keep trusting it after a restore
            "agent_tls_key.pem": AGENT_TLS.key_path, "agent_tls_cert.pem": AGENT_TLS.cert_path, "agent_tls.json": AGENT_TLS.state_path,
            "agent_tls_ca.pem": AGENT_TLS.ca_path, "agent_tls_ca2.pem": AGENT_TLS.ca2_path,
            "agent_tls_ca_key.pem": AGENT_TLS.ca_key_path,   # the authority's own key (1.140, review R6): sealed
            # 1.130 (owner, 11 Dec, moving to a new install): who gets messages and what was sent, the Fire TV pairing
            # key (or each TV asks to allow Rollcall again), backup windows, the last network scan, What's new seen
            "messages.json": MESSAGES_PATH, "actions.json": ACTIONS_PATH, "firetv_adbkey": FIRETV_KEY.path, "backup_windows.json": BW_PATH,
            "discovery.json": DISCOVERY_PATH, "whats_new.json": DB_PATH.parent / "whats_new.json", "offline.json": OFFLINE_PATH,
            "deploy.json": DEPLOY_PATH}   # deployment groups (1.146)


# Folders of one file per agent, exported whole: installed software (with its Recent changes) and where the password
# scan found passwords (never the passwords). Agents send both again only when they change.
BACKUP_DIRS = {"software": SOFTWARE_DIR, "secrets": SECRETS_DIR, "compromise": IOC_DIR}
BACKUP_DIR_FILE = re.compile(r"^[A-Za-z0-9_-]{1,64}\.json\Z")
# Passwords and API keys in the Configuration tab: left out of an export unless asked for, then encrypted with a
# passphrase (owner, 11 Dec: the Wordfence key was missing after moving)
SECRET_OPTIONS = ("threatfox_api_key", "smtp_password", "m365_client_secret", "claude_api_key", "openai_api_key", "gemini_api_key", "wordfence_api_key")


def _secrets_key(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode("utf-8")))


def seal_secrets(values: dict, passphrase: str) -> bytes:
    """The Configuration tab's passwords and keys, encrypted with the person's passphrase (scrypt, then Fernet:
    AES-128-CBC with an HMAC, so a wrong passphrase or a changed file is caught)."""
    from cryptography.fernet import Fernet
    salt = secrets.token_bytes(16)
    token = Fernet(_secrets_key(passphrase, salt)).encrypt(json.dumps(values).encode())
    return json.dumps({"format": "rollcall-secrets/1", "salt": base64.b64encode(salt).decode(), "data": token.decode()}).encode()


def open_secrets(blob: bytes, passphrase: str) -> dict:
    from cryptography.fernet import Fernet, InvalidToken
    try:
        d = json.loads(blob)
        assert d.get("format") == "rollcall-secrets/1"
        out = json.loads(Fernet(_secrets_key(passphrase, base64.b64decode(d["salt"]))).decrypt(d["data"].encode()))
    except InvalidToken:
        raise ValueError("That passphrase doesn't open the passwords and keys in this export")
    except Exception:  # noqa: BLE001
        raise ValueError("The passwords and keys in this export are damaged")
    return {k: str(v) for k, v in out.items() if k in SECRET_OPTIONS and isinstance(v, str)}


# Private keys and device passwords (1.132, security review R1/F-02): never in an export in the clear. With a
# passphrase they go in sealed.json with the Configuration tab's ones; without one they're left out, and an import
# keeps the install's own (the same keys, if it's the same install; agents need downloading again on a new one).
KEY_FILES = ("update_key.pem", "router_key.json", "agent_tls_key.pem", "agent_tls_ca_key.pem", "firetv_adbkey")
HOST_SECRETS = ("ilo_pass", "snmp_community", "opnsense_key", "opnsense_secret", "vmware_pass", "jellyfin_key", "plex_token",
                "starlink_cookie", "immich_key", *(f"{a}_key" for a in malib.APPS))
V3_SECRETS = ("auth_pass", "priv_pass")
SEALED_FORMAT = "rollcall-sealed/1"


def split_host_secrets(entries: list) -> tuple[list, dict]:
    """hosts.json without its passwords, and the passwords by device id."""
    clean, out = [], {}
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict):
            continue
        e = dict(e)
        got = {k: e.pop(k) for k in HOST_SECRETS if e.get(k)}
        v3 = e.get("snmp_v3")
        if isinstance(v3, dict) and any(v3.get(k) for k in V3_SECRETS):
            e["snmp_v3"] = {k: v for k, v in v3.items() if k not in V3_SECRETS}
            got["snmp_v3"] = {k: v3[k] for k in V3_SECRETS if v3.get(k)}
        for k in HOST_SECRETS:
            e.pop(k, None)
        if got and e.get("id"):
            out[str(e["id"])] = got
        clean.append(e)
    return clean, out


def merge_host_secrets(entries: list, found: dict, only_missing: bool = False) -> list:
    """Put device passwords back into hosts.json entries (by device id)."""
    for e in entries if isinstance(entries, list) else []:
        got = found.get(str(e.get("id"))) if isinstance(e, dict) else None
        if not isinstance(got, dict):
            continue
        for k, v in got.items():
            if k == "snmp_v3" and isinstance(v, dict):
                v3 = e.get("snmp_v3")
                if not isinstance(v3, dict):
                    v3 = e["snmp_v3"] = {}
                for kk, vv in v.items():
                    if kk in V3_SECRETS and isinstance(vv, str) and not (only_missing and v3.get(kk)):
                        v3[kk] = vv
            elif k in HOST_SECRETS and isinstance(v, str) and not (only_missing and e.get(k)):
                e[k] = v
    return entries


def seal_blob(content: dict, passphrase: str) -> bytes:
    from cryptography.fernet import Fernet
    salt = secrets.token_bytes(16)
    token = Fernet(_secrets_key(passphrase, salt)).encrypt(json.dumps(content).encode())
    return json.dumps({"format": SEALED_FORMAT, "salt": base64.b64encode(salt).decode(), "data": token.decode()}).encode()


def open_blob(blob: bytes, passphrase: str) -> dict:
    """sealed.json opened: {"options": {...}, "files": {name: bytes}, "hosts": {id: {...}}}, only the names it may hold."""
    from cryptography.fernet import Fernet, InvalidToken
    try:
        d = json.loads(blob)
        assert d.get("format") == SEALED_FORMAT
        out = json.loads(Fernet(_secrets_key(passphrase, base64.b64decode(d["salt"]))).decrypt(d["data"].encode()))
        files = {n: base64.b64decode(v) for n, v in (out.get("files") or {}).items() if n in KEY_FILES and isinstance(v, str)}
    except InvalidToken:
        raise ValueError("That passphrase doesn't open the keys and passwords in this export")
    except Exception:  # noqa: BLE001
        raise ValueError("The keys and passwords in this export are damaged")
    ek = out.get("enrol_key")
    return {"options": {k: str(v) for k, v in (out.get("options") or {}).items() if k in SECRET_OPTIONS and isinstance(v, str)},
            "files": files, "hosts": out.get("hosts") if isinstance(out.get("hosts"), dict) else {},
            "enrol_key": ek if isinstance(ek, str) and re.fullmatch(r"[A-Za-z0-9_-]{16,128}", ek) else None}


def make_backup(version: str | None, passphrase: str = "") -> bytes:
    """A zip of the host list, tabs, agent enrolments and settings, last reports and check history. Private keys and
    passwords (the agent signing key, the HTTPS key, the Fire TV key, device passwords, the Configuration tab's
    passwords and keys) only with a passphrase, then encrypted with it (sealed.json); without one, left out."""
    buf = io.BytesIO()
    counts = {}
    sealed = {"options": {}, "files": {}, "hosts": {}}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, path in backup_files().items():
            if not path.exists():
                continue
            if name in KEY_FILES:
                if passphrase:
                    sealed["files"][name] = base64.b64encode(path.read_bytes()).decode()
                continue
            if name == "hosts.json":
                try:
                    clean, sealed["hosts"] = split_host_secrets(json.loads(path.read_text()))
                except ValueError:
                    clean = []
                z.writestr(name, json.dumps(clean, indent=2))
                continue
            if name == "agents.json":   # the enrolment key only sealed, never in the plain file (1.140, review R1)
                try:
                    ag = json.loads(path.read_text())
                except ValueError:
                    ag = {}
                key = ag.pop("enrol_key", None) if isinstance(ag, dict) else None
                if passphrase and isinstance(key, str) and key:
                    sealed["enrol_key"] = key
                z.writestr(name, json.dumps(ag, indent=2))
                continue
            z.write(path, name)
        for f in sorted(AGENT_REPORTS.glob("*.json")) if AGENT_REPORTS.exists() else []:
            if re.match(r"^[0-9a-f]{6,32}\.json$", f.name):
                z.write(f, "agent_reports/" + f.name)
        for f in sorted(ICONS_DIR.iterdir()) if ICONS_DIR.exists() else []:
            if ICON_FILE.match(f.name):
                z.write(f, "icons/" + f.name)
        for folder, d in BACKUP_DIRS.items():
            for f in sorted(d.glob("*.json")) if d.exists() else []:
                if BACKUP_DIR_FILE.match(f.name):
                    z.write(f, f"{folder}/{f.name}")
        with tempfile.TemporaryDirectory() as tmp:
            # sqlite's backup API gives a consistent copy while the monitor keeps writing.
            snap = Path(tmp) / "history.db"
            src, dst = sqlite3.connect(DB_PATH), sqlite3.connect(snap)
            try:
                src.backup(dst)
                counts["history_rows"] = dst.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
            finally:
                src.close()
                dst.close()
            z.write(snap, "history.db")
        try:
            raw = json.loads(OPTIONS_PATH.read_text())
            raw.pop("hosts", None)
            kept = {k: raw.pop(k) for k in SECRET_OPTIONS if k in raw}   # passwords and keys: only sealed, never plain
            z.writestr("options.json", json.dumps(raw, indent=2))
            sealed["options"] = {k: v for k, v in kept.items() if v}
        except (OSError, ValueError):
            pass
        if passphrase:
            z.writestr("sealed.json", seal_blob(sealed, passphrase))
            counts["secrets"] = len(sealed["options"])
            counts["sealed"] = {"keys": sorted(sealed["files"]) + (["enrolment key"] if sealed.get("enrol_key") else []),
                                "device_passwords": len(sealed["hosts"])}
        else:
            counts["left_out"] = "private keys and passwords (exported without a passphrase)"
        try:
            counts["hosts"] = len(json.loads(HOSTS_PATH.read_text()))
            counts["agents"] = len(json.loads(AGENTS_PATH.read_text()).get("agents") or {})
        except (OSError, ValueError, AttributeError):
            pass
        z.writestr("manifest.json", json.dumps({"format": BACKUP_FORMAT, "version": 1, "addon_version": version,
                                                "created": time.time(), **counts}, indent=2))
    return buf.getvalue()


RESTORE_MAX = 64 * 1024 ** 3  # bytes actually unpacked, not what the zip says its files are; also the upload's limit
RESTORE_SPARE = 512 * 1024 ** 2   # left free on the disk after unpacking


def restore_room() -> int:
    """How much an export may take on disk, uploaded or unpacked: RESTORE_MAX, or what the data folder's disk has free
    less RESTORE_SPARE if that's less. It was a fixed 1 GB until 1.130 (owner, 11 Dec: an install with more than a
    year of history exported fine, then wouldn't import: "The export is too large")."""
    try:
        free = shutil.disk_usage(DB_PATH.parent if DB_PATH.parent.exists() else Path("/")).free
    except OSError:
        return RESTORE_MAX
    return max(0, min(RESTORE_MAX, free - RESTORE_SPARE))


def _too_large(need: int, room: int) -> str:
    gb = lambda n: f"{n / 1024 ** 3:.1f} GB"  # noqa: E731
    if room < RESTORE_MAX:
        return f"The export is too large for the space left on Home Assistant's disk ({gb(need)} needed, {gb(room)} free to use)"
    return f"The export is too large (over {gb(RESTORE_MAX)})"



# Size limits when an import is checked (1.140, security review R4): a JSON file is read whole to check it, so each
# has a ceiling, read a piece at a time, whatever size the zip claims. Far above anything real (a large install's
# hosts.json is a few MB).
TLS_STATE_PER_MIN, TLS_STATE_ADDRESSES = 240, 4096   # /agent/tls-state limits (review R3)
MANIFEST_MAX = 64 * 1024
JSON_ENTRY_MAX = 64 * 1024 * 1024


def _zip_json_bytes(z: zipfile.ZipFile, name: str, limit: int) -> bytes:
    if z.getinfo(name).file_size > limit:
        raise ValueError(f"{name} in the export is too large")
    with z.open(name) as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{name} in the export is too large")
    return data

def stage_restore(src) -> dict:
    """Check an export (a file, or bytes) and unpack it to be applied at the next start. Returns its manifest.
    Each file is copied out a piece at a time, counting what's really written (review F11)."""
    try:
        z = zipfile.ZipFile(src if isinstance(src, (str, Path)) else io.BytesIO(src))
    except zipfile.BadZipFile:
        raise ValueError("That isn't an export file from this add-on (not a zip)")
    with z:
        names = z.namelist()
        try:
            manifest = json.loads(_zip_json_bytes(z, "manifest.json", MANIFEST_MAX))
        except (KeyError, ValueError):
            raise ValueError("That isn't an export file from this add-on (no manifest)")
        if manifest.get("format") != BACKUP_FORMAT:
            raise ValueError("That isn't an export file from this add-on")
        # (exports before 1.132 carry the key files themselves: still accepted)
        allowed = set(backup_files()) | {"manifest.json", "history.db", "options.json", "secrets.json", "sealed.json"}
        for n in names:
            folder, _, leaf = n.partition("/")
            if n not in allowed and not REPORT_NAME.match(n) and not (n.startswith("icons/") and ICON_FILE.match(n[6:])) \
                    and not (folder in BACKUP_DIRS and BACKUP_DIR_FILE.match(leaf)):
                raise ValueError(f"Unexpected file in the export: {n}")
        room = restore_room()
        declared = sum(i.file_size for i in z.infolist())
        if declared > room:
            raise ValueError(_too_large(declared, room))
        for n in names:
            if n.endswith(".json"):   # each read with a size limit, never whole whatever it says (review R4)
                try:
                    data = _zip_json_bytes(z, n, JSON_ENTRY_MAX)
                    if n not in ("secrets.json", "sealed.json"):   # (those are checked when they're opened)
                        json.loads(data)
                except ValueError as err:
                    raise ValueError(str(err) if "too large" in str(err) else f"{n} in the export is damaged")
        if "agents.json" in names and not isinstance(json.loads(_zip_json_bytes(z, "agents.json", JSON_ENTRY_MAX)), dict):
            raise ValueError("agents.json in the export is damaged")
        shutil.rmtree(RESTORE_DIR, ignore_errors=True)
        RESTORE_DIR.mkdir(parents=True)
        total = 0
        for n in names:
            target = RESTORE_DIR / n
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(n) as fin, open(target, "wb") as fout:
                while piece := fin.read(1024 * 1024):
                    total += len(piece)
                    if total > room:
                        fout.close()
                        shutil.rmtree(RESTORE_DIR, ignore_errors=True)
                        raise ValueError(_too_large(total, room))
                    fout.write(piece)
    if (RESTORE_DIR / "history.db").exists():
        try:
            con = sqlite3.connect(RESTORE_DIR / "history.db")
            ok = con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            con.execute("SELECT COUNT(*) FROM checks").fetchone()
            con.close()
        except sqlite3.Error:
            ok = False
        if not ok:
            shutil.rmtree(RESTORE_DIR, ignore_errors=True)
            raise ValueError("The history in the export is damaged")
    (RESTORE_DIR / "ready").write_text(str(time.time()))
    return manifest


def apply_pending_restore() -> None:
    """At start-up, before anything is loaded: swap in an imported export.

    The data it replaces is kept in before_import_<time>/ in the data folder."""
    if not (RESTORE_DIR / "ready").exists():
        return
    keep = DB_PATH.parent / time.strftime("before_import_%Y%m%d_%H%M%S")
    keep.mkdir(parents=True, exist_ok=True)
    targets = {**backup_files(), "history.db": DB_PATH}
    staged_hosts = RESTORE_DIR / "hosts.json"
    if staged_hosts.exists() and HOSTS_PATH.exists():
        # Device passwords the export didn't bring (no passphrase, or before it had them): this install's own, for
        # the same device (1.132; exports leave them out unless sealed)
        try:
            _, mine = split_host_secrets(json.loads(HOSTS_PATH.read_text()))
            if mine:
                entries = merge_host_secrets(json.loads(staged_hosts.read_text()), mine, only_missing=True)
                privfile.write(staged_hosts, json.dumps(entries, indent=2))
        except (OSError, ValueError) as err:
            log.warning("Import: couldn't keep this install's device passwords: %s", err)
    for name, path in targets.items():
        staged = RESTORE_DIR / name
        if not staged.exists() and name not in ("history.db", "hosts.json", "agents.json", "agent_settings.json", "maintenance.json", "views.json"):
            continue   # an older export without it: keep this install's own (a Fire TV key, say)
        if path.exists():
            shutil.move(str(path), keep / name)
        for extra in ("-wal", "-shm", "-journal"):   # kept with the old copy: a WAL can hold its last results
            side = Path(str(path) + extra)
            if side.exists():
                shutil.move(str(side), keep / (name + extra))
        if staged.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(staged), path)
    for folder, d in BACKUP_DIRS.items():
        if (RESTORE_DIR / folder).exists():
            if d.exists():
                shutil.move(str(d), keep / folder)
            shutil.move(str(RESTORE_DIR / folder), d)
    if AGENT_REPORTS.exists():
        shutil.move(str(AGENT_REPORTS), keep / "agent_reports")
    if (RESTORE_DIR / "agent_reports").exists():
        shutil.move(str(RESTORE_DIR / "agent_reports"), AGENT_REPORTS)
    if (RESTORE_DIR / "icons").exists():
        if ICONS_DIR.exists():
            shutil.move(str(ICONS_DIR), keep / "icons")
        shutil.move(str(RESTORE_DIR / "icons"), ICONS_DIR)
    shutil.rmtree(RESTORE_DIR, ignore_errors=True)
    AGENT_TLS.reload()   # read before the import was applied: its HTTPS settings would otherwise be the old ones
    print(f"Imported an export; the previous data is kept in {keep}", flush=True)


_ONE_SERVER = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]+$")


def clean_servers(raw: str) -> str | None:
    """One address, or several tried in order (e.g. internal then external), as "a,b"."""
    parts = [p.strip().rstrip("/") for p in re.split(r"[,;\s]+", raw or "") if p.strip()]
    if not parts or len(parts) > 4 or not all(_ONE_SERVER.match(p) for p in parts):
        return None
    return ",".join(dict.fromkeys(parts))


class _ServerRE:  # keeps the old SERVER_RE.match(...) call sites working
    @staticmethod
    def match(v):
        return clean_servers(v) is not None


SERVER_RE = _ServerRE()


def update_public_key() -> str:
    """The public half of the update signing key, or "" if it can't be read (scripts then can't self-update)."""
    try:
        return SIGNER.public()
    except Exception as err:  # noqa: BLE001
        log.warning("Couldn't read the key that signs agent updates: %s", err)
        return ""


def build_agent_script(os_name: str, server: str, enrol_key: str, ignore_cert: bool, https_port: int | None = None) -> bytes:
    """The agent script with this add-on's address and enrolment key built in. https_port: where agents reach
    Rollcall's own HTTPS (None: not mapped), built into the shell agents with its authorities (issue 30)."""
    if os_name in SH_SCRIPTS:
        text = (SH_SCRIPTS[os_name] or SH_AGENT_SCRIPT).read_text(encoding="utf-8")
        text = text.replace('SERVER="__PM_SERVER__"', f'SERVER="{server}"', 1)
        text = text.replace('ENROL_KEY="__PM_ENROL_KEY__"', f'ENROL_KEY="{enrol_key}"', 1)
        ca = AGENT_TLS.cert_pem().strip() if AGENT_TLS.on else ""
        if "BEGIN CERTIFICATE" in ca and "'" not in ca:  # the authorities it trusts, built in (review F1, R6)
            text = text.replace("TLS_CA='__PM_TLS_CA__'", f"TLS_CA='{ca}'", 1)
            text = text.replace("TLS_CA_ID=''", f"TLS_CA_ID='{AGENT_TLS.bundle_id(ca)}'", 1)
            if https_port and 0 < int(https_port) < 65536:   # a new install's first report goes over HTTPS
                text = text.replace("TLS_PORT=''", f"TLS_PORT='{int(https_port)}'", 1)
        if os_name in OPENSSL_SH:   # Rollcall's key, for updates and signed HTTPS answers it checks with openssl (1.133)
            try:
                text = text.replace("RC_KEY='__PM_RC_KEY__'", f"RC_KEY='{SIGNER.public_pem()}'", 1)
            except Exception as err:  # noqa: BLE001
                log.warning("Couldn't read the key that signs agent updates: %s", err)
        if os_name == "openwrt":   # the router key, for updates and signed HTTPS answers it checks with usign (1.133)
            try:
                text = text.replace("USIGN_KEY='__PM_USIGN_KEY__'", f"USIGN_KEY='{ROUTER_KEY.public()}'", 1)
            except Exception as err:  # noqa: BLE001
                log.warning("Couldn't read the router signing key: %s", err)
        if ignore_cert:
            text = text.replace("IGNORE_CERT=0", "IGNORE_CERT=1", 1)
        return text.replace("\r\n", "\n").encode("utf-8")
    if os_name == "linux":
        text = LINUX_AGENT_SCRIPT.read_text(encoding="utf-8")
        text = text.replace('SERVER = "__PM_SERVER__"', f'SERVER = "{server}"', 1)
        text = text.replace('ENROL_KEY = "__PM_ENROL_KEY__"', f'ENROL_KEY = "{enrol_key}"', 1)
        text = text.replace('UPDATE_KEY = "__PM_UPDATE_KEY__"', f'UPDATE_KEY = "{update_public_key()}"', 1)
        if AGENT_TLS.on:  # pinned to Rollcall's own HTTPS key from the first report
            text = text.replace('TLS_PIN = "__PM_TLS_PIN__"', f'TLS_PIN = "{AGENT_TLS.pin()}"', 1).replace('TLS_PORT = 0', f'TLS_PORT = {AGENT_HTTPS_PORT}', 1)
        if ignore_cert:
            text = text.replace("IGNORE_CERT = False", "IGNORE_CERT = True", 1)
        return text.encode("utf-8")
    text = AGENT_SCRIPT.read_text(encoding="utf-8")
    text = text.replace("[string]$Server = '__PM_SERVER__'", f"[string]$Server = '{server}'", 1)
    text = text.replace("[string]$EnrolKey = '__PM_ENROL_KEY__'", f"[string]$EnrolKey = '{enrol_key}'", 1)
    text = text.replace("$UpdateKey = '__PM_UPDATE_KEY__'", f"$UpdateKey = '{update_public_key()}'", 1)
    if AGENT_TLS.on:  # pinned to Rollcall's own HTTPS key from the first report
        text = text.replace("$TlsPin = '__PM_TLS_PIN__'", f"$TlsPin = '{AGENT_TLS.pin()}'", 1).replace("$TlsPort = 0", f"$TlsPort = {AGENT_HTTPS_PORT}", 1)
    if ignore_cert:
        text = text.replace("[switch]$IgnoreCertificate,", "[switch]$IgnoreCertificate = $true,", 1)
    # Windows PowerShell 5.1 reads BOM-less scripts as ANSI; add a BOM so it's read as UTF-8.
    return b"\xef\xbb\xbf" + text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def _vt(v) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:3])


def _linux_script_version() -> str | None:
    try:
        m = re.search(r'^AGENT_VERSION = "([^"]+)"', LINUX_AGENT_SCRIPT.read_text(encoding="utf-8"), re.M)
        return m.group(1) if m else None
    except OSError:
        return None


def _sh_script_version(path: Path | None = None) -> str | None:
    try:
        m = re.search(r'^AGENT_VERSION="([^"]+)"', (path or SH_AGENT_SCRIPT).read_text(encoding="utf-8"), re.M)
        return m.group(1) if m else None
    except OSError:
        return None


def os_title(os_name: str) -> str:
    return {"openwrt": "Router (OpenWrt)", "freebsd": "Firewall (FreeBSD)", "macos": "Mac (macOS)"}.get(os_name, os_name.capitalize())


# The agents that send the compromise check's list, and from which version (Linux and macOS: 1.143)
IOC_AGENT_MIN = {"windows": "1.0.89", "linux": "2.0.7", "macos": "1.1.0"}


MAC_LOG_MAX = 200_000    # characters of a Mac's agent log kept (its newest)
MAC_LOG_WAIT = 600       # how long a request for a Mac's logs stands


def agent_os_key(agent: dict, report: dict | None = None) -> str:
    """windows, linux, openwrt (the router agent), freebsd (the firewall agent) or macos: what updates are set for."""
    r = report or {}
    if (r.get("agent_kind") or agent.get("agent_kind")) == "sh":
        if "macos" in (r.get("platform"), r.get("os_family"), agent.get("platform"), agent.get("os_family")) \
                or str(r.get("os") or agent.get("os") or "").startswith("macOS"):
            return "macos"
        if r.get("platform") == "freebsd" or re.search(r"pfSense|OPNsense|FreeBSD", str(r.get("os") or agent.get("os") or "")):
            return "freebsd"
        return "openwrt"
    return "linux" if (r.get("os_family") or agent.get("os_family")) == "linux" else "windows"


_VERSIONS: dict = {}


def _agent_versions() -> tuple[str | None, str | None]:
    """(service, script) versions from the Windows agent in this add-on, read again only when the file changes:
    it was read whole for every agent at start (hundreds of KB each time)."""
    try:
        st = AGENT_SCRIPT.stat()
    except OSError:
        return None, None
    key = (str(AGENT_SCRIPT), st.st_mtime_ns, st.st_size)
    if _VERSIONS.get("key") != key:
        try:
            text = AGENT_SCRIPT.read_text(encoding="utf-8")
        except OSError:
            return None, None
        m1 = re.search(r"^\$ServiceVersion = '([^']+)'", text, re.M)
        m2 = re.search(r"\$AgentVersion = '([^']+)'", text)
        _VERSIONS.update(key=key, v=(m1.group(1) if m1 else None, m2.group(1) if m2 else None))
    return _VERSIONS["v"]


def _service_version() -> str | None:
    """The agent service version the Windows agent in this add-on builds."""
    return _agent_versions()[0]


def _script_version() -> str | None:
    return _agent_versions()[1]


def _arrived_via(req) -> str:
    """"https": Rollcall's own HTTPS port; "own_cert": the agent port with your own certificate; "http": plain HTTP on
    the agent port (including anything a reverse proxy forwards to it)."""
    tr = req.transport
    try:
        port = (tr.get_extra_info("sockname") or (None, None))[1] if tr else None
        tls = bool(tr and tr.get_extra_info("sslcontext"))
    except Exception:  # noqa: BLE001
        return ""
    if tls:
        return "own_cert" if port == AGENT_PORT else "https"
    return "http"


def build_agent_app(monitor: Monitor) -> web.Application:
    """The small API the agents talk to, on its own LAN port.

    Only enrol and report live here; the dashboard stays behind HA ingress.
    """
    store = monitor.agents

    async def read_json(req) -> dict:
        try:
            body = await req.json()
        except (json.JSONDecodeError, ValueError):
            raise web.HTTPBadRequest(text="invalid JSON")
        if not isinstance(body, dict):
            raise web.HTTPBadRequest(text="expected an object")
        return body

    async def enrol(req):
        body = await read_json(req)
        if not store.check_key(body.get("enrol_key")):
            log.warning("Agent enrolment from %s refused: wrong enrolment key", req.remote)
            return web.json_response({"error": "wrong enrolment key"}, status=403)
        token = str(body.get("token") or "")
        if not agentlib.TOKEN_RE.match(token):
            raise web.HTTPBadRequest(text="invalid token")
        try:
            info = clean_enrol_info(body)
        except ValueError as err:
            raise web.HTTPBadRequest(text=str(err))
        state, rec = store.request(info, token, req.remote)
        if state == "limited":
            log.warning("Agent enrolment from %s refused: too many new requests from that address this hour", req.remote)
            return web.json_response({"error": "too many requests; try again later"}, status=429)
        if state == "approved":
            return web.json_response({"status": "approved"})
        if state == "rejected":
            return web.json_response({"status": "rejected"}, status=410)
        if state == "new":
            await monitor.agent_pending_notice(rec)
        return web.json_response({"status": "pending"}, status=202)

    async def report(req):
        auth = req.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        body = None
        if not token:  # the OpenWrt agent sends its token in the report: uclient-fetch can't add headers
            # Read before anyone's known, so kept to what a router report needs (a few KB), not the 4 MB other
            # agents may send once they've been recognised by their header (review F12)
            if (req.content_length or 0) > BODY_TOKEN_MAX:
                return web.json_response({"error": "report too big"}, status=413)
            # Read to the end, however it arrives: one read() only gives what has come so far, and over HTTPS a
            # report comes in several TLS records (it was cut short, and turned down as "invalid JSON")
            raw = bytearray()
            async for part in req.content.iter_chunked(65536):
                raw += part
                if len(raw) > BODY_TOKEN_MAX:
                    return web.json_response({"error": "report too big"}, status=413)
            raw = bytes(raw)
            try:
                body = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                raise web.HTTPBadRequest(text="invalid JSON")
            if not isinstance(body, dict):
                raise web.HTTPBadRequest(text="expected an object")
            token = str(body.get("agent_token") or "")
        state, agent = store.lookup(token)
        if state == "pending":
            return web.json_response({"status": "pending"}, status=202)
        if state != "approved":
            return web.json_response({"error": "unknown agent"}, status=401)
        if body is None:
            body = await read_json(req)
        body.pop("agent_token", None)  # never stored
        # Through a reverse proxy (e.g. the firewall's WAF) the sender is the proxy; it usually passes on the
        # original address. Shown for information only: it's whatever the proxy (or client) says.
        fwd = (req.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or None
        try:
            await monitor.receive_report(agent, body, req.remote, fwd, _arrived_via(req))
        except Exception as err:  # noqa: BLE001
            log.exception("Couldn't process the report from %s: %s", agent["hostname"], err)
            try:  # keep a copy to diagnose with
                (AGENT_REPORTS / f"failed-{agent['id']}.json").write_text(json.dumps(body, indent=1)[:2_000_000])
            except Exception:  # noqa: BLE001
                pass
            return web.json_response({"error": "report could not be processed"}, status=500)
        watch = monitor.watch_for(agent)
        resp = {"ok": True, "watch_services": watch}
        servers = monitor.agent_servers()
        if servers:
            resp["servers"] = servers  # agents use these from now on (plus the address they were installed with)
        route = monitor.agent_route()
        if route:
            resp["route"] = route  # agents (Windows 1.0.42, Linux 1.0.19 on) pick inside or outside by their own address
        # Signed with Rollcall's own key, so a reply changed on the way can't send agents elsewhere (Windows 1.0.53,
        # Linux 1.0.21 on only use addresses that come with a good signature)
        try:
            resp["config_sig"] = SIGNER.sign(updatesign.config_text(servers or [], route))
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign the agent addresses: %s", err)
        if agent["id"] in monitor.want_apps:
            resp["send_apps"] = True
        if agent["id"] in monitor.want_wp:
            resp["send_wordpress"] = True
        if agent["id"] in monitor.want_hw:
            resp["send_hardware"] = True
        if agent["id"] in monitor.want_svc:
            resp["send_services"] = True
        resp["secret_scan"] = monitor.secret_scan_config(agent)
        if agent_os_key(agent) == "macos" and monitor.mac_logs_wanted(agent["id"], time.time()):
            resp["send_logs"] = True   # macOS agent 1.2.0: its log with the next report
        if agent_os_key(agent) in ("linux", "macos"):
            # Linux agent 2.0.7 / macOS agent 1.1.0 on (1.143): the same list, without the rules (they're Windows')
            resp["compromise"] = {"on": bool(monitor.opts.get("compromise_check", True))}
            if agent["id"] in monitor.want_ioc:
                resp["send_ioc"] = True
        if agent.get("os_family") in (None, "windows") and agent.get("agent_kind") != "sh":
            resp["compromise"] = {"on": bool(monitor.opts.get("compromise_check", True))}  # Windows agent 1.0.89 on
            if monitor.opts.get("compromise_check", True) and "ioc_rules_v" in agent:
                v, blob = ioclib.rules_blob()
                if agent.get("ioc_rules_v") != v:  # Windows agent 1.0.92 on: its rules, signed
                    try:
                        resp["ioc_rules"] = {"v": v, "blob": blob, "sig": SIGNER.sign(blob.encode("ascii"))}
                    except Exception as err:  # noqa: BLE001
                        log.warning("Couldn't sign the compromise check rules: %s", err)
            if agent["id"] in monitor.want_ioc:
                resp["send_ioc"] = True
            if agent["id"] in monitor.want_dch:
                resp["send_dc_health"] = True
        if agent.get("os_family") in (None, "windows") and agent.get("agent_kind") != "sh":
            resp["sfc"] = monitor.sfc_config(agent)  # Windows agent 1.0.59 on
            resp["service"] = monitor.service_config(agent)  # Windows agent 1.0.72 on: whether to run the agent service
        elif agent.get("os_family") == "linux" and agent.get("agent_kind") != "sh":
            resp["service"] = monitor.service_config(agent)  # Linux agent 1.0.29 on
        elif agent_os_key(agent) == "macos":
            resp["service"] = monitor.service_config(agent)  # macOS agent 1.1.0 on (1.143)
        if agent["id"] in monitor.want_secrets:
            resp["send_secrets"] = True
        if agentlib.machine_key_list_due(body):  # Windows agent 1.0.83 on: compares its fixed machine keys locally
            ver, hashes = agentlib.machine_key_list()
            resp["machine_key_list"] = {"v": ver, "h": hashes}
        monitor.rollout_seen(agent, body)
        offer = monitor.agent_update_offer(agent, body)
        if offer:
            resp["agent_update"] = offer
        resp.update(monitor.tls_reply(agent))  # Windows 1.0.54, Linux 1.0.22, router 1.0.3 on move to HTTPS
        # The same, signed again with a serial that only goes up (Windows 1.0.58, Linux 1.0.23 on): an older signed
        # reply replayed later (an old address list, or "HTTPS on" after it was turned off) is refused (review F7)
        try:
            serial = monitor.sig_serial(servers or [], route, resp.get("tls"))
            resp["sig_serial"] = serial
            resp["config_sig2"] = SIGNER.sign(updatesign.config_text(servers or [], route) + f"serial={serial}\n".encode())
            if resp.get("tls"):
                resp["tls_sig2"] = SIGNER.sign(agenttls.tls_text(int(resp["tls"]["port"]), resp["tls"]["pin"]) + f"serial={serial}\n".encode())
            if isinstance(resp.get("service"), dict) and isinstance(resp["service"].get("relay"), dict):
                # Whether it's a relay and which ports it may use, signed (1.132, security review R2): agents from
                # Windows 1.0.95 / Linux 1.0.35 turn relaying off without it
                resp["relay_sig"] = SIGNER.sign(agentlive.relay_text(resp["service"]["relay"]) + f"serial={serial}\n".encode())
            if not resp.get("tls") and not monitor.tls_builtin():
                # HTTPS is off, said and signed (1.132, security review R4): agents no longer take a reply without
                # its HTTPS details to mean that, since someone on the way could remove them
                resp["tls_off_sig"] = SIGNER.sign(agenttls.TLS_OFF_TEXT + f"serial={serial}\n".encode())
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign the agent addresses with a serial: %s", err)
        try:
            resp.update(monitor.event_logs_reply(agent, resp.get("sig_serial")))  # Windows agent 1.0.65 on
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign the event logs for agents to read: %s", err)
        shown = monitor.messages_for(agent)
        if shown:
            resp["messages"] = shown  # Windows 1.0.54, Linux 1.0.22 on show them; each is signed
            monitor.messages_follow_up(agent)
        resp.update(monitor.actions_for(agent, _arrived_via(req)))  # Windows agent 1.0.87 on: signed, for this device only
        resp.update(monitor.self_service_for(agent))  # Windows agent 2.1.0 on (1.141): on or off, and signed offers
        try:
            resp.update(monitor.immich_key_reply(agent, body, _arrived_via(req), resp.get("sig_serial")))  # Linux agent 2.0.2 on
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign the Immich API key for the agent: %s", err)
        try:
            resp.update(monitor.media_reply(agent, body, _arrived_via(req), resp.get("sig_serial")))  # Windows 2.1.9, Linux 2.0.5 on
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign the apps for the agent to read: %s", err)
        return web.json_response(resp)

    async def update(req):
        """A newer agent for an approved agent that has been offered one.

        JSON with the script and its signature by Rollcall's own key, which agents check with the public key built into
        them (sig=rsa: Windows 1.0.53, Linux 1.0.21 on). Agent 2.0 (1.140): nothing else. Older agents checked an
        update with a key made from their token; they're no longer sent one and must be reinstalled."""
        auth = req.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        state, agent = store.lookup(token)
        if state != "approved":
            return web.json_response({"error": "unknown agent"}, status=401)
        os_name = "linux" if agent.get("os_family") == "linux" else "windows"
        if not monitor.agent_update_offer(agent, {"os_family": os_name, "agent_version": agent.get("agent_version")}):
            return web.json_response({"error": "no update offered"}, status=404)
        server = clean_servers(req.query.get("server") or "")
        if not server:
            raise web.HTTPBadRequest(text="invalid server address")
        server = ",".join(monitor.agent_servers()) or server  # the addresses set under Agents, if any
        body = build_agent_script(os_name, server, store.enrol_key, req.query.get("ignore_cert") == "1",
                                     getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT))
        if req.query.get("sig") != "rsa":
            log.warning("Didn't send %s an update: its agent is too old to check one with Rollcall's key; reinstall it",
                        agent.get("hostname"))
            return web.json_response({"error": "this agent is too old to update itself: reinstall it"}, status=410)
        try:
            signature = await asyncio.to_thread(SIGNER.sign, body)
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't sign the agent update: %s", err)
            return web.json_response({"error": "no signing key"}, status=503)
        # Recorded only now, when a signed update really goes back (1.140, review R7): a refused or unsigned request
        # mustn't count as the pilot having had it
        log.info("Sending the %s agent update to %s", os_name.capitalize(), agent.get("hostname"))
        monitor.rollout_sent(agent, os_name)
        return web.json_response({"script": base64.b64encode(body).decode(), "signature": signature})

    async def package(req):
        """One of your own installers, or its transform (1.146), for an agent fetching it to run a deployment group's
        step: only an approved agent, by its token; only over Rollcall's HTTPS (a transform or the installer can hold
        your settings); and only while that device has a step for this installer on its way. The agent checks the
        SHA-256 signed in the step before it runs anything."""
        auth = req.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        state, agent = store.lookup(token)
        if state != "approved":
            return web.json_response({"error": "unknown agent"}, status=401)
        if _arrived_via(req) not in ("https", "own_cert"):
            return web.json_response({"error": "only over Rollcall's HTTPS"}, status=403)
        pid, part = req.match_info["pid"], req.match_info["part"]
        if not re.fullmatch(r"p[0-9a-f]{10}", pid) or part not in ("installer", "transform"):
            raise web.HTTPNotFound()
        key = agent.get("host_key") or ""
        live = [a for a in monitor.actions.pending(key) + [x for x in monitor.actions.items if x["key"] == key and x["state"] == "running"]
                if a["action"] == "pkg_install" and a.get("url") == f"rollcall:{pid}"]
        if not key or not live or (part == "transform" and not any(a.get("mst") for a in live)):
            log.warning("%s asked for an installer it has no step for: refused", agent.get("hostname"))
            return web.json_response({"error": "no step for that installer"}, status=403)
        path = PACKAGES_DIR / pid / part
        if not path.is_file():
            raise web.HTTPNotFound()
        log.info("Sending %s the %s of %s", agent.get("hostname"), part, (monitor.deploy.package(pid) or {}).get("name") or pid)
        return web.FileResponse(path, headers={"Content-Type": "application/octet-stream", "Cache-Control": "no-store"})

    async def router_update(req):
        """A newer router agent, for a router agent offered one (1.133). It sends its token in the body (OpenWrt's
        uclient-fetch can't add headers) and asks twice: part=script for the script, part=sig for Rollcall's router
        key's usign signature of it, which it checks with usign before putting it in place."""
        try:
            body = await req.json()
        except ValueError:
            return web.json_response({"error": "bad request"}, status=400)
        state, agent = store.lookup(str(body.get("agent_token") or ""))
        os_name = agent_os_key(agent) if state == "approved" else ""
        if os_name not in SH_SCRIPTS:
            return web.json_response({"error": "unknown agent"}, status=401)
        def refused(why: str, status: int):
            # Said in the log (owner, 24 Dec: a firewall agent only logged "Couldn't fetch agent 2.0.1"), once an hour
            seen = monitor.__dict__.setdefault("_ru_said", {})
            if time.time() - seen.get(agent["id"], 0) > 3600:
                seen[agent["id"]] = time.time()
                log.warning("%s asked for its agent update and was refused: %s", agent.get("hostname"), why)
            return web.json_response({"error": why}, status=status)
        if not monitor.agent_update_offer(agent, {"agent_kind": "sh", "usign": agent.get("usign"), "sigcheck": agent.get("sigcheck"),
                                                  "os": agent.get("os"), "agent_version": agent.get("agent_version")}):
            return refused("no update is offered to it now (updates off, its staged update stopped, or it's up to date)", 404)
        server = clean_servers(str(body.get("server") or ""))
        if not server:
            return refused("the server address it sent isn't valid", 400)
        server = ",".join(monitor.agent_servers()) or server
        script = build_agent_script(os_name, server, store.enrol_key, str(body.get("ignore_cert")) == "1",
                                     getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT))
        if body.get("part") == "sig":
            try:   # the router agent checks with usign, the firewall agent with openssl and Rollcall's own key
                sig = await asyncio.to_thread(ROUTER_KEY.sign if os_name == "openwrt" else SIGNER.sign, script)
            except Exception as err:  # noqa: BLE001
                log.warning("Couldn't sign the router agent update: %s", err)
                return web.json_response({"error": "no signing key"}, status=503)
            # The signature is asked for last: only then has it had all of the update (1.140, review R7)
            monitor.rollout_sent(agent, os_name)
            return web.Response(text=sig, content_type="text/plain")
        log.info("Sending the %s agent update to %s", {"openwrt": "router", "macos": "Mac"}.get(os_name, "firewall"), agent.get("hostname"))
        return web.Response(body=script, content_type="text/plain")

    async def ping_view(_req):
        return web.json_response({"ok": True, "service": "ping-monitor-agent-api"})

    tls_state_seen: dict[str, list[float]] = {}   # address -> its requests in the last minute, least recent first

    async def tls_state(req):
        """Whether Rollcall's HTTPS is on, and its port and key, signed with the agent's own random number (1.132,
        security review F-01). An agent that has reported over HTTPS doesn't fall back to plain HTTP when HTTPS fails;
        it asks this over plain HTTP (sending no token) and goes back to plain HTTP only if the answer, signed for its
        number, says HTTPS is off, or moves to the port and key it gives. An old answer can't be replayed; nothing
        secret is in it."""
        nonce = req.query.get("nonce", "")
        if not re.match(r"^[0-9a-f]{32}$", nonce):
            return web.json_response({"error": "bad request"}, status=400)
        # Limits (1.140, security review R3): per address high enough for a site's agents behind one NAT recovering at
        # once (the answer is small, signed and holds nothing secret), and a hard cap on how many addresses are kept
        ip, now = req.remote or "", time.time()
        seen = [t for t in tls_state_seen.get(ip, []) if now - t < 60]
        if len(seen) >= TLS_STATE_PER_MIN:
            return web.json_response({"error": "too many"}, status=429)
        tls_state_seen.pop(ip, None)
        tls_state_seen[ip] = seen + [now]   # (re-added, so the dict stays in order of last use)
        if len(tls_state_seen) > TLS_STATE_ADDRESSES:
            for k in [k for k, v in tls_state_seen.items() if not v or now - v[-1] >= 60]:
                tls_state_seen.pop(k, None)
            while len(tls_state_seen) > TLS_STATE_ADDRESSES:   # still full of recent ones: the least recently used go
                tls_state_seen.pop(next(iter(tls_state_seen)))
        port = int(getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT) or 0)
        on = monitor.tls_builtin() and port > 0
        pin = AGENT_TLS.pin() if on else ""
        try:
            sig = await asyncio.to_thread(SIGNER.sign, agenttls.tls_state_text(nonce, on, port, pin))
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "can't sign"}, status=503)
        out = {"https": "on", "port": port, "pin": pin, "sig": sig} if on else {"https": "off", "sig": sig}
        if req.query.get("fmt") == "lines":
            # The firewall agent (1.133) has no JSON reader: Rollcall's signature on the first line, the text as signed after it
            return web.Response(text=f"sig={sig}\n" + agenttls.tls_state_text(nonce, on, port, pin).decode(), content_type="text/plain")
        if req.query.get("fmt") == "usign":
            # The router agent checks with usign (1.133): the text as signed, and Rollcall's router key's signature of it
            text = agenttls.tls_state_text(nonce, on, port, pin)
            try:
                out.update(text=text.decode(), usig=await asyncio.to_thread(ROUTER_KEY.sign, text))
            except Exception:  # noqa: BLE001
                return web.json_response({"error": "can't sign"}, status=503)
        return web.json_response(out)

    async def live(req):
        """The agent service's connection (agentlive.py): a WebSocket kept open, or, where something in between won't
        carry one, a post of its status every minute. Approved agents only, by their token, as for reports."""
        auth = req.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        state, agent = store.lookup(token)
        if state != "approved":
            return web.json_response({"error": "unknown agent"}, status=401)
        if req.method == "POST":
            if (req.content_length or 0) > agentlive.POST_MAX:
                return web.json_response({"error": "too big"}, status=413)
            body = await read_json(req)
            return web.json_response(monitor.live_post(agent, body))
        ws = web.WebSocketResponse(heartbeat=agentlive.KEEPALIVE, max_msg_size=agentlive.MAX_MSG)
        if not ws.can_prepare(req).ok:
            return web.json_response({"error": "expected a WebSocket"}, status=400)
        await ws.prepare(req)
        await monitor.live_open(agent, ws)
        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    try:
                        data = json.loads(msg.data)
                    except ValueError:
                        continue
                    if isinstance(data, dict):
                        await monitor.live_message(agent, ws, data)
                elif msg.type == WSMsgType.ERROR:
                    break
        finally:
            await monitor.live_closed(agent, ws)
        return ws

    app = web.Application(client_max_size=4 * 1024 * 1024)
    app.router.add_post("/agent/enrol", enrol)
    app.router.add_post("/agent/report", report)
    app.router.add_get("/agent/ping", ping_view)
    app.router.add_get("/agent/tls-state", tls_state)
    app.router.add_post("/agent/router-update", router_update)
    app.router.add_get("/agent/update", update)
    app.router.add_get("/agent/package/{pid}/{part}", package)   # your own installers (1.146)
    app.router.add_get("/agent/live", live)
    app.router.add_post("/agent/live", live)

    async def close_live(_app):  # the services reconnect once Rollcall is back
        for ws in list(monitor.live_ws.values()):
            await ws.close(code=1001, message=b"Rollcall is stopping")
        monitor.save_media_agent(time.time(), force=True)   # so an update picks up where it left off (1.145)
        monitor.blips.save()
    app.on_shutdown.append(close_live)
    apiv1.add_routes(app, monitor)   # the read-only API (#25, 1.135)
    return app


def agent_ssl_context(opts: dict) -> ssl.SSLContext | None:
    if not opts.get("agent_ssl"):
        return None
    cert = SSL_DIR / str(opts.get("agent_certfile") or "fullchain.pem")
    key = SSL_DIR / str(opts.get("agent_keyfile") or "privkey.pem")
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(cert, key)
    return ctx


class AgentListener:
    """The agent port, which can be switched between HTTP and HTTPS (or given a new
    certificate) without restarting the add-on."""

    def __init__(self, monitor: Monitor):
        self.runner = web.AppRunner(build_agent_app(monitor), access_log=None)
        self.site: web.TCPSite | None = None
        self.ctx: ssl.SSLContext | None = None
        self.tls_site: web.TCPSite | None = None  # built-in HTTPS (agenttls.py), beside the agent port
        self.plain_on = True
        monitor.agent_listener = self

    async def set_builtin(self, on: bool) -> None:
        """Start (or restart, with a new certificate) or stop Rollcall's own HTTPS for agents."""
        if not self.runner.server:
            await self.runner.setup()
        if self.tls_site:
            await self.tls_site.stop()
            self.tls_site = None
        if on:
            site = web.TCPSite(self.runner, "0.0.0.0", AGENT_HTTPS_PORT, ssl_context=AGENT_TLS.context(), reuse_address=True)
            await site.start()
            self.tls_site = site
            log.info("Agent API listening on port %d (HTTPS, Rollcall's own certificate; key %s)", AGENT_HTTPS_PORT, AGENT_TLS.pin()[:12])

    async def set_plain(self, on: bool) -> None:
        """Plain HTTP on the agent port can be turned off once agents use HTTPS (not when the port itself is HTTPS)."""
        if self.ctx is not None or on == self.plain_on:
            return
        if on:
            await self.start(None)
        elif self.site:
            await self.site.stop()
            self.site = None
            log.info("Agent API: plain HTTP on port %d turned off; agents use HTTPS on port %d", AGENT_PORT, AGENT_HTTPS_PORT)
        self.plain_on = on

    @property
    def https(self) -> bool:
        return self.ctx is not None

    async def start(self, ctx: ssl.SSLContext | None) -> None:
        if not self.runner.server:
            await self.runner.setup()
        site = web.TCPSite(self.runner, "0.0.0.0", AGENT_PORT, ssl_context=ctx, reuse_address=True)
        await site.start()
        self.site, self.ctx = site, ctx
        log.info("Agent API listening on port %d (%s)", AGENT_PORT, "HTTPS" if ctx else "HTTP")

    async def restart(self, ctx: ssl.SSLContext | None) -> None:
        """Swap to a new listener. Agents retry anything refused in the moment between the two.
        If the new one can't start, the old settings are put back."""
        old = self.ctx
        if self.site:
            await self.site.stop()
            self.site = None
        try:
            await self.start(ctx)
        except Exception:
            log.exception("Agent API could not restart on port %d; going back to the previous settings", AGENT_PORT)
            await self.start(old)
            raise


async def notification_target(ha: HomeAssistant, opts: dict) -> str:
    """Where tapping a phone notification goes: the notification_url setting, or this dashboard."""
    url = str(opts.get("notification_url") or "").strip()
    if not url:
        slug = await ha.addon_slug() or "local_ping_monitor"
        url = f"/{slug}"
    return url if url.startswith(("/", "http://", "https://")) else "/" + url


class LiveSettings:
    """Changes the add-on's settings from the dashboard and puts them into effect without a restart.

    The settings stay the add-on's options (what the Configuration tab shows): they're saved
    through the Supervisor, so both places always agree and exports keep working. Changes saved
    in the Configuration tab are noticed too, and applied the same way.
    """
    WATCH_SECONDS = 10

    def __init__(self, monitor: Monitor, access: Access, agent_listener: AgentListener | None):
        self.monitor, self.access, self.agent_listener = monitor, access, agent_listener
        self.lock = asyncio.Lock()
        self._mtime = self._options_mtime()
        self._stored: dict | None = None  # the Supervisor's copy as last seen (Configuration tab changes show there)

    @staticmethod
    def _options_mtime() -> float:
        try:
            return OPTIONS_PATH.stat().st_mtime
        except OSError:
            return 0.0

    @staticmethod
    def _read_raw() -> dict:
        try:
            raw = json.loads(OPTIONS_PATH.read_text())
            return raw if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            return {}

    def ssl_files(self) -> list[str]:
        try:
            return sorted(p.name for p in SSL_DIR.iterdir() if p.is_file() and not p.name.startswith("."))[:200]
        except OSError:
            return []

    async def check_agent_port(self, merged: dict) -> tuple[str, str] | None:
        """Problem with the agent HTTPS settings, if any (e.g. the certificate file is missing)."""
        for key, dflt in (("agent_certfile", "fullchain.pem"), ("agent_keyfile", "privkey.pem")):
            name = str(merged.get(key) or dflt)
            if not (SSL_DIR / name).is_file():
                return key, f"{name} isn't in Home Assistant's /ssl folder"
        try:
            await asyncio.to_thread(agent_ssl_context, merged)
            return None
        except (ssl.SSLError, OSError, ValueError) as err:
            return "agent_keyfile", f"The certificate and key can't be used together ({err})"

    async def apply(self, changed: dict) -> list[str]:
        """Put changed settings into effect now."""
        notes = self.monitor.apply_options(changed)
        if {"admin_only_changes", "editors"} & changed.keys():
            self.access.update(self.monitor.opts)
            log.info("Who can make changes: %s", "HA admins" + (f" and {', '.join(sorted(self.access.editors))}"
                     if self.access.editors else "") if self.access.enabled else "anyone who can open the panel")
        if "notification_url" in changed:
            self.monitor.click_url = await notification_target(self.monitor.ha, self.monitor.opts)
            log.info("Phone notifications will open %s", self.monitor.click_url)
        if set(settingslib.AGENT_PORT_KEYS) & changed.keys() and self.agent_listener:
            o = self.monitor.opts
            if o.get("agent_ssl") or self.agent_listener.https:
                try:
                    ctx = await asyncio.to_thread(agent_ssl_context, o)
                    await self.agent_listener.restart(ctx)
                    notes.append(f"the agent port now uses {'HTTPS' if ctx else 'HTTP'}; agents keep using the "
                                 f"address they were given, so set {'https' if ctx else 'http'}:// addresses under Agents")
                except Exception as err:  # noqa: BLE001
                    notes.append(f"the agent port couldn't switch ({err}); restart the add-on")
        return notes

    async def save(self, changes: dict, who: str = "") -> dict:
        """Check, save and apply changes from the dashboard. Raises ValueError with
        {key: problem} for anything that isn't allowed."""
        async with self.lock:
            clean, errors = settingslib.clean(changes)
            if errors:
                raise ValueError(errors)
            # What's saved is the Supervisor's copy (options.json is only written at start, so it can be behind);
            # what's in use is self.monitor.opts. A change counts if it differs from either.
            stored = await self.monitor.ha.read_options() if self.monitor.ha.enabled else None
            current = {**DEFAULTS, **(stored if stored is not None else self._read_raw())}
            changed = {k: v for k, v in clean.items() if self.monitor.opts.get(k) != v}
            unsaved = {k: v for k, v in clean.items() if current.get(k) != v}
            if not changed and not unsaved:
                return {"changed": [], "notes": []}
            merged = {**current, **clean}
            if changed.get("agent_ssl") and AGENT_TLS.on:
                raise ValueError({"agent_ssl": "Rollcall's own HTTPS for agents is on (Manage → Agents). Use one or the other: "
                                               "turn it off there first to use your own certificate on the agent port."})
            if set(settingslib.AGENT_PORT_KEYS) & changed.keys() and merged.get("agent_ssl"):
                problem = await self.check_agent_port(merged)
                if problem:
                    raise ValueError({problem[0]: problem[1]})
            saved = {k: v for k, v in merged.items() if k in DEFAULTS}  # only options config.yaml knows
            if self.monitor.ha.enabled:
                err = await self.monitor.ha.write_options(saved)
                if err:
                    raise RuntimeError(err)
            write_options_file(saved)  # the Supervisor doesn't write it until a restart
            self._mtime, self._stored = self._options_mtime(), saved
            notes = await self.apply(changed) if changed else []
            log.info("Settings changed from the dashboard%s: %s", f" by {who}" if who else "",
                     ", ".join(sorted(changed.keys() | unsaved.keys())))
            return {"changed": sorted(changed.keys() | unsaved.keys()), "notes": notes}

    async def watch(self) -> None:
        """Apply settings saved in the Configuration tab (or by the Supervisor) without a restart."""
        while True:
            await asyncio.sleep(self.WATCH_SECONDS)
            try:
                if self.monitor.ha.enabled:
                    # The Configuration tab saves through the Supervisor, which doesn't write options.json until a
                    # restart: look at its copy instead
                    stored = await self.monitor.ha.read_options()
                    if not stored or stored == self._stored:
                        continue
                    first, self._stored = self._stored is None, stored
                    if first:
                        continue  # what the add-on started with
                    raw = stored
                    write_options_file(stored)
                    self._mtime = self._options_mtime()
                else:
                    mtime = self._options_mtime()
                    if not mtime or mtime == self._mtime:
                        continue
                    self._mtime = mtime
                    raw = self._read_raw()
                    if not raw:
                        continue
                async with self.lock:
                    clean, errors = settingslib.clean({k: v for k, v in raw.items() if k in settingslib.LABELS})
                    for key, problem in errors.items():
                        log.warning("Configuration tab, %s: %s; keeping the current value", key, problem)
                    changed = {k: v for k, v in clean.items() if self.monitor.opts.get(k) != v}
                    if not changed:
                        continue
                    log.info("Configuration tab changes applied without a restart: %s", ", ".join(sorted(changed)))
                    for note in await self.apply(changed):
                        log.info("  %s", note)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("Couldn't apply changed settings")


async def main() -> None:
    opts = load_options()
    logging.basicConfig(
        level=getattr(logging, str(opts["log_level"]).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    logging.getLogger("aiohttp.access").setLevel(logging.WARNING)
    logging.getLogger("aiohttp.server").addFilter(watchdoglib.QuietDisconnects(log))
    logging.getLogger().addHandler(LOG_BUFFER)  # for Manage > Log if the Supervisor's log can't be read
    watchdog = watchdoglib.Watchdog(log)
    watchdog_task = watchdog.start()  # says where the add-on is stuck if something holds it up  # noqa: F841
    apply_pending_restore()
    # Everything in the data folder is for Rollcall's eyes only: files it makes from now on, and those already there
    os.umask(0o077)
    try:
        fixed = await asyncio.to_thread(privfile.tighten, DB_PATH.parent)
        if fixed:
            log.info("Made %d file(s) and folder(s) in the data folder readable by Rollcall only", fixed)
    except OSError as e:
        log.warning("Couldn't check the data folder's permissions: %s", e)
    new_install = not HOSTS_PATH.exists() and not AGENTS_PATH.exists()  # for defaults that differ for new installs
    try:  # made once (the first start of 1.92.1), then kept; a few seconds to make, so not on the first download
        fresh = not UPDATE_KEY_PATH.exists()
        await asyncio.to_thread(SIGNER.public)
        log.info("%s the key that signs agent updates (id %s)", "Made" if fresh else "Using", SIGNER.fingerprint())
    except Exception as err:  # noqa: BLE001
        log.error("Couldn't make or read the key that signs agent updates (%s): agents won't be offered updates", err)
    store = Store(DB_PATH)

    def stopping(*_):   # the Supervisor stopping the add-on: save the results waiting first
        try:
            store.close()
        finally:
            os._exit(0)
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            asyncio.get_running_loop().add_signal_handler(sig, stopping)
        except (NotImplementedError, RuntimeError):
            pass
    async with ClientSession(timeout=ClientTimeout(total=15)) as session:
        ha = HomeAssistant(session)
        monitor = Monitor(opts, store, ha)
        if monitor.imported:
            await ha.clear_option_hosts()
        monitor.click_url = await notification_target(ha, opts)
        log.info("Phone notifications will open %s", monitor.click_url)
        await detect_ping_mode()
        log.info("Checking hosts by %s", "ping" if PING_MODE == "icmp" else "TCP (ping isn't permitted)")
        global TZ
        cfg = await ha.get_json("/config")
        try:
            TZ = ZoneInfo((cfg or {}).get("time_zone") or os.environ.get("TZ") or "UTC")
        except Exception as err:  # noqa: BLE001
            log.warning("Couldn't use Home Assistant's time zone (%s); schedules use UTC", err)
            TZ = ZoneInfo("UTC")
        log.info("Schedules use the %s time zone", TZ)
        await monitor.attach_agents(AgentStore(AGENTS_PATH, AGENT_REPORTS))
        access = Access(opts, ha)
        monitor.whats_new = wnlib.WhatsNew(WHATS_NEW_PATH, CHANGELOG_PATH, os.environ.get("PM_VERSION"), not new_install)
        if access.enabled:
            log.info("Changes allowed for HA admins%s", f" and {', '.join(sorted(access.editors))}"
                     if access.editors else "")
        else:
            log.info("admin_only_changes is off: anyone who can open the panel can make changes")
        agent_listener: AgentListener | None = AgentListener(monitor)
        if not AGENT_TLS.decided():  # first start of 1.93.0: on for a new install, asked about (dashboard) otherwise
            AGENT_TLS.set(https=new_install, plain_http=True)
            log.info("Built-in HTTPS for agents: %s", "on (a new install)" if new_install else "off until an admin turns it on (Manage → Agents)")
        try:
            plain = not (monitor.tls_builtin() and not AGENT_TLS.plain_http)
            if plain or opts.get("agent_ssl"):
                await agent_listener.start(agent_ssl_context(opts))
            agent_listener.plain_on = plain or bool(opts.get("agent_ssl"))
        except Exception as err:  # noqa: BLE001
            log.error("Windows agent API could not start on port %d: %s", AGENT_PORT, err)
            agent_listener = None
        if agent_listener and monitor.tls_builtin():
            try:
                await asyncio.to_thread(AGENT_TLS.ensure_cert, monitor.tls_hosts())
                await agent_listener.set_builtin(True)
                await monitor.ca_check()   # no router or firewall agent left on the old authority: move now (review R6)
            except Exception as err:  # noqa: BLE001
                log.error("Agent HTTPS could not start on port %d: %s", AGENT_HTTPS_PORT, err)
        live = LiveSettings(monitor, access, agent_listener)
        monitor._settings_watch = asyncio.create_task(live.watch())
        runner = web.AppRunner(build_app(monitor, access, live), access_log=None)
        await runner.setup()
        await web.TCPSite(runner, "0.0.0.0", PORT).start()
        log.info("Dashboard listening on port %d", PORT)
        try:
            loop = asyncio.get_running_loop()
            await loop.create_datagram_endpoint(lambda: sysloglib.Receiver(monitor.on_syslog), local_addr=("0.0.0.0", SYSLOG_PORT))
            net = await ha.addon_network()
            monitor.syslog_port = net.get(f"{SYSLOG_PORT}/udp") if net else None
            if net:  # where agents reach Rollcall's own HTTPS from outside the add-on (None: the port isn't mapped)
                monitor.tls_public_port = net.get(f"{AGENT_HTTPS_PORT}/tcp")
            if net and not monitor.syslog_port:
                log.info("Syslog: receiver ready, but its port isn't mapped (add-on Configuration > Network)")
            else:
                log.info("Syslog: listening on UDP port %s", monitor.syslog_port or SYSLOG_PORT)

            async def flusher():
                while True:
                    await asyncio.sleep(1)
                    try:
                        monitor.logs.flush()
                        monitor.fw.flush()
                        monitor.elogs.flush()
                        monitor.agentlog.flush()
                    except Exception as err:  # noqa: BLE001
                        log.warning("Syslog: couldn't save messages: %s", err)
            monitor._syslog_flusher = asyncio.create_task(flusher())
        except Exception as err:  # noqa: BLE001
            log.error("Syslog receiver could not start on UDP port %d: %s", SYSLOG_PORT, err)
        # Agents, the dashboard and syslog are answered from here: only now the background work and checks start
        monitor._winget_task = asyncio.create_task(monitor.winget_loop())
        monitor._browser_task = asyncio.create_task(monitor.browser_feed_loop())
        monitor._bad_task = asyncio.create_task(monitor.badlist_loop())
        monitor._io_task = asyncio.create_task(monitor.io_loop())
        monitor._vload_task = asyncio.create_task(monitor.load_vulns())
        monitor._uptime_task = asyncio.create_task(monitor.uptime_loop())
        monitor._vulns_task = asyncio.create_task(monitor.vulns_loop())
        monitor._wp_task = asyncio.create_task(monitor.wp_loop())
        monitor._a1_task = asyncio.create_task(monitor.a1_loop())
        monitor._deploy_task = asyncio.create_task(monitor.deploy_loop())   # deployment groups (1.146)
        monitor._tp_task = asyncio.create_task(monitor.tp_loop())
        monitor._phone_task = asyncio.create_task(monitor.phone_actions_loop())   # notification buttons (1.144)
        monitor.mark_up(watchdog)
        await monitor.run()


if __name__ == "__main__":
    asyncio.run(main())
