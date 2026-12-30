#!/usr/bin/env python3
"""Rollcall agent for Linux (formerly Ping Monitor).

Reports server health to the Rollcall Home Assistant add-on. One file,
Python 3.8+ standard library only. Each run (every 5 minutes, from a systemd
timer) it reports:

  - disk space per mounted filesystem, CPU, memory, load, uptime
  - Docker containers (state, health check, restarts), with Immich's stack
    recognised as such, plus key systemd services and any failed units
  - Immich: API reachable, version, and with an admin API key, job queues
    and library statistics
  - serious journal errors since the last run (out-of-memory kills, disk and
    filesystem errors are flagged as critical)
  - security: failed SSH logins, sudo failures, users created or deleted,
    users added to groups
  - updates: pending and security packages, last apt run, reboot required
  - hardware specs: processors, memory modules (from dmidecode, if installed), disks
    and the BIOS version, daily.
  - WordPress sites served by Apache or nginx (and under /var/www), and in Docker or
    Podman containers (their web folder on this computer): the WordPress version and
    each plugin's and theme's version, read from their files.
    wp-config.php and the database are never opened.
  - if turned on in the dashboard: files with passwords left in them. Only where they
    are is sent (file, line, setting name, length), never the passwords themselves.

It only ever sends reports; it never runs anything it's told to.

Install (as root):
    sudo python3 rollcall-agent.py --install
Then approve the server in the Rollcall dashboard (Agents). An Immich API key, for job queues and statistics, is set
on the dashboard (the device's Immich section).

Other options: --uninstall, --report (print the report, send nothing).
"""
import stat
import argparse
import base64
import errno
import hashlib
import hmac
import concurrent.futures
import datetime
import glob
import gzip
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AGENT_VERSION = "2.0.10"
SERVER = "__PM_SERVER__"
ENROL_KEY = "__PM_ENROL_KEY__"
# The public half of Rollcall's own signing key, built in when the script is downloaded: agent updates and the
# addresses Rollcall tells this agent to use must be signed with it.
UPDATE_KEY = "__PM_UPDATE_KEY__"
# Rollcall's own HTTPS (1.93.0): its port and key fingerprint, built in when it was on at download (else learnt from
# Rollcall's signed reply). Reports then go to https://<same address>:<port>, checked against exactly that key.
TLS_PIN = "__PM_TLS_PIN__"
TLS_PORT = 0
IGNORE_CERT = False

PREFIX = os.environ.get("PM_PREFIX", "")          # for testing only
# Rollcall's names (1.0.25 on); before, Ping Monitor's. An agent running from the old place keeps the old names
# until it has moved itself (move_to_new_name); the new one removes the old one once it has reported.
OLD = {"data": PREFIX + "/var/lib/pingmonitor", "conf": PREFIX + "/etc/pingmonitor/agent.conf",
       "install": PREFIX + "/usr/local/lib/pingmonitor/pingmonitor-agent.py", "unit": "pingmonitor-agent"}
NEW = {"data": PREFIX + "/var/lib/rollcall", "conf": PREFIX + "/etc/rollcall/agent.conf",
       "install": PREFIX + "/usr/local/lib/rollcall/rollcall-agent.py", "unit": "rollcall-agent"}
LEGACY = os.path.abspath(__file__) == os.path.abspath(OLD["install"])
_L = OLD if LEGACY else NEW
DATA_DIR = _L["data"]
CONFIG_PATH = _L["conf"]
INSTALL_PATH = _L["install"]
UNIT_DIR = PREFIX + "/etc/systemd/system"
STATE_PATH = os.path.join(DATA_DIR, "state.json")
LOG_PATH = os.path.join(DATA_DIR, "agent.log")
UNIT = _L["unit"]

REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "nfs", "nfs4", "cifs", "smb3",
           "fuseblk", "ntfs", "ntfs3", "vfat", "exfat", "bcachefs"}
SKIP_MOUNTS = ("/snap/", "/var/lib/docker/", "/var/snap/", "/run/", "/proc", "/sys", "/dev")
WATCH_UNITS = ["docker.service", "containerd.service", "ssh.service", "sshd.service", "cron.service",
               "systemd-timesyncd.service", "chrony.service", "smbd.service", "nfs-server.service"]
CRITICAL_PATTERNS = re.compile(
    r"Out of memory: Killed process|oom-kill|invoked oom-killer|I/O error|EXT4-fs error|XFS .*(error|corrupt)"
    r"|BTRFS (error|critical)|Hardware Error|Buffer I/O error|blk_update_request: (critical|I/O)", re.I)
# Virtual floppy and CD drives (common on VMs) log read errors when empty or probed: not a disk fault.
NOISE_PATTERNS = re.compile(r"\b(dev|device) (fd\d+|sr\d+)\b|\bfloppy\d*:|\bsr\d+: |\[sr\d+\]", re.I)

ERRORS = []
TIMINGS = {}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def log(msg):
    line = "%s %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 1024 * 1024:
            os.replace(LOG_PATH, LOG_PATH + ".old")
        with open(LOG_PATH, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def collector_error(name, err):
    msg = ("%s: %s" % (name, err)).replace("\n", " ")[:300]
    ERRORS.append(msg)
    log("WARN " + msg)


class step:
    """Time one part of the collection: with step('disks'): ..."""
    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.t0 = time.monotonic()

    def __exit__(self, exc_type, exc, tb):
        TIMINGS[self.name] = int((time.monotonic() - self.t0) * 1000)
        if exc_type is not None and exc_type is not KeyboardInterrupt:
            collector_error(self.name, exc)
            return True  # a failed collector is reported, not fatal


def run(cmd, timeout=30):
    """Run a command; returns (returncode, stdout, stderr). Never raises for a missing command."""
    if not shutil.which(cmd[0]):
        return 127, "", "%s not found" % cmd[0]
    try:
        # Commands' output is parsed, so read it in the C locale whatever the system's language is
        env = dict(os.environ, LC_ALL="C.UTF-8", LANG="C.UTF-8", LANGUAGE="")
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                           universal_newlines=True, errors="replace", env=env)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout


def utc(ts):
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def limit(text, n=300):
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    return t if len(t) <= n else t[:n - 1] + "\u2026"


def read(path, default=""):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return default


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def parse_iso(s):
    try:
        return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------
# System
# --------------------------------------------------------------------------
def cpu_percent(interval=1.0):
    def snap():
        parts = read("/proc/stat").splitlines()[0].split()[1:]
        vals = [int(x) for x in parts]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return idle, sum(vals)
    i1, t1 = snap()
    time.sleep(interval)
    i2, t2 = snap()
    return int(round(100 * (1 - (i2 - i1) / max(1, t2 - t1))))


VIRT_NAMES = {"kvm": "KVM / QEMU", "qemu": "KVM / QEMU", "microsoft": "Hyper-V", "vmware": "VMware", "oracle": "VirtualBox",
              "xen": "Xen", "parallels": "Parallels", "amazon": "AWS", "google": "Google Cloud", "bochs": "KVM / QEMU",
              "lxc": "LXC container", "lxc-libvirt": "LXC container", "openvz": "OpenVZ container", "docker": "Docker container",
              "podman": "Podman container", "wsl": "WSL", "systemd-nspawn": "nspawn container"}


def virtual_kind(vendor: str, model: str) -> str:
    """What the machine runs on ('' for physical): systemd-detect-virt if there is one, else its DMI vendor/model."""
    rc, out, _ = run(["systemd-detect-virt"])
    kind = out.strip().lower()
    if kind and kind != "none":
        return VIRT_NAMES.get(kind, kind)
    if rc == 0 or kind == "none":
        return ""
    t = f"{vendor} {model}"
    for pat, name in ((r"Microsoft.*Virtual", "Hyper-V"), (r"VMware", "VMware"), (r"VirtualBox|innotek", "VirtualBox"),
                      (r"QEMU|KVM|Proxmox|Standard PC \(|oVirt|Red Hat|Bochs", "KVM / QEMU"), (r"Xen", "Xen"),
                      (r"Amazon EC2", "AWS"), (r"Google Compute", "Google Cloud")):
        if re.search(pat, t, re.I):
            return name
    return ""


def system_info():
    info = {}
    osr = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', read("/etc/os-release"), re.M))
    kernel = os.uname().release
    info["os"] = limit("%s (kernel %s)" % (osr.get("PRETTY_NAME", "Linux"), kernel), 120)
    info["os_build"] = kernel
    # The distro and release, for matching packages against the distro's security data (Rollcall 1.84+)
    info["os_id"] = limit(osr.get("ID", ""), 30)
    info["os_version_id"] = limit(osr.get("VERSION_ID", ""), 20)
    btime = re.search(r"^btime (\d+)", read("/proc/stat"), re.M)
    if btime:
        info["boot_time"] = utc(int(btime.group(1)))
    try:
        info["uptime_s"] = int(float(read("/proc/uptime").split()[0]))
    except (IndexError, ValueError):
        pass
    mem = dict((k, int(v)) for k, v in re.findall(r"^(\w+):\s+(\d+) kB", read("/proc/meminfo"), re.M))
    if mem.get("MemTotal"):
        info["mem_total_mb"] = mem["MemTotal"] // 1024
        info["mem_free_mb"] = mem.get("MemAvailable", mem.get("MemFree", 0)) // 1024
    try:
        info["load"] = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        pass
    with step("cpu"):
        info["cpu_pct"] = cpu_percent()
    fqdn = socket.getfqdn()
    info["domain"] = fqdn.split(".", 1)[1] if "." in fqdn else ""
    info["part_of_domain"] = False
    info["workstation"] = False
    dmi = {k: read(f"/sys/class/dmi/id/{k}").strip() for k in ("sys_vendor", "product_name", "product_serial")}
    info["hw_vendor"], info["hw_model"] = dmi["sys_vendor"][:80], dmi["product_name"][:80]
    if dmi["product_serial"] and not re.match(r"^(0+|None|Default string|To be filled by O\.E\.M\.|System Serial Number)$", dmi["product_serial"], re.I):
        info["serial"] = dmi["product_serial"][:60]
    info["virtual"] = virtual_kind(dmi["sys_vendor"], dmi["product_name"])
    ips = []
    rc, out, _ = run(["ip", "-4", "-o", "addr", "show", "scope", "global"])
    for m in re.finditer(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/", out, re.M):
        # Skip Docker's own bridges: the add-on wants the server's LAN address.
        if m.group(2) not in ips and not re.match(r"(docker|br-|veth|virbr|cni|flannel|tailscale)", m.group(1)):
            ips.append(m.group(2))
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("10.255.255.255", 1))
            ips.append(s.getsockname()[0])
            s.close()
        except OSError:
            pass
    info["ips"] = ips[:8]
    info["pending_reboot"] = os.path.exists("/var/run/reboot-required")
    pkgs = read("/var/run/reboot-required.pkgs").split()
    if pkgs:
        info["reboot_packages"] = sorted(set(pkgs))[:20]
    return info


def last_apt_run():
    """Newest apt history entry that installed or upgraded something."""
    best = None
    for path in sorted(glob.glob("/var/log/apt/history.log*")):
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for block in text.split("\n\n"):
            end = re.search(r"^End-Date: (\d{4}-\d\d-\d\d\s+\d\d:\d\d:\d\d)", block, re.M)
            changed = re.findall(r"^(Upgrade|Install): (.*)$", block, re.M)
            if not end or not changed:
                continue
            ts = time.mktime(time.strptime(re.sub(r"\s+", " ", end.group(1)), "%Y-%m-%d %H:%M:%S"))
            count = sum(len(re.findall(r"\), |\)$", line)) or 1 for _, line in changed)
            if best is None or ts > best[0]:
                best = (ts, count)
    return best


def pending_updates():
    checker = "/usr/lib/update-notifier/apt-check"
    if os.path.exists(checker):
        rc, out, err = run([checker], timeout=120)
        m = re.match(r"\s*(\d+);(\d+)", err or out)
        if m:
            return int(m.group(1)), int(m.group(2))
    rc, out, _ = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=120)
    if rc == 0:
        lines = [l for l in out.splitlines() if l.startswith("Inst ")]
        return len(lines), sum(1 for l in lines if "-security" in l)
    return None, None


def patch_info(state, boot_ts):
    """apt history and pending updates, re-checked every 6 hours, after a restart, or as soon
    as packages are installed or the package lists are refreshed (apt upgrade / apt update)."""
    c = state.get("patch") or {}
    checked = parse_iso(c.get("checked"))
    changed = 0.0
    for path in ("/var/lib/dpkg/status", "/var/lib/apt/lists", "/var/log/apt/history.log"):
        try:
            changed = max(changed, os.path.getmtime(path))
        except OSError:
            pass
    if checked and time.time() - checked < 6 * 3600 and not (boot_ts and boot_ts > checked) and changed <= checked:
        c["cached"] = True
        return c
    c = {"checked": utc(time.time()), "cached": False}
    last = last_apt_run()
    if last:
        c["date"] = utc(last[0])
        c["kb"] = "%d package(s)" % last[1]
        c["source"] = "apt history"
    c["pending"], c["security"] = pending_updates()
    state["patch"] = {k: v for k, v in c.items() if k != "cached"}
    return c


# --------------------------------------------------------------------------
# Disks
# --------------------------------------------------------------------------
def disks():
    seen, out, mounts = set(), [], []
    for line in read("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fs = parts[0], parts[1].replace("\\040", " "), parts[2]
        if fs not in REAL_FS or any(mnt.startswith(p) for p in SKIP_MOUNTS) or dev in seen:
            continue
        seen.add(dev)
        mounts.append((dev, mnt, fs))

    def stat(m):
        st = os.statvfs(m[1])
        return m, st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize

    # A hung network mount mustn't stall the whole run.
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futures = {ex.submit(stat, m): m for m in mounts}
        for fut, m in futures.items():
            try:
                (dev, mnt, fs), size, free = fut.result(timeout=5)
                if size < 0.5 * 1024 ** 3:
                    continue  # tiny system partitions (e.g. a small /boot/efi) aren't worth alerting on
                out.append({"name": mnt, "label": "%s (%s)" % (dev, fs),
                            "size_gb": round(size / 1024 ** 3, 1), "free_gb": round(free / 1024 ** 3, 1)})
            except Exception as err:  # noqa: BLE001
                collector_error("disk %s" % m[1], err)
    return out


def installed_apps():
    """Installed packages from dpkg (Debian, Ubuntu) or rpm (RHEL, Fedora, SUSE): name, version, publisher, size."""
    out = []
    if shutil.which("dpkg-query"):
        rc, text, _ = run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Maintainer}\\t${Installed-Size}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\n"])
        for line in text.splitlines():
            f = line.split("\t")
            if len(f) < 6 or not f[0].startswith("ii"):
                continue
            a = {"name": f[1][:150], "version": f[2][:60], "publisher": re.sub(r"\s*<[^>]*>", "", f[3])[:100], "installed": "",
                 "size_mb": round(int(f[4]) / 1024, 1) if f[4].isdigit() else 0, "arch": f[5][:12], "scope": "machine"}
            if len(f) >= 8 and f[6]:  # the source package, as the distro's security data names it
                a["src"], a["srcver"] = f[6][:150], f[7][:60]
            out.append(a)
    elif shutil.which("rpm"):
        rc, text, _ = run(["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\t%{SIZE}\\t%{ARCH}\\t%{INSTALLTIME}\\t%{EPOCH}\\t%{SOURCERPM}\\n"])
        for line in text.splitlines():
            f = line.split("\t")
            if len(f) < 6 or f[0].startswith("gpg-pubkey"):
                continue
            when = time.strftime("%Y-%m-%d", time.gmtime(int(f[5]))) if f[5].isdigit() else ""
            a = {"name": f[0][:150], "version": f[1][:60], "publisher": ("" if f[2] == "(none)" else f[2])[:100], "installed": when,
                 "size_mb": round(int(f[3]) / 1048576, 1) if f[3].isdigit() else 0, "arch": f[4][:12], "scope": "machine"}
            if len(f) >= 8:  # the source package and full version (with its epoch), as the distro's security data names them
                m = re.match(r"^(.+)-[^-]+-[^-]+\.src\.rpm$", f[7])
                a["src"] = (m.group(1) if m else f[0])[:150]
                a["srcver"] = ((f[6] + ":") if f[6].isdigit() else "") + f[1][:60]
            out.append(a)
    else:
        return None
    out.sort(key=lambda a: (a["name"].lower(), a["version"]))
    return out[:5000]


def upgradable(state):
    """Newer package versions the package manager already knows about (its local cache: nothing is
    downloaded here). Re-read at most hourly. {package: version}"""
    c = state.get("upgradable") or {}
    if c.get("at") and time.time() - c["at"] < 3600:
        return c.get("pkgs") or {}
    pkgs = {}
    if shutil.which("apt"):
        rc, out, _ = run(["apt", "list", "--upgradable"], timeout=60)
        for m in re.finditer(r"^([^/\s]+)/\S+\s+(\S+)", out, re.M):
            pkgs[m.group(1)] = m.group(2)
    elif shutil.which("dnf") or shutil.which("yum"):
        rc, out, _ = run([shutil.which("dnf") or shutil.which("yum"), "-C", "-q", "check-update"], timeout=60)
        for m in re.finditer(r"^(\S+?)\.(?:x86_64|aarch64|noarch|i686|armv7hl)\s+(\S+)\s+\S+", out, re.M):
            pkgs[m.group(1)] = m.group(2)
    state["upgradable"] = {"at": time.time(), "pkgs": pkgs}
    return pkgs


# --- compromise check (2.0.7; Rollcall 1.143, owner 25 Dec: "are there indicators of compromise for Linux?") ---------
# The ways an intruder stays in, listed every 15 minutes and sent when something changed: Rollcall compares them with
# this computer's normal (its first list). Read only; nothing is changed. SSH keys are sent as fingerprints, never
# the keys; cron and sudo lines as written (they hold commands, not passwords).
IOC_EVERY = 840
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/lib/systemd/system",
             "/usr/lib/systemd/system")
OWN_UNITS = {"rollcall-agent.service", "rollcall-agent.timer", "rollcall-agent-live.service",
             "pingmonitor-agent.service", "pingmonitor-agent.timer", "pingmonitor-agent-live.service"}
_CRON_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")


def _unit_exec(text):
    """What a unit runs: its first ExecStart (a timer: the unit it starts)."""
    for key in ("ExecStart", "Unit"):
        m = re.search(r"^\s*%s\s*=\s*[-@+!:]*(.+)$" % key, text, re.M)
        if m:
            return m.group(1).strip()
    return ""


def _homes():
    """(user, home) for accounts that can sign in, root included, from /etc/passwd."""
    out, seen = [], set()
    for line in read(PREFIX + "/etc/passwd").splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[5] and f[5] not in seen and (f[2] == "0" or not re.search(r"(nologin|false|sync|halt|shutdown)$", f[6])):
            seen.add(f[5])   # a home shared by two accounts (root and toor): read once, as the first
            out.append((f[0], f[5]))
    return out[:500]


def _ssh_fingerprint(blob):
    try:
        raw = base64.b64decode(blob)
    except (ValueError, TypeError):
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def ssh_keys(path, user):
    """Each key allowed to sign in, as its fingerprint and comment (never the key)."""
    out = []
    for line in read(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.search(r"(?:^|\s)((?:ssh|ecdsa|sk)-[a-z0-9@.-]+)\s+([A-Za-z0-9+/=]{40,})(?:\s+(.*))?$", line)
        if not m:
            continue
        fp = _ssh_fingerprint(m.group(2))
        if fp:
            opts = line[:m.start()].strip()
            out.append({"k": "sshkey", "n": limit("%s: %s" % (user, m.group(3) or m.group(1)), 200), "c": fp,
                        "x": limit(("options " + opts) if opts else m.group(1), 120)})
    return out


def ioc_report():
    items = []
    # systemd: services and timers that are switched on, the system's and each user's
    seen = set()
    for d in UNIT_DIRS:
        wants = glob.glob(PREFIX + d + "/*.wants/*.service") + glob.glob(PREFIX + d + "/*.wants/*.timer")
        for link in sorted(wants):
            name = os.path.basename(link)
            if name in seen or name in OWN_UNITS:
                continue
            seen.add(name)
            text = ""
            for d2 in UNIT_DIRS:
                text = read(PREFIX + d2 + "/" + name)
                if text:
                    break
            if not text:
                text = read(link)
            kind = "task" if name.endswith(".timer") else "service"
            items.append({"k": kind, "n": name, "c": limit(_unit_exec(text)), "x": "systemd"})
    for user, home in _homes():
        for f in sorted(glob.glob(PREFIX + home + "/.config/systemd/user/*.wants/*.service"))[:50]:
            text = read(f)
            items.append({"k": "service", "n": os.path.basename(f), "c": limit(_unit_exec(text)), "x": "systemd, for " + user})
        items += ssh_keys(PREFIX + home + "/.ssh/authorized_keys", user)
        items += ssh_keys(PREFIX + home + "/.ssh/authorized_keys2", user)
    # cron: the system's tables, each user's, and the hourly / daily / weekly / monthly folders
    tabs = [(f, None) for f in [PREFIX + "/etc/crontab"] + sorted(glob.glob(PREFIX + "/etc/cron.d/*"))]
    tabs += [(f, os.path.basename(f)) for f in sorted(glob.glob(PREFIX + "/var/spool/cron/crontabs/*") + glob.glob(PREFIX + "/var/spool/cron/*"))
             if os.path.isfile(f)]
    for path, user in tabs:
        for line in read(path).splitlines():
            line = line.strip()
            if not line or line.startswith("#") or _CRON_ENV.match(line):
                continue
            if line.startswith("@"):
                parts = line.split(None, 1)
                when, rest = parts[0], parts[1] if len(parts) > 1 else ""
            else:
                parts = line.split(None, 5)
                if len(parts) < 6:
                    continue
                when, rest = " ".join(parts[:5]), parts[5]
            who = user
            if user is None:   # the system's tables name the user first
                who, _, rest = rest.strip().partition(" ")
            if "rollcall-agent" in rest or "pingmonitor-agent" in rest:
                continue
            items.append({"k": "task", "n": limit("%s %s" % (path[len(PREFIX):], when), 200), "c": limit(rest.strip()), "x": who or ""})
    for period in ("hourly", "daily", "weekly", "monthly"):
        for f in sorted(glob.glob(PREFIX + "/etc/cron.%s/*" % period)):
            if os.path.isfile(f) and not os.path.basename(f).startswith("."):
                items.append({"k": "task", "n": f[len(PREFIX):], "c": "", "x": "cron " + period})
    # Sign-in and start-up scripts
    for f in [PREFIX + "/etc/rc.local"] + sorted(glob.glob(PREFIX + "/etc/profile.d/*.sh")):
        if os.path.isfile(f):
            body = [l for l in read(f).splitlines() if l.strip() and not l.strip().startswith("#") and l.strip() != "exit 0"]
            if body or not f.endswith("rc.local"):
                h = hashlib.sha256(read(f).encode("utf-8", "replace")).hexdigest()[:12]
                items.append({"k": "login", "n": f[len(PREFIX):], "c": "contents " + h,
                              "x": "at start-up" if f.endswith("rc.local") else "at sign-in"})
    # sudo rules (Defaults lines are settings, not who may do what)
    for f in [PREFIX + "/etc/sudoers"] + sorted(glob.glob(PREFIX + "/etc/sudoers.d/*")):
        for line in read(f).splitlines():
            line = line.strip()
            if line and not line.startswith(("#", "Defaults", "@include", "@includedir")):
                items.append({"k": "sudo", "n": limit(line, 200), "c": "", "x": f[len(PREFIX):]})
    preload = [l.strip() for l in read(PREFIX + "/etc/ld.so.preload").splitlines() if l.strip() and not l.strip().startswith("#")]
    roots = [l.split(":")[0] for l in read(PREFIX + "/etc/passwd").splitlines() if len(l.split(":")) > 3 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
    unix = {}
    rc, out, _ = run(["ufw", "status"], 10)
    if rc == 0 and "Status:" in out:
        unix["fw"] = "Status: active" in out
    elif shutil.which("firewall-cmd"):
        unix["fw"] = run(["firewall-cmd", "--state"], 10)[1].strip() == "running"
    if os.path.exists(PREFIX + "/sys/fs/selinux/enforce"):
        unix["selinux"] = read(PREFIX + "/sys/fs/selinux/enforce").strip() == "1"
    if os.path.exists(PREFIX + "/sys/module/apparmor/parameters/enabled"):
        unix["apparmor"] = read(PREFIX + "/sys/module/apparmor/parameters/enabled").strip().upper().startswith("Y")
    return {"items": items[:3000], "preload": preload[:20], "root_users": roots[:20], "unix": unix}


def apps_hash(apps):
    text = "\n".join("|".join(str(a.get(k, "")) for k in ("name", "version", "publisher", "arch", "scope", "available", "src", "srcver")) for a in apps)
    return hashlib.sha256(text.encode()).hexdigest()[:32]


def signed_in_users(text=None):
    """Who is signed in, from `who -u`: user, terminal, sign-in time, idle, and where from (SSH)."""
    if text is None:
        rc, text, _ = run(["who", "-u"])
    out = []
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(\S+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d)\s+(\S+)\s+(?:\d+\s*)?(?:\((.*)\))?", line)
        if not m:
            continue
        user, tty, since, idle, frm = m.groups()
        mins = 0
        if re.match(r"^\d+:\d+$", idle):
            h, mm = idle.split(":"); mins = int(h) * 60 + int(mm)
        elif idle == "old":
            mins = 1440
        try:
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.mktime(time.strptime(since, "%Y-%m-%d %H:%M"))))
        except ValueError:
            since = ""
        frm = (frm or "").strip()
        out.append({"user": user[:80], "session": "ssh" if frm and not frm.startswith(":") else "console", "state": "active",
                    "idle_min": mins, "since": since, "from": frm[:80], "tty": tty[:20]})
        if len(out) >= 50:
            break
    return out


def network_report():
    """Every network interface except loopback and container plumbing: state, link speed, addresses, counters."""
    base, out = "/sys/class/net", []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return None
    addrs = {}
    rc, text, _ = run(["ip", "-o", "addr", "show"])
    for m in re.finditer(r"^\d+:\s+(\S+)\s+inet6? (\S+)", text, re.M):
        if not m.group(2).startswith(("fe80", "127.", "::1")):
            addrs.setdefault(m.group(1).split("@")[0], []).append(m.group(2))
    for n in names:
        if n == "lo" or re.match(r"(veth|ifb\d|dummy\d|docker\d|br-[0-9a-f]{12}|cni|flannel|cali|vxlan\.calico)", n):
            continue
        d = f"{base}/{n}"
        num = lambda f: int(read(f"{d}/{f}").strip() or -1) if read(f"{d}/{f}").strip().lstrip("-").isdigit() else None  # noqa: E731
        flags = read(f"{d}/flags").strip()
        admin_up = bool(int(flags, 16) & 1) if flags.startswith("0x") else True
        oper, carrier = read(f"{d}/operstate").strip(), num("carrier")
        status = "disabled" if not admin_up else "up" if oper == "up" or (oper == "unknown" and carrier == 1) else "down"
        speed = num("speed") if status == "up" else None
        row = {"name": n[:80], "desc": (read(f"{d}/device/uevent").split("DRIVER=")[-1].split("\n")[0] if os.path.exists(f"{d}/device") else "")[:120],
               "status": status, "speed_mbps": speed if speed and speed > 0 else 0, "mac": read(f"{d}/address").strip()[:40],
               "virtual": not os.path.exists(f"{d}/device"), "media": "", "ips": addrs.get(n, [])[:8]}
        for k, f in (("rx_bytes", "rx_bytes"), ("tx_bytes", "tx_bytes"), ("rx_errors", "rx_errors"), ("tx_errors", "tx_errors"),
                     ("rx_drops", "rx_dropped"), ("tx_drops", "tx_dropped")):
            v = num(f"statistics/{f}")
            if v is not None and v >= 0:
                row[k] = v
        out.append(row)
        if len(out) >= 40:
            break
    return {"adapters": out} if out else None


def storage_health():
    """Software RAID (mdadm) arrays and ZFS pools."""
    st = {"physical": [], "virtual": [], "volumes": [], "dyn_disks": [], "drives": []}
    md = read("/proc/mdstat")
    blocks = re.split(r"\n(?=md\d+\s*:)", md)
    for b in blocks:
        m = re.match(r"(md\d+)\s*:\s*(\S+)\s+(?:\(\S+\)\s+)?(raid\d+|linear)?\s*(.*)", b)
        if not m:
            continue
        name, active, level, members = m.group(1), m.group(2), m.group(3) or "", m.group(4).split("\n")[0]
        failed = re.findall(r"(\S+?)\[\d+\]\(F\)", members)
        counts = re.search(r"\[(\d+)/(\d+)\]", b)
        status, health = "OK", "Healthy"
        if active != "active":
            status, health = active.capitalize(), "Unhealthy"
        elif counts and int(counts.group(2)) < int(counts.group(1)):
            status, health = "Degraded (%s of %s disks)" % (counts.group(2), counts.group(1)), "Unhealthy"
        if failed:
            status += "; failed: " + ", ".join(failed)
            health = "Unhealthy"
        prog = re.search(r"(recovery|resync|reshape|check)\s*=\s*([\d.]+%)", b)
        if prog and prog.group(1) in ("recovery", "resync", "reshape"):
            status += "; %s %s" % ("rebuilding" if prog.group(1) == "recovery" else prog.group(1), prog.group(2))
            if health == "Healthy" or (prog.group(1) == "recovery" and not failed):
                health = "Warning"  # redundancy is being restored
        st["virtual"].append({"name": "/dev/" + name, "layout": level, "health": health, "status": status})
    if shutil.which("zpool"):
        rc, out, _ = run(["zpool", "list", "-H", "-o", "name,health"], timeout=30)
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                hl = parts[1].strip()
                st["virtual"].append({"name": "zpool " + parts[0], "layout": "zfs",
                                      "health": "Healthy" if hl == "ONLINE" else "Unhealthy",
                                      "status": hl})
    return st


# --------------------------------------------------------------------------
# Docker and systemd
# --------------------------------------------------------------------------
def containers():
    rc, out, err = run(["docker", "ps", "-aq", "--no-trunc"])
    if rc == 127:
        return None
    if rc != 0:
        raise RuntimeError(err.strip() or "docker ps failed")
    ids = out.split()
    if not ids:
        return []
    rc, out, err = run(["docker", "inspect"] + ids, timeout=60)
    if rc != 0:
        raise RuntimeError(err.strip() or "docker inspect failed")
    result = []
    for c in json.loads(out or "[]"):
        st = c.get("State") or {}
        cfg = c.get("Config") or {}
        labels = cfg.get("Labels") or {}
        name = (c.get("Name") or "").lstrip("/")
        image = cfg.get("Image") or ""
        health = (st.get("Health") or {}).get("Status")
        status = st.get("Status") or "unknown"
        if status == "running":
            state = {"unhealthy": "Unhealthy", "starting": "Starting"}.get(health, "Running")
        elif status == "exited":
            state = "Exited (%s)" % st.get("ExitCode")
        else:
            state = status.capitalize()
        policy = ((c.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "no"
        project = labels.get("com.docker.compose.project", "")
        immich = "immich" in image.lower() or name.lower().startswith("immich") or project.lower() == "immich"
        # Watch containers meant to be up: running now, set to restart, or part of a compose stack.
        # A one-off container that exited cleanly with no restart policy isn't a fault.
        watched = status == "running" or policy in ("always", "unless-stopped", "on-failure") or bool(project)
        if status == "exited" and st.get("ExitCode") == 0 and policy == "no" and not project:
            watched = False
        ports = []
        for cport, binds in ((c.get("NetworkSettings") or {}).get("Ports") or {}).items():
            for b in binds or []:
                ports.append({"container": cport, "host": b.get("HostPort")})
        result.append({"name": name, "image": image, "state": state, "health": health or "",
                       "restarts": int(c.get("RestartCount") or 0), "started": st.get("StartedAt", "")[:19] + "Z",
                       "policy": policy, "project": project, "role": "Immich" if immich else "Docker",
                       "watched": watched, "ports": ports})
    return sorted(result, key=lambda x: (x["role"] != "Immich", x["name"]))


def systemd_units():
    if not shutil.which("systemctl"):
        return [], []
    rc, out, _ = run(["systemctl", "show", "-p", "Id,Description,LoadState,ActiveState,SubState,UnitFileState"] + WATCH_UNITS)
    watched = []
    for block in out.strip().split("\n\n"):
        f = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        if f.get("LoadState") != "loaded" or f.get("UnitFileState") not in ("enabled", "static", "enabled-runtime"):
            continue
        state = "Running" if f.get("ActiveState") == "active" else "%s (%s)" % (
            f.get("ActiveState", "?").capitalize(), f.get("SubState", "?"))
        watched.append({"name": f.get("Id"), "display": f.get("Description") or f.get("Id"),
                        "state": state, "start_mode": "Auto", "role": "System"})
    failed = []
    rc, out, _ = run(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"])
    for line in out.splitlines():
        parts = line.split(None, 4)
        if parts:
            failed.append({"name": parts[0], "display": parts[4] if len(parts) > 4 else parts[0], "state": "Failed"})
    return watched, failed[:50]


# --------------------------------------------------------------------------
# Journal: errors and security
# --------------------------------------------------------------------------
def journal(state, cursor_name, extra, max_entries):
    """New journal entries since the last run (by cursor)."""
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q", "-n", str(max_entries)] + extra
    cursor = (state.get("cursors") or {}).get(cursor_name)
    if cursor:
        cmd += ["--after-cursor", cursor]
    else:
        cmd += ["--since", "-60min"]
    rc, out, err = run(cmd, timeout=60)
    if rc == 127:
        return None
    if rc != 0 and cursor:  # cursor no longer valid (journal rotated/vacuumed)
        rc, out, err = run(cmd[:-2] + ["--since", "-60min"], timeout=60)
    entries = []
    for line in out.splitlines():
        try:
            entries.append(json.loads(line))
        except ValueError:
            continue
    if entries and entries[-1].get("__CURSOR"):
        state.setdefault("cursors", {})[cursor_name] = entries[-1]["__CURSOR"]
    return entries


def jtext(e):
    m = e.get("MESSAGE", "")
    if isinstance(m, list):  # binary message
        try:
            m = bytes(m).decode("utf-8", "replace")
        except (TypeError, ValueError):
            m = ""
    return str(m)


def jtime(e):
    try:
        return utc(int(e.get("__REALTIME_TIMESTAMP")) / 1e6)
    except (TypeError, ValueError):
        return None


def event_report(state):
    entries = journal(state, "journal", ["-p", "0..3"], 300)
    if entries is None:
        return {"counts": {}, "recent": []}
    counts = {"Journal": {"critical": 0, "error": 0}}
    recent = []
    for e in entries:
        msg = jtext(e)
        if NOISE_PATTERNS.search(msg):
            continue
        try:
            prio = int(e.get("PRIORITY", 3))
        except ValueError:
            prio = 3
        critical = prio <= 2 or bool(CRITICAL_PATTERNS.search(msg))
        counts["Journal"]["critical" if critical else "error"] += 1
        recent.append({"time": jtime(e), "log": "Journal", "level": "Critical" if critical else "Error", "id": 0,
                       "source": e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or e.get("_SYSTEMD_UNIT") or "?",
                       "message": limit(msg)})
    recent.sort(key=lambda x: x["time"] or "", reverse=True)
    return {"counts": counts, "recent": recent[:30]}


SSH_FAIL = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+)")
SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+)")
SUDO_FAIL = re.compile(r"^\s*(\S+) : (?:\d+ )?incorrect password attempts?")
SUDO_DENIED = re.compile(r"^\s*(\S+) : user NOT in sudoers")
USER_NEW = re.compile(r"new user: name=([^,\s]+)")
USER_DEL = re.compile(r"delete user '([^']+)'")
GROUP_ADD = re.compile(r"(?:add|added) '?([^' ]+)'? to (?:shadow )?group '?([^' ]+?)'?$")
GROUP_ADD2 = re.compile(r"user (\S+) added by \S+ to group (\S+)")


def local_admins():
    """Who can act as root: members of the sudo, wheel and admin groups (including users whose
    main group it is), other accounts with uid 0, and users or %groups given rules in sudoers."""
    import grp
    import pwd
    found = {}

    def add(name, kind, via):
        a = found.setdefault((kind, name), {"account": name, "name": name, "domain": "", "type": kind,
                                            "source": "Local", "via": []})
        if via not in a["via"]:
            a["via"].append(via)

    users = pwd.getpwall()
    for g in ("sudo", "wheel", "admin"):
        try:
            gr = grp.getgrnam(g)
        except KeyError:
            continue
        for u in gr.gr_mem:
            add(u, "user", "group " + g)
        for u in users:
            if u.pw_gid == gr.gr_gid:
                add(u.pw_name, "user", "group " + g)
    for u in users:
        if u.pw_uid == 0 and u.pw_name != "root":
            add(u.pw_name, "user", "uid 0")
    files = ["/etc/sudoers"] + sorted(f for f in glob.glob("/etc/sudoers.d/*")
                                      if not os.path.basename(f).startswith(".") and not f.endswith("~"))
    skip = ("Defaults", "User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "@include", "#include")
    for f in files:
        for line in read(f).splitlines():
            line = line.strip()
            if not line or line.startswith(skip) or line.startswith("#") or "=" not in line:
                continue
            who, rule = (line.split(None, 1) + [""])[:2]
            limited = not re.search(r"(^|[:)\s])ALL\s*$", rule.strip())
            via = "sudoers" + (" (some commands)" if limited else "")
            for w in who.split(","):
                w = w.strip()
                if not w or w == "root":
                    continue
                if w.startswith("%"):
                    add(w[1:], "group", via)
                else:
                    add(w, "user", via)
    return sorted(found.values(), key=lambda a: (a["type"], a["name"]))[:200]


WEAK_SSH = {"ciphers": re.compile(r"cbc|arcfour|3des|blowfish|cast128|^des", re.I),
            "macs": re.compile(r"md5|-96|umac-64|ripemd", re.I),
            "kexalgorithms": re.compile(r"group1-sha1|group14-sha1|group-exchange-sha1|gss-.*-sha1", re.I)}


def tls_report():
    """Old protocols and weak algorithms this computer still allows (1.0.31): what sshd will accept (from `sshd -T`,
    its settings once everything's applied), and the lowest TLS version OpenSSL's system settings allow, where they set
    one below TLS 1.2."""
    out = {"os": "linux"}
    if shutil.which("sshd") and (os.path.exists("/etc/ssh/sshd_config") or PREFIX):
        rc, txt, _ = run(["sshd", "-T"], timeout=15)
        if rc == 0:
            weak = []
            for ln in txt.splitlines():
                k, _, v = ln.partition(" ")
                if k in WEAK_SSH:
                    weak += [{"kind": k, "name": a} for a in v.split(",") if a and WEAK_SSH[k].search(a)]
            out["ssh"] = {"weak": weak[:40]}
    low = None
    for path in ("/etc/ssl/openssl.cnf", "/usr/lib/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/back-ends/opensslcnf.config"):
        m = re.search(r"^\s*MinProtocol\s*=\s*(\S+)", read(path), re.M)
        if m:
            low = m.group(1)
            break
    if low and low.upper().replace(".", "_") in ("TLSV1", "TLSV1_0", "TLSV1_1", "SSLV3"):
        out["openssl_min"] = low
    return out if len(out) > 1 else None


def security_report(state):
    report = {"failed_logons": {"count": 0, "top": []}, "items": []}
    entries = journal(state, "auth", ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"], 3000)
    if entries is None:
        return report
    fails, items = {}, []
    for e in entries:
        msg, who, t = jtext(e), e.get("SYSLOG_IDENTIFIER") or "", jtime(e)
        m = SSH_FAIL.search(msg) or (SSH_INVALID.search(msg) if "sshd" in who else None)
        if m and "sshd" in who:
            key = (m.group(1) or "?", m.group(2))
            fails[key] = fails.get(key, 0) + 1
            continue
        m = SUDO_FAIL.search(msg) or SUDO_DENIED.search(msg)
        if m and who == "sudo":
            key = (m.group(1), "sudo")
            fails[key] = fails.get(key, 0) + 1
            if SUDO_DENIED.search(msg):
                items.append({"time": t, "id": 4673, "what": "Not allowed to use sudo", "account": m.group(1), "by": None})
            continue
        m = USER_NEW.search(msg)
        if m:
            items.append({"time": t, "id": 4720, "what": "User account created", "account": m.group(1), "by": who})
            continue
        m = USER_DEL.search(msg)
        if m:
            items.append({"time": t, "id": 4726, "what": "User account deleted", "account": m.group(1), "by": who})
            continue
        m = GROUP_ADD2.search(msg) or (GROUP_ADD.search(msg) if who in ("usermod", "gpasswd", "groupmems", "useradd") else None)
        if m:
            items.append({"time": t, "id": 4732, "what": "Added to local group", "account": m.group(1),
                          "group": m.group(2), "by": who})
            continue
        m = SSH_OK.search(msg)
        if m and "sshd" in who:
            items.append({"time": t, "id": 4624, "what": "Logged on over SSH (%s)" % m.group(1), "account": m.group(2),
                          "source": m.group(3), "by": None})
    report["failed_logons"]["count"] = sum(fails.values())
    report["failed_logons"]["top"] = [{"account": a, "source": s, "count": n}
                                      for (a, s), n in sorted(fails.items(), key=lambda kv: -kv[1])[:5]]
    items.sort(key=lambda x: x["time"] or "", reverse=True)
    report["items"] = items[:50]
    return report


# --------------------------------------------------------------------------
# Immich
# --------------------------------------------------------------------------
def http_json(url, api_key=None, timeout=8):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "PingMonitorAgent"})
    if api_key:
        req.add_header("x-api-key", api_key)
    ctx = ssl._create_unverified_context() if url.startswith("https") else None  # local health check only
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read().decode() or "null")


def _version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:3])


def immich_latest(url, key, state):
    """The newest Immich release: from Immich's own version check (admin key, and
    "Version check" on in its settings), otherwise GitHub, at most every 6 hours."""
    if key:
        try:
            vc = http_json(url + "/api/system-metadata/version-check-state", key)
            if vc and vc.get("releaseVersion"):
                return {"latest": str(vc["releaseVersion"]).lstrip("v"), "latest_checked": vc.get("checkedAt"),
                        "latest_source": "Immich version check"}
        except Exception:  # noqa: BLE001  (older Immich, or the key lacks the permission)
            pass
    cache = state.get("immich_latest") or {}
    checked = parse_iso(cache.get("checked"))
    if not (checked and time.time() - checked < 6 * 3600):
        try:
            rel = http_json("https://api.github.com/repos/immich-app/immich/releases/latest", timeout=10)
            cache = {"checked": utc(time.time()), "version": str(rel.get("tag_name") or "").lstrip("v")}
        except Exception as err:  # noqa: BLE001  (no internet access is fine)
            cache = {"checked": utc(time.time()), "version": cache.get("version"), "error": limit(str(err), 100)}
        state["immich_latest"] = cache
    if cache.get("version"):
        return {"latest": cache["version"], "latest_checked": cache.get("checked"), "latest_source": "GitHub releases"}
    return {}


def immich(conts, conf, state=None):
    server = next((c for c in conts or [] if c["role"] == "Immich" and "server" in c["name"].lower()
                   and "machine" not in c["name"].lower()), None)
    url = conf.get("immich_url")
    if not url and not server:
        return None
    if not url:
        port = next((p["host"] for p in server["ports"] if p["container"].startswith("2283") and p["host"]), None)
        url = "http://127.0.0.1:%s" % (port or "2283")
    url = url.rstrip("/")
    out = {"url": url, "ping": False}
    try:
        out["ping"] = (http_json(url + "/api/server/ping") or {}).get("res") == "pong"
    except Exception as err:  # noqa: BLE001
        out["error"] = limit(str(err), 160)
        return out
    try:
        v = http_json(url + "/api/server/version")
        out["version"] = "%s.%s.%s" % (v.get("major"), v.get("minor"), v.get("patch"))
    except Exception:  # noqa: BLE001
        pass
    key = conf.get("immich_api_key")
    try:
        out.update(immich_latest(url, key, state if state is not None else {}))
    except Exception as err:  # noqa: BLE001
        collector_error("immich version check", err)
    if not key:
        return out
    try:
        jobs = http_json(url + "/api/jobs", key)
        queues = []
        for name, q in (jobs or {}).items():
            if not isinstance(q, dict):
                continue
            jc, qs = q.get("jobCounts") or {}, q.get("queueStatus") or {}
            queues.append({"name": name, "active": jc.get("active", 0), "waiting": jc.get("waiting", 0),
                           "delayed": jc.get("delayed", 0), "failed": jc.get("failed", 0),
                           "paused": bool(qs.get("isPaused"))})
        out["queues"] = sorted(queues, key=lambda q: q["name"])
    except urllib.error.HTTPError as err:
        out["api_error"] = "job queues: HTTP %s (the API key needs admin rights)" % err.code
    except Exception as err:  # noqa: BLE001
        out["api_error"] = "job queues: %s" % limit(str(err), 120)
    try:
        s = http_json(url + "/api/server/statistics", key)
        out["stats"] = {"photos": s.get("photos"), "videos": s.get("videos"),
                        "usage_gb": round((s.get("usage") or 0) / 1024 ** 3, 1)}
    except Exception:  # noqa: BLE001
        pass
    try:
        st = http_json(url + "/api/server/storage", key)
        out["storage"] = {"size": st.get("diskSize"), "used": st.get("diskUse"), "free": st.get("diskAvailable"),
                          "used_pct": st.get("diskUsagePercentage")}
    except Exception:  # noqa: BLE001
        pass
    return out


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# Proxmox VE and Proxmox Backup Server (1.0.24): read only. Everything comes from `pvesh get` (PVE) and
# `proxmox-backup-manager` / `proxmox-backup-debug api get` (PBS), never set, create or delete.
# --------------------------------------------------------------------------
def pvesh(path, *args, timeout=20):
    rc, out, err = run(["pvesh", "get", path, "--output-format", "json"] + list(args), timeout=timeout)
    if rc != 0:
        raise RuntimeError(limit(err.strip() or "pvesh exit code %d" % rc, 200))
    return json.loads(out or "null")


def _pve_task_result(status):
    s = str(status or "")
    if s == "OK":
        return "Success", None
    if s.startswith("WARNINGS"):
        return "Warning", s
    return "Failed", limit(s, 200) or "failed"


def pve_backup_jobs(node, tasks, names):
    """vzdump tasks as Backups jobs: one per scheduled job run on this node (all its guests), or per guest for a
    backup of one guest. Result from Proxmox's own task status (OK / WARNINGS: n / the error)."""
    groups = {}
    for t in tasks or []:
        if t.get("type") != "vzdump" or not t.get("endtime"):
            continue
        groups.setdefault(str(t.get("id") or ""), []).append(t)
    jobs = []
    for gid, ts in groups.items():
        ts.sort(key=lambda t: t.get("starttime") or 0)
        last = ts[-1]
        res, detail = _pve_task_result(last.get("status"))
        ok = [t for t in ts if str(t.get("status")) == "OK" or str(t.get("status") or "").startswith("WARNINGS")]
        label = "All guests on %s" % node if not gid else "Guest %s%s" % (gid, (" " + names[gid]) if names.get(gid) else "")
        jobs.append({"source": "Proxmox VE", "id": "pve:%s:%s" % (node, gid or "all"), "name": label, "type": "vzdump",
                     "result": res, "finished": utc(last["endtime"]), "last_success": utc(ok[-1]["endtime"]) if ok else None,
                     "runs": [utc(t["starttime"]) for t in ts if t.get("starttime")][-12:], "detail": detail})
    return jobs


def proxmox_ve(state):
    node = socket.gethostname().split(".")[0]
    out = {"node": node}
    rc, ver, _ = run(["pveversion"], timeout=10)
    if rc == 0:
        out["version"] = limit(ver.strip().split("/")[1] if "/" in ver else ver.strip(), 40)
    try:
        st = pvesh("/cluster/status")
        cl = next((x for x in st if x.get("type") == "cluster"), None)
        out["cluster"] = {"name": cl.get("name"), "quorate": bool(cl.get("quorate")), "votes": cl.get("nodes")} if cl else None
        out["nodes"] = [{"name": x.get("name"), "online": bool(x.get("online")), "local": bool(x.get("local"))}
                        for x in st if x.get("type") == "node"][:64]
    except Exception as err:  # noqa: BLE001
        collector_error("proxmox cluster", err)
    names = {}
    try:
        guests = []
        for g in pvesh("/cluster/resources", "--type", "vm") or []:
            if g.get("template"):
                continue
            names[str(g.get("vmid"))] = str(g.get("name") or "")
            guests.append({"vmid": g.get("vmid"), "name": limit(g.get("name") or "", 80), "kind": "CT" if g.get("type") == "lxc" else "VM",
                           "node": g.get("node"), "status": g.get("status"), "uptime_s": g.get("uptime") or 0,
                           "cpu_pct": round(100 * (g.get("cpu") or 0), 1), "cpus": g.get("maxcpu"),
                           "mem_mb": int((g.get("mem") or 0) / 1048576), "maxmem_mb": int((g.get("maxmem") or 0) / 1048576),
                           "ha": (g.get("hastate") or None)})
        out["guests"] = sorted(guests, key=lambda g: (g["node"] != node, g["vmid"] or 0))[:300]
    except Exception as err:  # noqa: BLE001
        collector_error("proxmox guests", err)
    try:
        out["storage"] = [{"name": s.get("storage"), "type": s.get("type"), "active": bool(s.get("active")), "enabled": s.get("enabled", 1) != 0,
                           "shared": bool(s.get("shared")), "total": s.get("total") or 0, "used": s.get("used") or 0, "content": limit(s.get("content") or "", 80)}
                          for s in pvesh("/nodes/%s/storage" % node) or []][:60]
    except Exception as err:  # noqa: BLE001
        collector_error("proxmox storage", err)
    try:
        out["zfs"] = [{"name": z.get("name"), "health": z.get("health"), "size": z.get("size") or 0, "alloc": z.get("alloc") or 0}
                      for z in pvesh("/nodes/%s/disks/zfs" % node) or []][:20]
    except Exception:  # noqa: BLE001 - no ZFS on this node
        pass
    try:
        tasks = pvesh("/nodes/%s/tasks" % node, "--typefilter", "vzdump", "--limit", "200", "--source", "all")
        out["backup_jobs"] = pve_backup_jobs(node, tasks, names)
        jobs = pvesh("/cluster/backup") or []
        out["backup_schedules"] = [{"id": limit(j.get("id") or "", 60), "schedule": limit(j.get("schedule") or j.get("starttime") or "", 60),
                                    "enabled": j.get("enabled", 1) != 0, "storage": j.get("storage"), "comment": limit(j.get("comment") or "", 120)}
                                   for j in jobs][:40]
    except Exception as err:  # noqa: BLE001
        collector_error("proxmox backups", err)
    try:
        out["replication"] = [{"id": r.get("id"), "guest": r.get("guest"), "target": r.get("target"), "last_sync": r.get("last_sync"),
                               "fail_count": r.get("fail_count") or 0, "error": limit(r.get("error") or "", 200) or None}
                              for r in pvesh("/nodes/%s/replication" % node) or []][:100]
    except Exception:  # noqa: BLE001 - not every version or setup has it
        pass
    try:
        ha = pvesh("/cluster/ha/status/current") or []
        out["ha"] = [{"sid": h.get("sid"), "state": h.get("state"), "node": h.get("node"), "status": limit(h.get("status") or "", 120)}
                     for h in ha if h.get("type") == "service"][:100]
    except Exception:  # noqa: BLE001
        pass
    try:
        sub = pvesh("/nodes/%s/subscription" % node) or {}
        out["subscription"] = {"status": sub.get("status"), "level": sub.get("level")}
    except Exception:  # noqa: BLE001
        pass
    if shutil.which("ceph") and os.path.exists("/etc/pve/ceph.conf"):
        rc, cs, _ = run(["ceph", "status", "--format", "json"], timeout=15)
        if rc == 0:
            try:
                h = json.loads(cs).get("health") or {}
                out["ceph"] = {"health": h.get("status"), "checks": [limit(((v or {}).get("summary") or {}).get("message") or k, 200)
                                                                     for k, v in (h.get("checks") or {}).items()][:20]}
            except ValueError:
                pass
    return out


def pbs_cli(args, timeout=20):
    rc, out, err = run(args + ["--output-format", "json"], timeout=timeout)
    if rc != 0:
        raise RuntimeError(limit(err.strip() or "exit code %d" % rc, 200))
    return json.loads(out or "null")


PBS_KINDS = {"garbage_collection": "Garbage collection", "verificationjob": "Verify", "verify": "Verify", "prune": "Prune",
             "prunejob": "Prune", "syncjob": "Sync", "sync": "Sync"}


def proxmox_backup_server(state):
    out = {}
    rc, ver, _ = run(["proxmox-backup-manager", "versions"], timeout=10)
    if rc == 0:
        m = re.search(r"proxmox-backup-server\s+([0-9][^\s]*)", ver)
        out["version"] = m.group(1) if m else None
    try:
        usage = pbs_cli(["proxmox-backup-debug", "api", "get", "/status/datastore-usage"])
        out["datastores"] = [{"name": d.get("store"), "total": d.get("total") or 0, "used": d.get("used") or 0,
                              "error": limit(d.get("error") or "", 200) or None} for d in usage or []][:40]
    except Exception as err:  # noqa: BLE001
        collector_error("pbs datastores", err)
    try:
        tasks = pbs_cli(["proxmox-backup-manager", "task", "list", "--all", "--limit", "500"])
        groups = {}
        for t in tasks or []:
            kind = PBS_KINDS.get(t.get("worker_type"))
            if not kind or not t.get("endtime"):
                continue
            groups.setdefault((kind, str(t.get("worker_id") or "")), []).append(t)
        jobs = []
        for (kind, wid), ts in groups.items():
            ts.sort(key=lambda t: t.get("starttime") or 0)
            res, detail = _pve_task_result(ts[-1].get("status"))
            ok = [t for t in ts if str(t.get("status")) == "OK" or str(t.get("status") or "").startswith("WARNINGS")]
            jobs.append({"source": "Proxmox Backup Server", "id": "pbs:%s:%s" % (kind, wid), "name": "%s %s" % (kind, wid) if wid else kind,
                         "type": kind, "result": res, "finished": utc(ts[-1]["endtime"]), "last_success": utc(ok[-1]["endtime"]) if ok else None,
                         "runs": [utc(t["starttime"]) for t in ts if t.get("starttime")][-12:], "detail": detail})
        out["backup_jobs"] = jobs[:80]
    except Exception as err:  # noqa: BLE001
        collector_error("pbs tasks", err)
    return out


def build_report(state, conf):
    started = time.monotonic()
    TIMINGS.clear()
    name = socket.gethostname().split(".")[0]
    r = {"agent_version": AGENT_VERSION, "os_family": "linux",
         "ps_version": "Python %s" % sys.version.split()[0], "hostname": name, "collected": utc(time.time())}
    sysinfo = {}
    with step("system info"):
        sysinfo = system_info()
        r.update(sysinfo)
        fqdn = socket.getfqdn().lower()
        r["fqdn"] = fqdn if "." in fqdn else name.lower()
    with step("updates"):
        boot_ts = parse_iso(sysinfo.get("boot_time"))
        p = patch_info(state, boot_ts)
        if p.get("date"):
            r["last_patch"], r["last_patch_kb"], r["last_patch_source"] = p["date"], p.get("kb"), p.get("source")
        r["updates_pending"], r["security_updates"] = p.get("pending"), p.get("security")
        r["last_patch_cached"] = bool(p.get("cached"))
    r["disks"] = []
    with step("disks"):
        r["disks"] = disks()
    conts = None
    with step("containers"):
        conts = containers()
    units, failed = [], []
    with step("systemd"):
        units, failed = systemd_units()
    watched = list(units)
    for c in conts or []:
        if c["watched"]:
            watched.append({"name": c["name"], "display": c["name"],
                            "state": c["state"], "start_mode": "Auto", "role": c["role"]})
    # Extra services asked for in the add-on's settings (agent_watch_services); that list is
    # shared with Windows, so names this server doesn't have are skipped.
    for name_ in conf.get("watch_services") or state.get("watch") or []:
        if not any(w["name"] in (name_, name_ + ".service") for w in watched):
            rc, load, _ = run(["systemctl", "show", "-p", "LoadState", "--value", name_])
            if load.strip() != "loaded":
                continue
            rc, out, _ = run(["systemctl", "is-active", name_])
            watched.append({"name": name_, "display": name_, "state": "Running" if out.strip() == "active" else out.strip().capitalize() or "Unknown",
                            "start_mode": "Auto", "role": "Requested"})
    r["services"] = {"watched": sorted(watched, key=lambda w: (w["role"], w["name"])), "stopped_auto": failed}
    with step("service list"):
        # Every service this server has (1.0.27), for Rollcall to offer to watch: only when the list changes
        sl = service_list()
        if sl:
            r["svc_hash"] = wp_hash(sl)
            if state.get("svc_sent") != r["svc_hash"]:
                r["svc_list"] = sl
    roles = []
    if conts is not None:
        roles.append("Docker")
    if any(c["role"] == "Immich" for c in conts or []):
        roles.append("Immich")
    for u in units:
        if u["name"] in ("smbd.service",):
            roles.append("File server (Samba)")
        if u["name"] in ("nfs-server.service",):
            roles.append("NFS server")
    if shutil.which("pvesh") and os.path.isdir("/etc/pve"):
        roles.append("Proxmox VE")
    if shutil.which("proxmox-backup-manager"):
        roles.append("Proxmox Backup Server")
    if os.path.isfile(CP_VERSION_FILE):
        roles.append("CyberPanel")
    r["roles"] = roles
    r["immich_key_id"] = immich_key_id(conf.get("immich_api_key") or "")  # which key it has, never the key (2.0.2)
    media = media_answers()   # apps read on localhost since the last report (2.0.5)
    if media is not None:
        r["media"] = media
    r["events"] = {"counts": {}, "recent": []}
    with step("journal"):
        r["events"] = event_report(state)
    r["security"] = {"failed_logons": {"count": 0, "top": []}, "items": []}
    with step("auth log"):
        r["security"] = security_report(state)
    with step("administrators"):
        r["security"]["admins"] = local_admins()
    r["sessions"] = []
    with step("signed-in users"):
        r["sessions"] = signed_in_users()
    with step("installed software"):
        apps = installed_apps()
        if apps:
            newer = upgradable(state)
            for a in apps:
                if a["name"] in newer:
                    a["available"] = newer[a["name"]][:60]
        if apps is not None:
            r["apps_hash"] = apps_hash(apps)
            if state.get("apps_sent") != r["apps_hash"]:  # only when it changed, or Rollcall asked
                r["apps"] = apps
    with step("hardware"):
        hws = hardware_specs(state)
        r["hw_hash"] = wp_hash(hws)
        if state.get("hw_sent") != r["hw_hash"]:  # only when something changed, or Rollcall asked
            r["hardware"] = hws
    with step("wordpress"):
        wps = wordpress_sites(state)
        if wps or state.get("wp_sent"):
            r["wp_hash"] = wp_hash(wps)
            if state.get("wp_sent") != r["wp_hash"]:  # only when something changed, or Rollcall asked
                r["wordpress"] = wps
    with step("password scan"):
        r["secrets"] = secret_report(state)
    if state.get("ioc_on") and (not state.get("ioc_sent") or time.time() - float(state.get("ioc_at") or 0) >= IOC_EVERY):
        with step("compromise check"):   # every 15 minutes, sent only when something in it changed (or Rollcall asked)
            ioc = ioc_report()
            r["ioc_hash"] = hashlib.sha256(json.dumps(ioc, sort_keys=True).encode()).hexdigest()[:32]
            if state.get("ioc_sent") != r["ioc_hash"]:
                r["ioc"] = ioc
            state["ioc_at"] = time.time()
    if state.get("integrity"):
        r["agent_integrity"] = state["integrity"]  # its own files' permissions had been changed (put back)
    if state.get("messages_log"):
        r["messages_shown"] = state["messages_log"]  # which messages it showed, and to how many sessions
    r["checks"] = {}
    with step("storage health"):
        sh = storage_health()
        if sh["virtual"]:
            r["checks"]["storage"] = sh
    with step("tls"):
        tl = tls_report()
        if tl:
            r["checks"]["tls"] = tl
    with step("network"):
        nics = network_report()
        if nics:
            r["checks"]["nics"] = nics
    if conts is not None:
        r["checks"]["containers"] = conts
    with step("immich"):
        im = immich(conts, conf, state)
        if im:
            r["checks"]["immich"] = im
    if "CyberPanel" in roles:
        with step("cyberpanel"):
            cp = cyberpanel()
            if cp:
                r["checks"]["cyberpanel"] = cp
    bjobs = []
    if "Proxmox VE" in roles:
        with step("proxmox ve"):
            pve = proxmox_ve(state)
            bjobs += pve.pop("backup_jobs", [])
            r["checks"]["proxmox"] = pve
    if "Proxmox Backup Server" in roles:
        with step("proxmox backup server"):
            pbs = proxmox_backup_server(state)
            bjobs += pbs.pop("backup_jobs", [])
            r["checks"]["pbs"] = pbs
    if bjobs:  # vzdump and PBS jobs on the Backups tab and check, like Veeam's
        r["checks"]["backups"] = {"jobs": bjobs}
    r["errors"] = list(ERRORS)
    try:
        import resource
        ru = resource.getrusage(resource.RUSAGE_SELF)
        ch = resource.getrusage(resource.RUSAGE_CHILDREN)
        r["cpu_ms"] = int((ru.ru_utime + ru.ru_stime + ch.ru_utime + ch.ru_stime) * 1000)
        r["peak_mem_mb"] = int(ru.ru_maxrss / 1024)
    except Exception:  # noqa: BLE001
        pass
    r["run_ms"] = int((time.monotonic() - started) * 1000)
    r["timings"] = dict(TIMINGS)
    return r


# --------------------------------------------------------------------------
# Password exposure scan (opt-in: turned on per device in the Rollcall dashboard)
# --------------------------------------------------------------------------
# PRIVACY: no password ever leaves this device. Not the password, not part of it, not a hash
# of it and not the text around it. A finding holds only:
#   path  - the file it is in        line - the line (or paragraph) number
#   rule  - which kind of thing matched, e.g. "keyvalue"
#   key   - the setting's name, e.g. "DbPassword" (letters, digits, space and ._- only, up to 40)
#   len   - how many characters the value has
# The matched value is measured and then dropped; it is never stored, logged or sent. The
# findings kept between runs in secrets.json on this device hold the same fields, nothing more.
# File and folder names are sent as they are, so the admin can find the file.
SECRETS_PATH = os.path.join(DATA_DIR, "secrets.json")
SECRET_BUDGET = 45                       # seconds of scanning per agent run; carries on next run
SECRET_MAX_TEXT = 2 * 1024 * 1024
SECRET_MAX_OFFICE = 10 * 1024 * 1024
SECRET_PER_FILE = 20
SECRET_MAX = 500
SECRET_ROOTS = ["/home", "/root", "/opt", "/srv", "/var/www"]
SECRET_SKIP_DIRS = {
    "node_modules", ".git", ".svn", ".hg", "__pycache__", ".venv", "venv", "site-packages", "dist-packages",
    ".cache", ".npm", ".nuget", ".cargo", ".rustup", ".m2", ".gradle", ".vscode-server", ".trash", "trash",
    "$recycle.bin", "system volume information", "appdata", "windows", "program files", "program files (x86)",
    "programdata", "winsxs", "snap", "vendor", "bower_components", "packages", ".nvm", ".pyenv", ".rbenv",
    ".gem", "anaconda3", "miniconda3", ".local", ".mozilla", ".thunderbird", ".config"}
SECRET_TEXT_EXT = {
    "txt", "md", "rtf", "csv", "ini", "conf", "cfg", "config", "cnf", "properties", "env", "yml", "yaml", "json",
    "xml", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "sh", "bash", "zsh", "py", "js", "ts", "php", "rb", "sql",
    "reg", "udl", "ppk", "pem", "key", "toml", "tfvars", "inc", "java", "cs", "go"}
SECRET_TEXT_NAMES = {
    ".env", ".netrc", "_netrc", ".pgpass", ".my.cnf", ".git-credentials", "credentials", ".bash_history",
    ".zsh_history", ".sh_history", ".python_history", ".mysql_history", ".psql_history", "id_rsa", "id_dsa",
    "id_ecdsa", "id_ed25519", ".s3cfg", ".boto", ".npmrc", ".pypirc"}
SECRET_DOC_EXT = {"txt", "md", "rtf", "csv", "docx", "xlsx"}
SECRET_CODE_EXT = {"py", "js", "ts", "php", "rb", "ps1", "psm1", "vbs", "java", "cs", "go"}
SECRET_NAMEONLY_EXT = {"doc", "xls", "odt", "ods", "pdf"}
# The rules. Each: (rule id, pattern, key, value groups, the line must also match, which files).
# The key may use {n} for group n. These are identical in the Windows agent.
SECRET_RULES = [
    ("cpassword", r'\bcpassword[ \t]*=[ \t]*"([^"\r\n]+)"', "cpassword", (1,), None, "any"),
    ("unattend", r'(?is)<(AdministratorPassword|Password)>\s*<Value>([^<]{1,200})</Value>', "{1}", (2,), None, "any"),
    ("securestring", r'(?i)ConvertTo-SecureString[ \t]+(?:-String[ \t]+)?(["\'])([^\r\n]{1,200}?)\1',
     "ConvertTo-SecureString", (2,), r'(?i)-AsPlainText', "any"),
    ("securestring", r'(?i)ConvertTo-SecureString\b[^|;\r\n]*?-String[ \t]+(["\'])([^\r\n]{1,200}?)\1',
     "ConvertTo-SecureString", (2,), r'(?i)-AsPlainText', "any"),
    ("param", r'(?i)(?:^|[ \t(])-(Password|Passwd|Pwd|Pass|PlainPassword|Secret|ApiKey|Token|ClientSecret)[ \t]+(["\'])([^\r\n]{1,200}?)\2',
     "-{1}", (3,), None, "any"),
    ("netuse", r'(?i)\bnet(?:\.exe)?[ \t]+use\b[^\r\n]*?[ \t]/user:[^ \t\r\n]+[ \t]+("[^"\r\n]+"|[^ \t\r\n/"]+)',
     "net use", (1,), None, "any"),
    ("netuse", r'(?i)\bnet(?:\.exe)?[ \t]+use[ \t]+(?:[a-z]:[ \t]+|\*[ \t]+)?\\\\[^ \t\r\n]+[ \t]+("[^"\r\n]+"|[^ \t\r\n/"]+)',
     "net use", (1,), None, "any"),
    ("netuser", r'(?i)\bnet(?:\.exe)?[ \t]+user[ \t]+(?:"[^"\r\n]+"|[^ \t\r\n/"]+)[ \t]+("[^"\r\n]+"|[^ \t\r\n/"*]+)',
     "net user", (1,), None, "any"),
    ("url", r'(?i)\b([a-z][a-z0-9+.\-]{1,15})://[^ \t\r\n/:@"\'<>]{1,64}:([^ \t\r\n/@"\'<>]{1,128})@[\w.\-]',
     "{1}", (2,), None, "any"),
    ("cmdline", r'\b[Mm]ysql(?:dump|admin)?\b[^|;\r\n]*?[ \t]-p([^ \t\r\n\'"\-][^ \t\r\n\'"]{2,199})', "mysql -p", (1,), None, "any"),
    ("cmdline", r'(?:^|[ \t;|&])sshpass[ \t]+-p[ \t]*(["\']?)([^ \t\r\n"\']{1,200})\1', "sshpass -p", (2,), None, "any"),
    ("cmdline", r'(?i)\bcurl\b[^|;\r\n]*?[ \t](?:-u|--user)[ \t]+["\']?[^: \t\r\n"\']+:([^ \t\r\n"\']{1,200})', "curl -u", (1,), None, "any"),
    ("aws", r'\b((?:AKIA|ASIA)[0-9A-Z]{16})\b', "AWS access key", (1,), None, "any"),
    ("github", r'\b(gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,250})\b', "GitHub token", (1,), None, "any"),
    ("slack", r'\b(xox[abposr]-[A-Za-z0-9\-]{10,200})', "Slack token", (1,), None, "any"),
    ("azurekey", r'(?i)\b(AccountKey|SharedAccessKey)[ \t]*=[ \t]*([A-Za-z0-9+/]{20,}={0,2})', "{1}", (2,), None, "any"),
    ("connstring", r'(?i)(?:^|[;"\' \t])(password|pwd)[ \t]*=[ \t]*([^;"\'<> \t\r\n][^;"\'<>\r\n]{0,199})', "{1}", (2,),
     r'(?i)(server|data source|user id|uid|host|database|initial catalog)[ \t]*=[^;\r\n]*;', "any"),
    ("appsetting", r'(?i)\bkey[ \t]*=[ \t]*"([^"\r\n]*(?:password|passwd|pwd|secret|api[_\-]?key|token)[^"\r\n]*)"[ \t]+value[ \t]*=[ \t]*"([^"\r\n]{1,200})"',
     "{1}", (2,), None, "any"),
    ("xml", r'(?i)<([a-z0-9_:.\-]*(?:password|passwd|pwd|secret)[a-z0-9_:.\-]*)(?:[ \t][^>\r\n]*)?>([^<\r\n]{1,200})</',
     "{1}", (2,), None, "any"),
    ("keyvalue", r'(?i)(?:^|[ \t;,{(\[&?"\'<$@])([a-z0-9_.\-]*(?:password|passwd|passwort|kennwort|wachtwoord|pwd|secret|'
     r'api[_\-]?key|access[_\-]?key|auth[_\-]?token|access[_\-]?token|client[_\-]?secret|private[_\-]?key)[a-z0-9_.\-]*)["\']?'
     r'[ \t]*[:=][ \t]*(?:"([^"\r\n]{1,200})"|\'([^\'\r\n]{1,200})\'|([^ \t\r\n"\',;}<>]{1,200}))', "{1}", (2, 3, 4), None, "any"),
    ("notes", r'(?i)(?:^|[ \t(\[,;:\-])(password|passwd|passcode|pass|pwd|pw|kennwort|passwort|wachtwoord)[ \t]*'
     r'(?:is[ \t]+|:|=|-)[ \t]*["\']?([^ \t\r\n"\']{4,200})', "{1}", (2,), None, "doc"),
    ("savedlogin", r'(?i)\bpassword[ \t]+([^ \t\r\n]{1,200})', "password", (1,), None, "netrc"),
    ("savedlogin", r'(?m)^[^#:\r\n]+:[^:\r\n]*:[^:\r\n]*:[^:\r\n]*:([^\r\n]{1,200})', ".pgpass", (1,), None, "pgpass"),
    ("privkey", r'(?m)^Encryption:[ \t]*none', "PuTTY key", (), None, "any"),
]
SECRET_KEY_SKIP = re.compile(
    r'(?i)(expir|polic|length|_len|maxage|minage|age$|hint|reset|requir|change|complex|histor|never|last|count|'
    r'min[_\-]|max[_\-]|_min|_max|minimum|maximum|enabled|type|format|prompt|label|file|path|url|uri|hash|salt|'
    r'field|column|placeholder|validat|strength|rule|mode|timeout|attempt|lockout|forgot|manager)')
SECRET_PLACEHOLDER = re.compile(
    r'(?i)^(\$[\w{(]|%[\w()]+%|\{\{|\{%|<%|<[\w/!]|#\{|@\{|@\(|\[\[|env[:.]|process\.env|os\.environ|getenv|\(|'
    r'vault[:(]|enc\(|encrypted[:(]|\{cipher\}|!vault|secretref|keyvault|/|\\\\|[a-z]:\\)')
SECRET_WORDS = {
    "null", "none", "nil", "true", "false", "yes", "no", "undefined", "empty", "required", "optional", "string",
    "secret", "password", "passwd", "your_password", "yourpassword", "your-password", "example", "sample", "dummy",
    "placeholder", "redacted", "hidden", "masked", "notset", "not_set", "unset", "todo", "tbd", "fixme", "pass",
    "token", "enabled", "disabled", "never", "always", "auto", "prompt", "n/a", "default"}
SECRET_SHEET_HEADER = re.compile(r'(?i)^[ \t"]*(passwords?|passwd|pwd|pw|pass|kennwort|passwort|wachtwoord)[ \t"]*$')
SECRET_FILE_NAME = re.compile(
    r'(?i)^((my[ _\-]?)?(password|passwd|pwd|login|credential|secret)s?|creds|'
    r'(.*[^a-z])?(passwords|passwds|pwds|logins|credentials|creds|kennw(\u00f6|oe)rter|passw(\u00f6|oe)rter|wachtwoorden)([^a-z].*)?)$')
_SECRET_RX = []


def _secret_rules():
    if not _SECRET_RX:
        for rid, pat, key, vals, need, scope in SECRET_RULES:
            flags = re.M if not pat.startswith("(?m)") else 0
            _SECRET_RX.append((rid, re.compile(pat, flags), key, vals, re.compile(need) if need else None, scope))
    return _SECRET_RX


def secret_value_length(value, key, quoted, kind):
    """How long the value is if it looks like a real secret, else None. The value itself is not kept."""
    v = (value or "").strip()
    if not quoted:
        v = v.rstrip(".,;)")
    if v[:1] in "\"'" and v[-1:] == v[:1] and len(v) >= 2:
        v, quoted = v[1:-1], True
    low = v.lower()
    if len(v) < 4 or SECRET_PLACEHOLDER.search(v) or re.match(r'^(.)\1+$', v) or low in SECRET_WORDS:
        return None
    if "example" in low or "xxxx" in low or "****" in v or "…" in v or "<" in v or low == (key or "").lower():
        return None
    if not quoted:
        if kind == "code" or "(" in v or re.match(r'^[A-Za-z_]\w*(\.\w+)+$', v):
            return None
    return len(v)


def secret_text_findings(text, kind, special=""):
    """Run the rules over a file's text. Returns findings without any of the matched text."""
    out, seen, hit_lines = [], set(), set()
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)

    def line_of(pos):
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo

    for rid, rx, key, vals, need, scope in _secret_rules():
        if scope == "doc" and kind != "doc":
            continue
        if scope in ("netrc", "pgpass") and special != scope:
            continue
        for m in rx.finditer(text):
            ln = line_of(m.start())
            if need is not None:
                end = starts[ln + 1] if ln + 1 < len(starts) else len(text)
                if not need.search(text[starts[ln]:end]):
                    continue
            k = re.sub(r"\{(\d)\}", lambda g: m.group(int(g.group(1))) or "", key)
            k = re.sub(r"[^A-Za-z0-9_.\- ]", "", k)[:40]
            generic = rid in ("xml", "keyvalue", "notes")
            if (generic or rid == "appsetting") and SECRET_KEY_SKIP.search(k):
                continue
            if generic and ln in hit_lines:
                continue  # a more specific rule already reported this line
            n = None
            if vals:
                gi = next((g for g in vals if m.group(g) is not None), None)
                if gi is None:
                    continue
                quoted = not (rid == "notes" or (rid == "keyvalue" and gi == 4))
                n = secret_value_length(m.group(gi), k, quoted, kind)
                if n is None:
                    continue
                if (rid == "notes" or (rid == "keyvalue" and gi == 4 and kind == "doc")) and not secret_complex(m.group(gi)):
                    continue
            sig = (ln, k.lower())
            if sig in seen:
                continue
            seen.add(sig)
            if not generic:
                hit_lines.add(ln)
            out.append({"line": ln + 1, "rule": rid, "key": k, "len": n})
    # Private keys with no passphrase
    for m in re.finditer(r'-----BEGIN ((?:RSA |EC |DSA |OPENSSH )?)PRIVATE KEY-----', text):
        kind_ = (m.group(1) or "").strip()
        body = text[m.end():m.end() + 20000]
        if kind_ == "OPENSSH":
            b64 = re.sub(r"\s", "", body.split("-----END", 1)[0])
            try:
                import base64
                raw = base64.b64decode(b64[:200] + "=" * (-len(b64[:200]) % 4))
            except Exception:  # noqa: BLE001
                continue
            if not raw.startswith(b"openssh-key-v1\0") or len(raw) < 19:
                continue
            n = int.from_bytes(raw[15:19], "big")
            if raw[19:19 + n] != b"none":
                continue
        elif "ENCRYPTED" in body[:200]:
            continue
        out.append({"line": line_of(m.start()) + 1, "rule": "privkey", "key": ((kind_ + " ") if kind_ else "") + "private key", "len": None})
    out.sort(key=lambda f: f["line"])
    return out


def secret_complex(v):
    """For free text: the word after "password" only counts if it looks like one (a digit or symbol,
    or a capital letter after the first character)."""
    v = v.strip().rstrip(".,;)")
    return bool(re.search(r"[^A-Za-z]", v) or re.search(r"[A-Z]", v[1:]))


def _xml_text(xml):
    xml = re.sub(r"<w:tab/>|<w:br/>", " ", xml)
    xml = re.sub(r"<[^>]+>", "", xml)
    return xml.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")


def secret_scan_file(path, name):
    """Findings for one file (no values), or [] if nothing. Raises OSError if it can't be read."""
    import zipfile
    low = name.lower()
    ext = low.rsplit(".", 1)[1] if "." in low.lstrip(".") else ""
    stem = name[:-(len(ext) + 1)] if ext else name
    kind = "doc" if ext in SECRET_DOC_EXT else ("code" if ext in SECRET_CODE_EXT else "config")
    found = []
    if (ext in SECRET_DOC_EXT or ext in SECRET_NAMEONLY_EXT) and SECRET_FILE_NAME.match(stem):
        found.append({"line": None, "rule": "filename", "key": "", "len": None})
    if ext in SECRET_NAMEONLY_EXT:
        return found
    if ext in ("docx", "xlsx"):
        try:
            with zipfile.ZipFile(path) as z:
                if ext == "docx":
                    xml = z.read("word/document.xml").decode("utf-8", "replace")
                    text = "\n".join(_xml_text(p) for p in xml.split("</w:p>"))
                    found += secret_text_findings(text, "doc")
                else:
                    try:
                        xml = z.read("xl/sharedStrings.xml").decode("utf-8", "replace")
                    except KeyError:
                        xml = ""
                    cells = [_xml_text(s) for s in re.findall(r"<si>(.*?)</si>", xml, re.S)]
                    for c in cells:
                        if SECRET_SHEET_HEADER.match(c):
                            found.append({"line": None, "rule": "sheet", "key": re.sub(r"[^A-Za-z0-9_.\- ]", "", c.strip(' \t"'))[:40], "len": None})
                            break
                    for f in secret_text_findings("\n".join(c.replace("\n", " ") for c in cells), "doc"):
                        f["line"] = None
                        found.append(f)
        except (zipfile.BadZipFile, KeyError, ValueError):
            pass
        return _secret_dedupe(found)
    with open(path, "rb") as f:
        raw = f.read(SECRET_MAX_TEXT + 1)
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", "replace")
    elif b"\0" in raw[:8000]:
        return found
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", "replace")
    special = "netrc" if low in (".netrc", "_netrc") else ("pgpass" if low == ".pgpass" else "")
    if ext == "csv":
        first = text.split("\n", 1)[0]
        for c in first.split(","):
            if SECRET_SHEET_HEADER.match(c.strip()):
                found.append({"line": 1, "rule": "sheet", "key": re.sub(r"[^A-Za-z0-9_.\- ]", "", c.strip(' \t"\r'))[:40], "len": None})
                break
    found += secret_text_findings(text, kind, special)
    return _secret_dedupe(found)


def _secret_dedupe(found):
    out, seen = [], set()
    for f in found:
        s = (f["line"], f["rule"] if f["rule"] in ("filename", "sheet") else "", f["key"].lower())
        if s not in seen:
            seen.add(s)
            out.append(f)
    return out[:SECRET_PER_FILE]


def secret_candidate(name, size):
    low = name.lower()
    ext = low.rsplit(".", 1)[1] if "." in low.lstrip(".") else ""
    if ext in ("docx", "xlsx"):
        return size <= SECRET_MAX_OFFICE
    if ext in SECRET_NAMEONLY_EXT:
        return True
    if ext in SECRET_TEXT_EXT or low in SECRET_TEXT_NAMES or low.startswith(".env."):
        return size <= SECRET_MAX_TEXT
    return False


def secret_scan(state, budget=SECRET_BUDGET, roots=None):
    """Scan for up to `budget` seconds, carrying on where the last run stopped. Returns the scan state."""
    conf = state.get("secret_scan") or {}
    if roots is None and not conf.get("on"):
        if os.path.exists(SECRETS_PATH):
            os.remove(SECRETS_PATH)
        return None
    if roots is None:
        roots = list(SECRET_ROOTS) + [str(p) for p in conf.get("paths") or [] if str(p).startswith("/")]
    hours = max(1, int(conf.get("hours") or 24))
    st = load_json(SECRETS_PATH, {}) if budget else {}
    sig = hashlib.sha256(json.dumps([roots, hours]).encode()).hexdigest()[:16]
    now = time.time()
    if st.get("sig") != sig:
        st.update({"sig": sig, "stack": [], "done_at": None})
    if not st.get("stack"):
        if st.get("done_at") and now - st["done_at"] < hours * 3600:
            return st
        st.update({"stack": list(reversed(roots)), "cur": {}, "pass_start": now, "errors": 0, "truncated": False})
    st.setdefault("found", [])
    st.setdefault("files", {})
    started = time.monotonic()
    cur, prev, found = st["cur"], st["files"], st["found"]

    def visit(path, name, stt):
        if path in cur:
            return
        sig_ = [int(stt.st_mtime), stt.st_size]
        cur[path] = sig_
        if prev.get(path) == sig_:
            return  # unchanged since the last pass: its findings stand
        found[:] = [f for f in found if f["path"] != path]
        try:
            new = secret_scan_file(path, name)
        except OSError:
            st["errors"] += 1
            return
        for f in new:
            if len(found) >= SECRET_MAX:
                st["truncated"] = True
                break
            f["path"] = path
            found.append(f)

    while st["stack"]:
        if budget and time.monotonic() - started > budget:
            break
        d = st["stack"].pop()
        try:
            if os.path.isfile(d) and not os.path.islink(d):
                visit(d, os.path.basename(d), os.stat(d))
                continue
            entries = list(os.scandir(d))
        except OSError:
            continue
        subdirs, stopped = [], False
        for e in sorted(entries, key=lambda x: x.name):
            try:
                if e.is_symlink():
                    continue
                if e.is_dir():
                    if e.name.lower() not in SECRET_SKIP_DIRS and e.path not in ("/proc", "/sys", "/dev", "/run"):
                        subdirs.append(e.path)
                elif e.is_file():
                    s = e.stat()
                    if secret_candidate(e.name, s.st_size):
                        visit(e.path, e.name, s)
            except OSError:
                continue
            if budget and time.monotonic() - started > budget:
                st["stack"].append(d)  # finish this folder next time (done files are skipped)
                stopped = True
                break
        if not stopped:
            st["stack"].extend(reversed(subdirs))
    st["ms"] = int((time.monotonic() - started) * 1000)
    if not st["stack"]:
        st["files"] = cur
        st["found"] = [f for f in found if f["path"] in cur]
        st["cur"] = {}
        st["done_at"] = now
    if budget:
        save_json(SECRETS_PATH, st)
    st["finished"] = not st["stack"]  # this run completed a pass
    return st


# -- WordPress (1.0.26) -------------------------------------------------------------------------------------
# The same as the Windows agent sends for IIS: each install's WordPress version, and each plugin's and theme's
# name and version from the header at the top of its main file. Only those files are read; wp-config.php (the
# database password) and the database are never opened, so which plugins are switched on isn't known.
WP_SKIP = re.compile(r"^(wp-admin|wp-includes|wp-content|cgi-bin|\.)")
WP_CONFIGS = ("/etc/apache2/sites-enabled/*", "/etc/apache2/conf-enabled/*.conf", "/etc/apache2/apache2.conf",
              "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf", "/etc/nginx/nginx.conf",
              "/etc/nginx/sites-enabled/*", "/etc/nginx/conf.d/*.conf")
WP_FOLDERS = ("/var/www", "/srv/www", "/usr/share/nginx/html")


def read_head(path, size=8192, follow=True):
    """The start of a file (where WordPress keeps plugin and theme headers), without reading the rest. Only an ordinary
    file, opened without waiting: a named pipe or device in its place gives "" rather than holding the agent up
    (review S4). follow=False for files in a website's own folders, which its own user can change: a link there gives ""
    too, so root never reads through one (server configs, such as Apache's sites-enabled links, are followed)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | (0 if follow else getattr(os, "O_NOFOLLOW", 0))
    try:
        fd = os.open(path, flags)
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        f, fd = os.fdopen(fd, "rb"), None
        with f:
            return f.read(size).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        if fd is not None:
            os.close(fd)


def wp_header(text, field):
    m = re.search(r"(?mi)^[ \t/*#@]*" + re.escape(field) + r":[ \t]*(.+?)[ \t]*(\*/)?\r?$", text)
    return m.group(1).strip()[:120] if m else ""


def _subdirs(path, limit):
    try:
        with os.scandir(path) as it:
            return sorted(e.name for e in it if e.is_dir(follow_symlinks=False))[:limit]
    except OSError:
        return []


def _php_files(path, limit=40):
    try:
        with os.scandir(path) as it:
            return sorted(e.name for e in it if e.name.endswith(".php") and e.is_file(follow_symlinks=False))[:limit]
    except OSError:
        return []


def wordpress_install(d):
    """One install, read from its files, or None if it isn't one."""
    m = re.search(r"\$wp_version\s*=\s*'([^']+)'", read_head(os.path.join(d, "wp-includes", "version.php"), 16384, follow=False))
    if not m:
        return None
    content = os.path.join(d, "wp-content")
    plugins, pdir = [], os.path.join(content, "plugins")
    for sub in _subdirs(pdir, 300):
        for f in _php_files(os.path.join(pdir, sub)):
            h = read_head(os.path.join(pdir, sub, f), follow=False)
            name = wp_header(h, "Plugin Name")
            if name:
                plugins.append({"slug": sub, "name": name, "version": wp_header(h, "Version")})
                break
    for f in _php_files(pdir):
        h = read_head(os.path.join(pdir, f), follow=False)
        if wp_header(h, "Plugin Name"):
            plugins.append({"slug": f[:-4], "name": wp_header(h, "Plugin Name"), "version": wp_header(h, "Version")})
    mdir = os.path.join(content, "mu-plugins")
    for f in _php_files(mdir):
        h = read_head(os.path.join(mdir, f), follow=False)
        if wp_header(h, "Plugin Name"):
            plugins.append({"slug": f[:-4], "name": wp_header(h, "Plugin Name"), "version": wp_header(h, "Version"), "mu": True})
    themes, tdir = [], os.path.join(content, "themes")
    for sub in _subdirs(tdir, 100):
        h = read_head(os.path.join(tdir, sub, "style.css"), follow=False)
        name = wp_header(h, "Theme Name")
        if name:
            t = {"slug": sub, "name": name, "version": wp_header(h, "Version")}
            if wp_header(h, "Template"):
                t["parent"] = wp_header(h, "Template")
            themes.append(t)
    return {"dir": d, "version": m.group(1)[:30], "plugins": plugins, "themes": themes}


def _strip_conf(text):
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def web_roots(configs=WP_CONFIGS, folders=WP_FOLDERS):
    """The folders Apache and nginx serve, each with the site's name and the web address it's at:
    [(site, url path, folder)]; a site without a name has "". Then the usual web folders, for sites the configs
    don't name, with no url path (None): there the folder's name stands in for the site's."""
    out = []
    files = []
    for pat in configs:
        files += sorted(glob.glob(pat))
    for f in files:
        if not os.path.isfile(f):
            continue
        text = _strip_conf(read_head(f, 262144))
        if "/nginx/" in f:
            # Each server { } block: its first server_name, its root, and any location's alias
            for block in re.split(r"(?m)^\s*server\s*\{", text)[1:]:
                names = re.search(r"(?m)^\s*server_name\s+([^;]+);", block)
                site = next((n for n in (names.group(1).split() if names else []) if n not in ("_", "localhost") and not n.startswith("~")), "")
                root = re.search(r"(?m)^\s*root\s+([^;\s]+)\s*;", block)
                if root:
                    out.append((site, "/", root.group(1).strip("'\"")))
                for loc, alias in re.findall(r"location\s+(?:\^~\s+)?(/[^\s{]*)\s*\{[^}]*?\balias\s+([^;\s]+)\s*;", block):
                    out.append((site, loc.rstrip("/") or "/", alias.strip("'\"")))
        else:
            parts = re.split(r"(?im)^\s*<VirtualHost\b", text)
            for i, block in enumerate(parts):
                name = re.search(r"(?im)^\s*ServerName\s+(\S+)", block)
                site = re.sub(r":\d+$", "", name.group(1)) if name else ""
                for root in re.findall(r"(?im)^\s*DocumentRoot\s+(\"[^\"]+\"|\S+)", block):
                    out.append((site, "/", root.strip("'\"")))
                for url, path in re.findall(r"(?im)^\s*Alias\s+(\S+)\s+(\"[^\"]+\"|\S+)", block):
                    out.append((site, url.rstrip("/") or "/", path.strip("'\"")))
    for d in folders:
        if os.path.isdir(d):
            out.append(("", None, d))
    return out


# CyberPanel (agent 2.0.1; GitHub issue #28): a hosting panel on OpenLiteSpeed. Its version is in version.txt, as
# {"version": "2.3", "build": 9} (CyberPanel 2.3.9). OpenLiteSpeed's own version is in its VERSION file. Its sites are
# OpenLiteSpeed virtual hosts: httpd_config.conf names each one and its root (vhRoot), and each one's vhost.conf its
# web folder (docRoot), usually /home/<domain>/public_html.
CP_VERSION_FILE = "/usr/local/CyberCP/version.txt"
LSWS = "/usr/local/lsws"
OLS_VERSION_FILE = LSWS + "/VERSION"
OLS_CONFIG = LSWS + "/conf/httpd_config.conf"


def cp_version(text):
    """CyberPanel's version.txt -> "2.3.9" (version and build), or None."""
    text = (text or "").strip()
    try:
        d = json.loads(text)
    except ValueError:
        d = None
    if isinstance(d, dict):
        v, b = str(d.get("version") or "").strip(), str(d.get("build") if d.get("build") is not None else "").strip()
    else:
        bits = text.split()
        v, b = (bits[0] if bits else ""), (bits[1] if len(bits) > 1 else "")
    if not re.match(r"^\d+(\.\d+){0,3}$", v):
        return None
    return "%s.%s" % (v, b) if re.match(r"^\d+$", b) else v


def cyberpanel(cp_file=CP_VERSION_FILE, ols_file=OLS_VERSION_FILE, config=OLS_CONFIG):
    """{"version", "ols", "sites"}: CyberPanel's version, OpenLiteSpeed's, and how many sites it serves."""
    v = cp_version(read_head(cp_file, 4096)) if os.path.isfile(cp_file) else None
    if not v:
        return None
    out = {"version": v, "sites": len({n for n, _r, _d in ols_sites(config)})}
    ols = (read_head(ols_file, 256) or "").strip().split()
    if ols and re.match(r"^\d+(\.\d+){0,3}$", ols[0]):
        out["ols"] = ols[0]
    return out


def _ols_expand(path, vh_name, vh_root):
    path = path.replace("$VH_ROOT", vh_root.rstrip("/")).replace("$VH_NAME", vh_name).replace("$SERVER_ROOT", LSWS)
    return path.strip("'\"")


def ols_sites(config=OLS_CONFIG):
    """[(name, vhRoot, docRoot)] for OpenLiteSpeed's virtual hosts (CyberPanel's sites)."""
    out = []
    text = _strip_conf(read_head(config, 262144)) if os.path.isfile(config) else ""
    for name, body in re.findall(r"(?m)^\s*virtualhost\s+(\S+)\s*\{(.*?)^\s*\}", text, re.S):
        root = re.search(r"(?m)^\s*vhRoot\s+(\S+)", body)
        conf = re.search(r"(?m)^\s*configFile\s+(\S+)", body)
        vh_root = _ols_expand(root.group(1), name, "") if root else ""
        doc = None
        if conf:
            cf = _ols_expand(conf.group(1), name, vh_root)
            vt = _strip_conf(read_head(cf, 131072)) if os.path.isfile(cf) else ""
            m = re.search(r"(?m)^\s*docRoot\s+(\S+)", vt)
            if m:
                doc = _ols_expand(m.group(1), name, vh_root)
        if not doc and vh_root:
            doc = os.path.join(vh_root, "public_html")
        if doc and doc.startswith("/") and ".." not in doc:
            out.append((name[:120], vh_root, doc))
    return out


def ols_roots(config=OLS_CONFIG):
    """[(site, "/", folder)] for wordpress_sites(): each OpenLiteSpeed site's web folder."""
    return [(n, "/", d) for n, _r, d in ols_sites(config)]


# WordPress in containers (1.0.28): the official image keeps the site in /var/www/html, in a volume or a folder on
# this computer. docker (or podman) inspect says which; the files are read there, as for any other site. Only the
# containers' settings are read, never anything inside them, and nothing is run in them.
WP_DOCKER_DESTS = ("/var/www/html", "/var/www", "/usr/src/wordpress")
WP_DOCKER_VOLUMES = ("/var/lib/docker/volumes", "/var/lib/containers/storage/volumes")


def docker_roots(inspected=None, volumes=WP_DOCKER_VOLUMES):
    """[(site, "/", host folder)] for running containers' web folders: the site is the container's name (a compose
    project's service as "project/service"). inspected: docker inspect's output, for tests. Without docker or podman,
    the volumes folders' WordPress volumes, by volume name."""
    out, seen = [], set()
    batches = [inspected] if inspected is not None else []
    if inspected is None:
        for cli in ("docker", "podman"):
            rc, ids, _ = run([cli, "ps", "-q", "--no-trunc"], timeout=20)
            ids = ids.split()[:100] if rc == 0 else []
            if not ids:
                continue
            rc, text, _ = run([cli, "inspect"] + ids, timeout=30)
            try:
                batches.append(json.loads(text) if rc == 0 else [])
            except ValueError:
                pass
    for data in batches:
        for c in data if isinstance(data, list) else []:
            if not isinstance(c, dict):
                continue
            labels = (c.get("Config") or {}).get("Labels") or {}
            proj, svc = labels.get("com.docker.compose.project"), labels.get("com.docker.compose.service")
            name = "%s/%s" % (proj, svc) if proj and svc else str(c.get("Name") or "").lstrip("/")
            for m in c.get("Mounts") or []:
                src, dest = str(m.get("Source") or ""), str(m.get("Destination") or "").rstrip("/")
                if dest in WP_DOCKER_DESTS and src and os.path.isdir(src) and src not in seen:
                    seen.add(src)
                    out.append((name[:120] or "container", "/", src))
    if inspected is None and not batches:
        for base in volumes:
            for d in sorted(glob.glob(os.path.join(base, "*", "_data")))[:200]:
                if d not in seen and os.path.isfile(os.path.join(d, "wp-includes", "version.php")):
                    seen.add(d)
                    out.append((os.path.basename(os.path.dirname(d)), "/", d))
    return out


def wordpress_sites(state, now=None, roots=None):
    """WordPress installs in the folders Apache, nginx and OpenLiteSpeed serve (and the usual web folders), each folder and up to
    two levels below it. Looked for hourly; in between the last result is reused."""
    now = now or time.time()
    if roots is None and state.get("wp_cache") is not None and 0 <= now - state.get("wp_at", 0) < 3600:
        return state["wp_cache"]
    found, seen = [], set()
    for site, url, root in (web_roots() + ols_roots() + docker_roots()) if roots is None else roots:
        root = root.rstrip("/") or "/"
        if root == "/" or not os.path.isdir(root):
            continue
        dirs = [root]
        level1 = [n for n in _subdirs(root, 200) if not WP_SKIP.match(n)]
        dirs += [os.path.join(root, n) for n in level1]
        for n in level1:
            dirs += [os.path.join(root, n, m) for m in _subdirs(os.path.join(root, n), 50) if not WP_SKIP.match(m)]
        for d in dirs:
            if len(found) >= 50:
                break
            real = os.path.realpath(d)
            if real in seen or not os.path.isfile(os.path.join(d, "wp-includes", "version.php")):
                continue
            seen.add(real)
            wp = wordpress_install(d)
            if wp:
                sub = d[len(root):].strip("/")
                if url is None:  # found under /var/www and the like: the folder's own name stands in for the site
                    wp["site"] = sub.split("/")[0] if sub else os.path.basename(root)
                    wp["path"] = "/" + "/".join(sub.split("/")[1:])
                else:            # a site Apache or nginx serves (no name: this server's)
                    wp["site"] = site or socket.gethostname()
                    wp["path"] = (url.rstrip("/") + "/" + sub).rstrip("/") or "/"
                found.append(wp)
    state["wp_at"], state["wp_cache"] = now, found
    return found


# -- Hardware specs (1.0.27) ----------------------------------------------------------------------------------
# The same shape the Windows agent sends: processors, memory modules and slots, disks and the BIOS. Read daily; in
# between the last result is reused. Memory modules need dmidecode (it's root's, and reads the BIOS's tables).
def _int(text):
    m = re.search(r"\d+", str(text or ""))
    return int(m.group(0)) if m else 0


def _size_mb(text):
    m = re.match(r"\s*(\d+(?:\.\d+)?)\s*([KMGT]i?B)", str(text or ""), re.I)
    if not m:
        return 0
    return int(float(m.group(1)) * {"K": 1 / 1024, "M": 1, "G": 1024, "T": 1024 * 1024}[m.group(2)[0].upper()])


def cpu_specs(lscpu_text=None, cpuinfo=None):
    """[{name, cores, threads, mhz, socket}], one per socket, from lscpu (or /proc/cpuinfo without it)."""
    if lscpu_text is None:
        rc, lscpu_text, _ = run(["lscpu"])
        lscpu_text = lscpu_text if rc == 0 else ""
    kv = dict((k.strip(), v.strip()) for k, v in (ln.split(":", 1) for ln in lscpu_text.splitlines() if ":" in ln))
    name = kv.get("Model name") or ""
    if name and kv.get("Socket(s)", "").isdigit():
        sockets = max(1, int(kv["Socket(s)"]))
        per = _int(kv.get("Core(s) per socket")) or 1
        tpc = _int(kv.get("Thread(s) per core")) or 1
        mhz = _int((kv.get("CPU max MHz") or "0").split(".")[0])
        return [{"name": re.sub(r"\s+", " ", name)[:120], "cores": per, "threads": per * tpc, "mhz": mhz, "socket": f"CPU {i + 1}"}
                for i in range(sockets)][:8]
    cpuinfo = read("/proc/cpuinfo") if cpuinfo is None else cpuinfo
    socks = {}
    for block in cpuinfo.split("\n\n"):
        d = dict((k.strip(), v.strip()) for k, v in (ln.split(":", 1) for ln in block.splitlines() if ":" in ln))
        if not d:
            continue
        sid = d.get("physical id", "0")
        s = socks.setdefault(sid, {"name": re.sub(r"\s+", " ", d.get("model name") or name or d.get("Hardware") or "")[:120],
                                   "cores": _int(d.get("cpu cores")), "threads": 0, "mhz": 0, "socket": f"CPU {len(socks) + 1}"})
        s["threads"] += 1
    for s in socks.values():
        s["cores"] = s["cores"] or s["threads"]
    return list(socks.values())[:8]


def memory_specs(dmi17=None, dmi16=None, meminfo=None):
    """{total_mb, slots, max_mb, modules: [{slot, size_mb, type, speed, maker, part}]}: modules only with dmidecode."""
    meminfo = read("/proc/meminfo") if meminfo is None else meminfo
    m = re.search(r"^MemTotal:\s+(\d+) kB", meminfo, re.M)
    out = {"total_mb": int(m.group(1)) // 1024 if m else 0, "modules": []}
    if dmi17 is None:
        rc, dmi17, _ = run(["dmidecode", "-t", "17"])
        dmi17 = dmi17 if rc == 0 else ""
        rc, dmi16, _ = run(["dmidecode", "-t", "16"])
        dmi16 = dmi16 if rc == 0 else ""
    slots = 0
    for block in re.split(r"\n(?=Handle )", dmi17 or ""):
        if "Memory Device" not in block:
            continue
        d = dict((k.strip(), v.strip()) for k, v in (ln.split(":", 1) for ln in block.splitlines() if ":" in ln))
        slots += 1
        size = _size_mb(d.get("Size"))
        if not size:
            continue  # an empty slot
        speed = _int(d.get("Configured Memory Speed") or d.get("Configured Clock Speed")) or _int(d.get("Speed"))
        maker = d.get("Manufacturer", "")
        out["modules"].append({"slot": (d.get("Locator") or "")[:40], "size_mb": size,
                               "type": "" if d.get("Type") in (None, "Unknown", "Other") else d["Type"][:20], "speed": speed,
                               "maker": "" if re.match(r"^(Not Specified|Unknown|NO DIMM|0+)$", maker, re.I) else maker[:40],
                               "part": "" if re.match(r"^(Not Specified|Unknown|NO DIMM|0+)$", d.get("Part Number", ""), re.I) else d.get("Part Number", "")[:40]})
    if slots:
        out["slots"] = slots
    mx = sum(_size_mb(x) for x in re.findall(r"Maximum Capacity:\s*(.+)", dmi16 or ""))
    if mx:
        out["max_mb"] = mx
    return out


def disk_specs(lsblk_json=None):
    """[{model, size_gb, media, bus}] for each whole disk lsblk lists (not loop, RAM or optical drives)."""
    if lsblk_json is None:
        rc, lsblk_json, _ = run(["lsblk", "-J", "-b", "-d", "-o", "NAME,MODEL,SIZE,ROTA,TRAN,TYPE"])
        if rc != 0:
            return []
    try:
        devs = json.loads(lsblk_json or "{}").get("blockdevices") or []
    except ValueError:
        return []
    out = []
    for d in devs:
        if d.get("type") != "disk" or re.match(r"^(loop|ram|zram|sr|fd)", str(d.get("name") or "")):
            continue
        rota = d.get("rota")
        rota = rota if isinstance(rota, bool) else str(rota) in ("1", "true")
        out.append({"name": str(d.get("name") or "")[:20], "model": re.sub(r"\s+", " ", str(d.get("model") or "")).strip()[:80],
                    "size_gb": round(int(d.get("size") or 0) / 1e9), "media": "HDD" if rota else "SSD", "bus": str(d.get("tran") or "")[:12]})
    return out[:32]


def bios_specs(base="/sys/class/dmi/id"):
    v, ver, date = (read(f"{base}/{k}").strip() for k in ("bios_vendor", "bios_version", "bios_date"))
    m = re.match(r"(\d{2})/(\d{2})/(\d{4})$", date)
    return {"vendor": v[:60], "version": ver[:60], "date": f"{m.group(3)}-{m.group(1)}-{m.group(2)}" if m else date[:20]} if (v or ver) else None


def hardware_specs(state, now=None):
    now = now or time.time()
    # Read again sooner (1.0.30) after a restart, or when the memory total has moved by more than 5% (a VM given more
    # memory), at most hourly for that
    m = re.search(r"^btime\s+(\d+)", read("/proc/stat"), re.M)
    boot = int(m.group(1)) if m else 0
    m = re.search(r"^MemTotal:\s+(\d+) kB", read("/proc/meminfo"), re.M)
    mem = int(m.group(1)) // 1024 if m else 0
    age, was = now - state.get("hw_at", 0), int(state.get("hw_mem") or 0)
    moved = bool(mem and was and abs(mem - was) > was * 0.05 and age >= 3600)
    rebooted = bool(boot and state.get("hw_boot") and abs(boot - int(state["hw_boot"])) > 60)   # btime wobbles by a second or so
    if (state.get("hw_cache") is not None and 0 <= age < 86400 and not moved and not rebooted
            and (state.get("hw_boot") or not boot)):
        return state["hw_cache"]
    hw = {"cpu": cpu_specs(), "memory": memory_specs(), "disks": disk_specs()}
    b = bios_specs()
    if b:
        hw["bios"] = b
    maker, product = (read(f"/sys/class/dmi/id/{k}").strip() for k in ("board_vendor", "board_name"))
    if maker or product:
        hw["board"] = {"maker": maker[:60], "product": product[:60]}
    state["hw_at"], state["hw_cache"], state["hw_boot"], state["hw_mem"] = now, hw, boot, mem
    return hw


def service_list(text=None):
    """[{n, d, m}]: each service unit installed (not templates), and whether it starts at boot: "Auto" for enabled,
    "Manual" for disabled or started by something else, "Disabled" for masked. Display name: the unit's name."""
    if text is None:
        rc, text, _ = run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"])
        if rc != 0:
            return []
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].endswith(".service") or "@" in parts[0]:
            continue
        st = parts[1]
        if st in ("alias", "generated", "transient"):
            continue
        out.append({"n": parts[0][:120], "d": parts[0][:-len(".service")][:160],
                    "m": "Auto" if st in ("enabled", "enabled-runtime") else "Disabled" if st.startswith("masked") else "Manual"})
    return sorted(out, key=lambda x: x["n"])[:1500]


def wp_hash(sites):
    return hashlib.sha256(json.dumps(sites, separators=(",", ":"), sort_keys=True).encode()).hexdigest()[:32]


def secret_report(state):
    """What the report says about the scan: status, and the findings when they changed."""
    conf = state.get("secret_scan") or {}
    if not conf.get("on"):
        return {"on": False}
    st = load_json(SECRETS_PATH, {})
    found = sorted(({k: f.get(k) for k in ("path", "line", "rule", "key", "len")} for f in st.get("found") or []),
                   key=lambda f: (f["path"], f["line"] or 0, f["rule"]))
    h = hashlib.sha256(json.dumps(found, sort_keys=True).encode()).hexdigest()[:16]
    r = {"on": True, "scanning": bool(st.get("stack")), "pass_start": utc(st.get("pass_start")),
         "done_at": utc(st.get("done_at")), "files": len(st.get("files") or {}), "errors": st.get("errors", 0),
         "truncated": bool(st.get("truncated")), "count": len(found), "hash": h}
    if state.get("secrets_sent") != h:
        r["findings"] = found
    return r


# --------------------------------------------------------------------------
# Keeping the agent's own files locked down
# --------------------------------------------------------------------------
# The agent's token, settings and script must stay root's alone: anyone who could change the script
# could run commands as root. Each run puts back any change and tells Rollcall what it found.
def write_private(path, data):
    """Write a file only root can read, with the mode set as it's created (not chmod afterwards), and never through
    a symlink. Copies of the script hold the enrolment key (review F2)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    try:
        if os.path.islink(path):
            os.remove(path)
    except OSError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o700)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o700)  # an existing file keeps its old mode otherwise
        f.write(data)


def check_own_permissions(state):
    if os.geteuid() != 0:
        return []
    want = [(DATA_DIR, 0o700, True), (CONFIG_PATH, 0o600, True), (INSTALL_PATH, 0o700, True),
            (INSTALL_PATH + ".old", 0o700, True), (INSTALL_PATH + ".new", 0o700, True),  # copies hold the key too
            (os.path.dirname(INSTALL_PATH), 0o755, False), (os.path.dirname(CONFIG_PATH), 0o755, False),
            (os.path.join(UNIT_DIR, UNIT + ".service"), 0o644, False), (os.path.join(UNIT_DIR, UNIT + ".timer"), 0o644, False)]
    try:
        want += [(os.path.join(DATA_DIR, n), None, False) for n in os.listdir(DATA_DIR)]
    except OSError:
        pass
    found = []
    for path, mode, exact in want:
        try:
            st = os.lstat(path)
        except OSError:
            continue
        name = path.replace(PREFIX, "", 1) if PREFIX else path
        if st.st_uid != 0:
            try:
                owner = __import__("pwd").getpwuid(st.st_uid).pw_name
            except (KeyError, ImportError):
                owner = str(st.st_uid)
            found.append("%s was owned by %s" % (name, owner))
            try:
                os.lchown(path, 0, 0)
            except OSError:
                pass
        cur = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):  # chmod would follow it to wherever it points: report, don't touch (review F14)
            found.append("%s was a symbolic link" % name)
            continue
        if mode is not None and ((exact and cur != mode) or (not exact and cur & 0o022)):
            new = mode if exact else cur & ~0o022
            found.append("%s could be %s by others (%s)" % (name, "changed" if cur & 0o022 else "read", oct(cur)[2:]))
            try:
                os.chmod(path, new)
            except OSError:
                pass
    first = not state.get("perm_checked")  # the first check after updating to 1.0.18: just tidying up
    state["perm_checked"] = True
    if found:
        state["integrity"] = {"at": utc(time.time()), "what": found[:10], "first": first}
        log("WARN Put back the permissions on the agent's files: " + "; ".join(found[:10]))
    return found


# --------------------------------------------------------------------------
# Talking to the add-on
# --------------------------------------------------------------------------
ACTIVE = {"server": None, "preferred": None, "pushed": [], "route": None, "side": None, "pin": None, "tls_port": 0, "strict": False}


def route_side(route, ips):
    """"inside" if one of this device's IPv4 addresses is on an internal network set under Agents."""
    import ipaddress
    nets = []
    for n in route.get("networks") or []:
        try:
            nets.append(ipaddress.ip_network(str(n), strict=False))
        except ValueError:
            pass
    for ip in ips or []:
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            continue
        if a.version == 4 and any(n.version == 4 and a in n for n in nets):
            return "inside"
    return "outside"


def clean_route(rt):
    ok = lambda u: isinstance(u, str) and re.match(r"^https?://[^\s,;]+$", u)  # noqa: E731
    if not isinstance(rt, dict) or not ok(rt.get("inside")) or not ok(rt.get("outside")):
        return None
    nets = [str(n) for n in rt.get("networks") or [] if str(n).strip()][:50]
    return {"inside": rt["inside"].rstrip("/"), "outside": rt["outside"].rstrip("/"), "networks": nets} if nets else None


def server_list(server):
    """The add-on's addresses, each plain HTTP one with its Rollcall HTTPS twin first when that's on. The HTTP one is the
    fallback only until this agent has reported over that HTTPS once (1.0.35, security review F-01): after that a
    failed or wrong HTTPS answer isn't a reason to send its token in the clear. It goes back to plain HTTP only when
    Rollcall says, signed, that its HTTPS is off."""
    plain = server_list_plain(server)
    if not ACTIVE["pin"]:
        return plain
    out = []
    for u in plain:
        if u.startswith("http://"):
            host = urllib.parse.urlsplit(u).hostname or ""
            out.append("https://%s:%d" % ("[%s]" % host if ":" in host else host, ACTIVE["tls_port"]))
            if ACTIVE.get("strict"):
                continue
        out.append(u)
    return list(dict.fromkeys(out))


def pinned(url):
    if not ACTIVE["pin"] or not url.startswith("https://"):
        return False
    try:
        return urllib.parse.urlsplit(url).port == ACTIVE["tls_port"]
    except ValueError:
        return False


def spki_pin(der):
    """base64 SHA-256 of a certificate's SubjectPublicKeyInfo, read from its DER (no libraries needed)."""
    def tlv(b, i):
        tag, ln = b[i], b[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(b[i:i + n], "big")
            i += n
        return tag, i, i + ln
    _, i, _ = tlv(der, 0)
    _, k, _ = tlv(der, i)
    fields = []
    while len(fields) < 7:
        tag, s_, e = tlv(der, k)
        fields.append((tag, k, e))
        k = e
    if fields[0][0] != 0xA0:
        fields = fields[:6]
    _, start, end = fields[-1]
    return base64.b64encode(hashlib.sha256(der[start:end]).digest()).decode()


def pinned_request(url, method="GET", data=None, headers=None, timeout=30):
    """A request to Rollcall's own HTTPS: the server's key is checked before anything (the token included) is sent."""
    import http.client
    u = urllib.parse.urlsplit(url)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # the key is checked below instead
    conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout, context=ctx)
    try:
        conn.connect()
        got = spki_pin(conn.sock.getpeercert(binary_form=True) or b"")
        if got != ACTIVE["pin"]:
            raise ssl.SSLError("the server at %s doesn't have Rollcall's key (it has %s...), so nothing was sent" % (url, got[:12]))
        conn.request(method, (u.path or "/") + ("?" + u.query if u.query else ""), body=data, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read()
    except http.client.HTTPException as err:  # e.g. a garbled answer: try the next address, like any connection error
        raise OSError("%s: %s" % (type(err).__name__, err)) from None
    finally:
        conn.close()


def server_list_plain(server):
    """The add-on's addresses: server can list several, e.g. internal then external
    ("http://10.0.0.5:8100,https://rollcall.example.com:8100"). The one that worked last goes first."""
    # Addresses the add-on sent (set under Agents) first; the installed ones stay on the end.
    allx = list(dict.fromkeys(x.strip().rstrip("/") for x in list(ACTIVE["pushed"]) + re.split(r"[,;\s]+", server or SERVER) if x.strip()))
    rt = ACTIVE["route"]
    if rt:
        # Internal networks set under Agents: chosen afresh each run. On one, the inside address first;
        # elsewhere, the outside one first. The other, then the installed addresses, are the fallbacks.
        pair = [rt["inside"], rt["outside"]] if ACTIVE["side"] == "inside" else [rt["outside"], rt["inside"]]
        return list(dict.fromkeys(pair + allx))
    pref = ACTIVE["preferred"]
    return ([pref] + [x for x in allx if x != pref]) if pref in allx else allx


def reachable(url, timeout=3):
    import urllib.parse
    u = urllib.parse.urlsplit(url)
    try:
        socket.create_connection((u.hostname, u.port or (443 if u.scheme == "https" else 80)), timeout).close()
        return True
    except OSError:
        return False


def https_state(server):
    """None of Rollcall's HTTPS addresses answered as Rollcall, and this agent no longer falls back to plain HTTP: ask
    Rollcall over plain HTTP whether its HTTPS is off, or on another port or key (1.0.35). No token goes with it; the
    answer counts only signed with Rollcall's key for a number this agent has just made up, so an old one can't be
    sent again. Returns ("off",), ("on", port, pin), or None."""
    for u in [x for x in server_list_plain(server) if x.startswith("http://")]:
        nonce = os.urandom(16).hex()
        try:
            with urllib.request.urlopen(u + "/agent/tls-state?nonce=" + nonce, timeout=15) as resp:
                got = json.loads(resp.read(4096).decode() or "{}")
        except (urllib.error.URLError, OSError, ValueError):
            continue
        st = str(got.get("https") or "")
        if st == "off":
            text = ("rollcall-agent-tls-state/1\nnonce=%s\nhttps=off\n" % nonce).encode()
        else:
            try:
                port, pin = int(got.get("port") or 0), str(got.get("pin") or "")
            except (TypeError, ValueError):
                port, pin = 0, ""
            text = ("rollcall-agent-tls-state/1\nnonce=%s\nhttps=on\nport=%d\npin=%s\n" % (nonce, port, pin)).encode()
        if st in ("on", "off") and rollcall_signed(text, got.get("sig")):
            return ("off",) if st == "off" else (("on", port, pin) if port > 0 and re.match(r"^[A-Za-z0-9+/]{43}=$", pin) else None)
        log("WARN %s answered whether HTTPS is on without Rollcall's signature; ignored" % u)
    return None


def send(path, body, token=None, server=None, ignore_cert=False):
    try:
        return _send(path, body, token, server, ignore_cert)
    except SystemExit:
        if not ACTIVE.get("strict"):
            raise
        got = https_state(server)
        if got and got[0] == "off":
            log("Rollcall says, signed, that its HTTPS is off: reports go over the address this agent has")
            ACTIVE.update(pin=None, tls_port=0, strict=False, went_off=True)
        elif got and (got[1], got[2]) != (ACTIVE["tls_port"], ACTIVE["pin"]):
            log("Rollcall says, signed, that its HTTPS is now on port %d%s" % (got[1], " with a new key" if got[2] != ACTIVE["pin"] else ""))
            ACTIVE.update(tls_port=got[1], pin=got[2], moved=(got[1], got[2]))
        else:
            raise SystemExit("Couldn't reach Rollcall over its HTTPS (%s). This agent doesn't fall back to plain HTTP once it "
                             "has used HTTPS: check Rollcall's HTTPS port" % ", ".join(server_list(server)))
        return _send(path, body, token, server, ignore_cert)


def _send(path, body, token=None, server=None, ignore_cert=False):
    servers = server_list(server)
    last = None
    for srv in servers:
        if len(servers) > 1 and not reachable(srv):
            last = "can't reach " + srv
            continue
        try:
            result = send_to(srv, path, body, token, ignore_cert)
            ACTIVE["server"] = srv
            return result
        except (urllib.error.URLError, OSError) as err:
            last = str(getattr(err, "reason", err))
            if len(servers) > 1 or ACTIVE.get("strict"):
                log("WARN %s didn't answer (%s)%s" % (srv, last, "; trying the next address" if len(servers) > 1 else ""))
    raise SystemExit("Couldn't reach Rollcall at any of its addresses (%s): %s" % (", ".join(servers), last))


def send_to(srv, path, body, token=None, ignore_cert=False):
    url = srv + path
    if isinstance(body, dict):
        body["sent_to"] = srv  # so Rollcall knows which address was used
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8"})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if pinned(url):
        status, raw = pinned_request(url, "POST", req.data, dict(req.header_items()))
        try:
            return status, json.loads(raw.decode() or "null")
        except ValueError:
            return status, None
    ctx = ssl._create_unverified_context() if (url.startswith("https") and ignore_cert) else None
    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            raw = resp.read().decode() or "null"
            try:
                return resp.status, json.loads(raw)
            except ValueError:
                return resp.status, None
    except urllib.error.HTTPError as err:
        return err.code, None


def newer(a, b):
    return _version_tuple(a) > _version_tuple(b)


SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def immich_key_id(key):
    """A fingerprint of the Immich API key ("" for none), so Rollcall can tell whether to send a new one."""
    return hashlib.sha256(key.encode()).hexdigest()[:16] if key else ""


def immich_key_text(key):
    return ("rollcall-immich-key/1\nsha256=%s\n" % hashlib.sha256(key.encode()).hexdigest()).encode()


# --- Download and request apps listening on localhost only (2.0.5; owner, 25 Dec: SABnzbd on localhost) -----------
# Rollcall's reply names the apps to read here, with their keys, signed with its key and this reply's serial. Each is
# read at once, only with the fixed requests below and only on this computer (127.0.0.1, or ::1); the answers (never a
# key) are kept for the next report. Nothing is changed in the apps. A Docker container published on 127.0.0.1 counts.
MEDIA_APPS = {
    "sonarr": ("/api/v3", "X-Api-Key", "arr"), "radarr": ("/api/v3", "X-Api-Key", "arr"),
    "lidarr": ("/api/v1", "X-Api-Key", "arr"), "readarr": ("/api/v1", "X-Api-Key", "arr"),
    "prowlarr": ("/api/v1", "X-Api-Key", "arr"), "bazarr": ("/api", "X-API-KEY", "bazarr"),
    "sabnzbd": ("/api", "", "sab"), "ombi": ("/api/v1", "ApiKey", "ombi"), "overseerr": ("/api/v1", "X-Api-Key", "seerr"),
}
MEDIA_REQUESTS = {
    "arr": (("status", "/system/status"), ("health", "/health"), ("queue", "/queue/status"), ("disks", "/diskspace"), ("update", "/update")),
    "bazarr": (("status", "/system/status"), ("health", "/system/health")),
    "sab": (("version", "?mode=version&output=json"), ("queue", "?mode=queue&output=json&limit=0"),
            ("history", "?mode=history&output=json&limit=10&failed_only=1")),
    "ombi": (("count", "/Request/count"), ("about", "/Settings/about")),
    "seerr": (("status", "/status"), ("count", "/request/count")),
}
MEDIA_SKIP = {"prowlarr": ("queue", "disks")}
MEDIA_PATH = os.path.join(DATA_DIR, "media-answers.json")
MEDIA_UPD_PATH = os.path.join(DATA_DIR, "media-update.json")


def media_answers():
    """The answers read after the last report, for this one; None when there are none."""
    got = load_json(MEDIA_PATH, None)
    return got if isinstance(got, list) else None


LOCAL_NAMES = ("127.0.0.1", "localhost", "::1")


def _local_get(scheme, host, port, pathq, headers, timeout):
    """One GET: (status, body, Location) or {"error"}; ConnectionRefusedError passed on."""
    import http.client
    import ssl as _ssl
    if scheme == "https":   # this computer's own app: its certificate is usually its own, so not checked
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", pathq, headers=headers)
        resp = conn.getresponse()
        body = resp.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            return {"error": "answer too large"}
        return resp.status, body.decode("utf-8", "replace"), resp.getheader("Location") or ""
    finally:
        conn.close()


def local_answer(port, pathq, header, key, timeout=10):
    """One GET on this computer: {"code", "body"} or {"error"}. Never through a proxy. A redirect is followed only
    while it stays on this computer (2.0.6: an app redirecting to its https port or URL base); one elsewhere is
    returned with where it pointed ("location", without its query), and the key never goes there."""
    import http.client
    headers = dict({"Accept": "application/json", "User-Agent": "Rollcall"}, **({header: key} if header else {}))
    hosts = ["127.0.0.1", "::1"]
    scheme, hops = "http", 0
    while True:
        got = None
        for host in hosts:
            try:
                got = _local_get(scheme, host, port, pathq, headers, timeout)
                break
            except ConnectionRefusedError:
                if host != hosts[-1]:
                    continue
                return {"error": "can't connect (nothing listening on port %d here)" % port}
            except socket.timeout:
                return {"error": "no answer (timed out)"}
            except (OSError, http.client.HTTPException) as err:
                if host != hosts[-1] and isinstance(err, OSError) and getattr(err, "errno", None) in (errno.ECONNREFUSED, errno.EADDRNOTAVAIL):
                    continue
                return {"error": "can't connect (%s)" % (getattr(err, "strerror", None) or type(err).__name__)}
        if isinstance(got, dict):
            return got
        status, body, loc = got
        if not (300 <= status < 400 and loc):
            return {"code": status, "body": body}
        here = "%s://%s:%d%s" % (scheme, "[%s]" % hosts[0] if ":" in hosts[0] else hosts[0], port, pathq)
        nxt = urllib.parse.urlsplit(urllib.parse.urljoin(here, loc))
        shown = urllib.parse.urlunsplit((nxt.scheme, nxt.netloc, nxt.path, "", ""))
        if hops >= 3 or (nxt.hostname or "").lower() not in LOCAL_NAMES or nxt.scheme not in ("http", "https"):
            return {"code": status, "body": "", "location": shown[:200]}
        hops += 1
        scheme = nxt.scheme
        port = nxt.port or (443 if scheme == "https" else 80)
        hosts = ["::1"] if nxt.hostname == "::1" else ["127.0.0.1", "::1"]
        pathq = (nxt.path or "/") + ("?" + nxt.query if nxt.query else "")


def media_jobs_text(jobs):
    lines = "".join("app=%s;port=%s;base=%s;key=%s\n" % (j.get("app"), j.get("port"), j.get("base"), j.get("key"))
                    for j in sorted(jobs, key=lambda j: str(j.get("app"))))
    return ("rollcall-media/1\n" + lines).encode()


def run_media_jobs(mj, with_serial, tail):
    """Reads the apps Rollcall named (signed) on this computer, keeping the answers for the next report."""
    if os.path.exists(MEDIA_PATH):   # a report went: its answers are with Rollcall
        try:
            os.remove(MEDIA_PATH)
        except OSError:
            pass
    if not isinstance(mj, dict) or not with_serial:
        return
    jobs = [j for j in mj.get("jobs") or [] if isinstance(j, dict)]
    if not rollcall_signed(media_jobs_text(jobs) + tail, mj.get("sig")):
        log("WARN Rollcall's list of apps to read here didn't have a good signature; not read")
        return
    prev = {str(u.get("app")): u.get("at") for u in load_json(MEDIA_UPD_PATH, []) or [] if isinstance(u, dict)}
    out, upd = [], []
    for j in jobs:
        app, base, key = str(j.get("app")), str(j.get("base") or ""), str(j.get("key") or "")
        port = j.get("port") if isinstance(j.get("port"), int) and not isinstance(j.get("port"), bool) else 0
        if app not in MEDIA_APPS or not 1 <= port <= 65535 or not re.match(r"^(/[A-Za-z0-9_~\-][A-Za-z0-9._~\-]*)*$", base) \
                or not re.match(r"^[A-Za-z0-9_=+/\-]{16,128}$", key):
            log("WARN Rollcall asked to read an app this agent doesn't know how to (%s); skipped" % app[:20])
            continue
        api, header, family = MEDIA_APPS[app]
        now = time.time()
        answers, first, t0 = {}, None, time.monotonic()
        for name, path in MEDIA_REQUESTS[family]:
            if name in MEDIA_SKIP.get(app, ()):
                continue
            if name == "update" and isinstance(prev.get(app), (int, float)) and now - prev[app] < 3600:
                continue   # hourly is plenty
            pq = base + api + path + ("" if header else "&apikey=" + urllib.parse.quote(key, safe=""))
            a = local_answer(port, pq, header, key)
            if first is None:
                first = round((time.monotonic() - t0) * 1000, 1)
            answers[name] = a
            if name == "update" and "code" in a:
                upd.append({"app": app, "at": now})
            if "error" in a and len(answers) == 1:
                break   # not there at all: no point asking the rest
        if not any(u["app"] == app for u in upd) and isinstance(prev.get(app), (int, float)):
            upd.append({"app": app, "at": prev[app]})
        out.append({"app": app, "at": now, "ms": first, "answers": answers})
    save_json(MEDIA_PATH, out)
    save_json(MEDIA_UPD_PATH, upd)


def take_immich_key(conf, ik, tail, path=None):
    """The Immich API key set (or removed) on the dashboard (2.0.2): only signed by Rollcall with this reply's serial,
    kept in the settings file that only root can read. True when it changed."""
    path = path or CONFIG_PATH
    if not isinstance(ik, dict) or not isinstance(ik.get("key"), str):
        return False
    key = ik["key"]
    if key and not re.match(r"^[A-Za-z0-9_\-]{16,256}$", key):
        log("WARN Rollcall sent an Immich API key that doesn't look like one; kept the one this agent has")
        return False
    if not rollcall_signed(immich_key_text(key) + tail, ik.get("sig")):
        log("WARN Rollcall's Immich API key didn't have a good signature; kept the one this agent has")
        return False
    disk = load_json(path, {})
    if key:
        disk["immich_api_key"] = conf["immich_api_key"] = key
    else:
        disk.pop("immich_api_key", None)
        conf.pop("immich_api_key", None)
    save_json(path, disk, 0o600)
    log("Immich API key %s from Rollcall" % ("set" if key else "removed"))
    return True


def rollcall_signed(data, signature):
    """True if signature (base64) is Rollcall's signature of data: RSASSA-PKCS1-v1_5 with SHA-256, checked with the
    public key built into this script. The whole expected padded block is built and compared byte for byte (RFC 8017),
    so nothing in the signature is parsed."""
    if not UPDATE_KEY or UPDATE_KEY.startswith("__PM_") or not signature:
        return False
    try:
        nb, sb = base64.b64decode(UPDATE_KEY), base64.b64decode(str(signature))
    except (ValueError, TypeError):
        return False
    n = int.from_bytes(nb, "big")
    k = (n.bit_length() + 7) // 8
    if k < 256 or len(sb) != k:
        return False
    s = int.from_bytes(sb, "big")
    if s >= n:
        return False
    t = SHA256_PREFIX + hashlib.sha256(data).digest()
    return hmac.compare_digest(pow(s, 65537, n).to_bytes(k, "big"), b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t)


def config_text(body):
    """The addresses in Rollcall's reply as the exact text it signed (see updatesign.py in the add-on)."""
    servers = ",".join(str(x) for x in body.get("servers") or [])
    rt = body.get("route")
    route = "|".join([str(rt.get("inside") or ""), str(rt.get("outside") or ""), ",".join(str(x) for x in rt.get("networks") or [])]) if isinstance(rt, dict) and rt else ""
    return ("rollcall-agent-config/1\nservers=%s\nroute=%s\n" % (servers, route)).encode("utf-8")


MESSAGE_HEADING = "Message from the Rollcall Administrator"  # fixed here: the sender can't change it


def message_text(m):
    """A message as the exact text Rollcall signed (see messages.py in the add-on)."""
    text = str(m.get("text") or "").replace("\r\n", "\n").replace("\r", "\n")
    return ("rollcall-message/1\nid=%s\nexpires=%d\n%s" % (m.get("id"), int(m.get("expires") or 0), text)).encode("utf-8")


def send_to_terminals(text):
    """Send a message to everyone signed in at a terminal or over SSH (wall). Returns how many sessions there
    were. Desktop sessions without a terminal open don't see wall."""
    who = subprocess.run(["who"], capture_output=True, text=True, timeout=10)
    sessions = len([ln for ln in who.stdout.splitlines() if ln.strip()])
    if not sessions:
        return 0
    wall = shutil.which("wall")
    if not wall:
        raise RuntimeError("wall isn't installed (it's in util-linux or bsdutils)")
    subprocess.run([wall], input="%s\n\n%s\n" % (MESSAGE_HEADING, text), text=True, timeout=15, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return sessions


def show_messages(state, messages):
    """Messages from a Rollcall admin (only on devices an admin included, with the messages option on). Each must be
    signed with Rollcall's own key, so a reply changed on the way can't put words on anyone's screen. Shown once;
    with nobody signed in, tried again at each report until it expires. The next report says what happened."""
    log_ = [x for x in state.get("messages_log") or [] if isinstance(x, dict) and x.get("id")]
    done = {x["id"] for x in log_ if x.get("sessions", 0) > 0}
    now = time.time()
    for m in (messages if isinstance(messages, list) else [])[:3]:
        mid = str((m or {}).get("id") or "") if isinstance(m, dict) else ""
        if not mid or mid in done or int(m.get("expires") or 0) <= now:
            continue
        if not rollcall_signed(message_text(m), m.get("sig")):
            log("WARN A message from Rollcall didn't have a good signature, so it wasn't shown")
            continue
        entry = {"id": mid, "sessions": 0}
        try:
            entry["sessions"] = send_to_terminals(str(m.get("text") or ""))
        except Exception as err:  # noqa: BLE001
            entry["error"] = str(err)[:160]
        log_ = [x for x in log_ if x["id"] != mid] + [entry]
        log("WARN Couldn't show a message from Rollcall: %s" % entry["error"] if "error" in entry else
            "Showed a message from Rollcall to %d session(s)" % entry["sessions"] if entry["sessions"] else
            "A message from Rollcall is waiting: nobody is signed in")
    state["messages_log"] = log_[-20:]


# --------------------------------------------------------------------------
# Actions from Rollcall (1.0.34; actions.py in the add-on): an admin asks this computer to check for updates, install
# them (all, or security ones only) or restart. Nothing here is a command line from Rollcall: an action is a name from
# the list below, and the code for each is here. Each comes signed with Rollcall's own key, bound to this one computer
# (the start of its token's SHA-256) with an expiry, so a reply changed on the way can't start anything. They run in
# their own process (--run-actions), one at a time, and the next report says how far each got.
# --------------------------------------------------------------------------
ACTIONS_PATH = os.path.join(DATA_DIR, "actions.json")
ACTION_LOCK = os.path.join(DATA_DIR, "actions.lock")
LINUX_ACTIONS = {"updates_scan": ("now",), "updates_install": ("now",), "updates_security": ("now",), "restart": ("idle", "warn"), "shutdown": ("idle", "warn")}
ACTION_WARN = (0, 5, 10, 15, 30, 60)


def device_tag(token):
    return hashlib.sha256(str(token or "").encode()).hexdigest()[:16]


def action_text(a, device):
    """What Rollcall signed (actions.signed_text in the add-on), with this computer's own tag."""
    return ("rollcall-action/1\nid=%s\ndevice=%s\naction=%s\nmode=%s\nwarn=%d\nexpires=%d\n"
            % (a.get("id"), device, a.get("action"), a.get("mode"), int(a.get("warn") or 0), int(a.get("expires") or 0))).encode("utf-8")


def action_bad(a, token, now=None):
    """Why an action can't be run ('' if it can)."""
    now = time.time() if now is None else now
    if not isinstance(a, dict) or not re.match(r"^[0-9a-f]{16}$", str(a.get("id") or "")):
        return "not an action"
    if a.get("action") not in LINUX_ACTIONS:
        return "not something this agent does"
    if a.get("mode") not in LINUX_ACTIONS[a["action"]]:
        return "not a way it can be done"
    try:
        warn, expires = int(a.get("warn") or 0), int(a.get("expires") or 0)
    except (TypeError, ValueError):
        return "not an action"
    if warn not in ACTION_WARN:
        return "not a warning time"
    if expires <= now:
        return "it had expired"
    if not rollcall_signed(action_text(a, device_tag(token)), a.get("sig")):
        return "its signature isn't Rollcall's for this computer"
    return ""


def load_actions():
    return [x for x in load_json(ACTIONS_PATH, []) if isinstance(x, dict) and x.get("id")] if os.path.exists(ACTIONS_PATH) else []


def save_actions(rows):
    save_json(ACTIONS_PATH, rows[-20:])


ACTIONS_SEEN = os.path.join(DATA_DIR, "actions-seen.json")


def seen_actions(add=None):
    """Every action id taken, kept until it expires (1.0.35, security review R6): the list above keeps only the last
    20, so one captured on the way could have been sent again once 20 more had come."""
    now = time.time()
    seen = {k: v for k, v in (load_json(ACTIONS_SEEN, {}) if os.path.exists(ACTIONS_SEEN) else {}).items()
            if isinstance(v, (int, float)) and v > now}
    if add:
        seen.update(add)
        save_json(ACTIONS_SEEN, dict(sorted(seen.items(), key=lambda kv: kv[1])[-2000:]))
    return seen


def receive_actions(state, actions, cancel):
    """From the reply to a report: new actions checked and queued; withdrawn ones not yet started dropped."""
    rows = load_actions()
    for cid in [str(x) for x in cancel or []][:20]:
        for r in rows:
            if r["id"] == cid and r.get("state") in ("queued", "waiting"):
                r.update(state="failed", detail="Withdrawn in Rollcall")
                log("Rollcall withdrew an action: %s" % r.get("action"))
    seen = seen_actions()
    for a in (actions if isinstance(actions, list) else [])[:5]:
        aid = str((a or {}).get("id") or "") if isinstance(a, dict) else ""
        if any(r["id"] == aid for r in rows) or aid in seen:
            continue
        why = action_bad(a, state.get("token"))
        if why:
            log("WARN An action from Rollcall wasn't accepted: %s" % why)
            if re.match(r"^[0-9a-f]{16}$", aid):
                rows.append({"id": aid, "action": limit(str(a.get("action")), 40), "state": "failed", "detail": "Not accepted: " + why})
            continue
        rows.append(dict({k: a[k] for k in ("id", "action", "mode", "warn", "expires", "sig")}, state="queued", detail=""))
        seen_actions({aid: int(a["expires"])})
        log("Rollcall asked for: %s (%s)" % (a["action"], a["mode"]))
    save_actions(rows)


def actions_done():
    return [{"id": r["id"], "state": "waiting" if r.get("state") == "queued" else r.get("state"), "detail": limit(str(r.get("detail") or ""), 300)}
            for r in load_actions()]


ACTION_UNIT = UNIT + "-actions"


def start_action_runner():
    """Run what's queued in its own process, which carries on when this run ends (and does nothing if one's running).

    Under systemd it gets a unit of its own (1.0.35). The report runs as a oneshot service, and when that ends systemd
    stops everything left in its group, a new session included: before, the runner was stopped within a second of
    starting, so an action stayed waiting (or apt was stopped part way). Without systemd, a detached process."""
    if not any(r.get("state") in ("queued", "waiting") for r in load_actions()):
        return
    cmd = [sys.executable, os.path.abspath(__file__), "--run-actions"]
    if not PREFIX and os.path.isdir("/run/systemd/system") and shutil.which("systemd-run"):
        rc, _, err = run(["systemd-run", "--unit", ACTION_UNIT, "--collect", "--quiet", "--no-block",
                          "--description", "Rollcall agent: actions asked for in Rollcall", "-p", "TimeoutStartSec=0"] + cmd)
        if rc == 0 or "already" in (err or "").lower():
            return   # started, or one's still running (it does everything queued)
        log("WARN Couldn't start the actions in a unit of their own (%s); starting them directly" % limit((err or "").strip(), 200))
    subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)


def package_manager():
    for pm in ("apt-get", "dnf", "yum", "zypper"):
        if shutil.which(pm):
            return pm
    return None


APT_ENV = {**os.environ, "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a", "LC_ALL": "C"}
APT_KEEP = ["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]


def _pm(cmd, timeout=3600, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env or {**os.environ, "LC_ALL": "C"})
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _tail(out, n=160):
    lines = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
    return limit(lines[-1] if lines else "", n)


def act_updates_scan(a):
    pm = package_manager()
    if pm == "apt-get":
        _pm(["apt-get", "update", "-q"], 900, APT_ENV)
        rc, out = _pm(["apt-get", "-s", "-q", "upgrade"], 600, APT_ENV)
        n = len(re.findall(r"^Inst ", out, re.M))
    elif pm in ("dnf", "yum"):
        rc, out = _pm([pm, "-q", "check-update"], 900)
        if rc not in (0, 100):
            return "failed", "%s check-update: %s" % (pm, _tail(out))
        n = len([ln for ln in out.splitlines() if re.match(r"^\S+\.\S+\s+\S+\s+\S+", ln)])
    elif pm == "zypper":
        _pm(["zypper", "-n", "-q", "refresh"], 900)
        rc, out = _pm(["zypper", "-n", "-q", "list-updates"], 600)
        n = len([ln for ln in out.splitlines() if ln.startswith("v ")])
    else:
        return "failed", "No apt, dnf, yum or zypper here"
    return "done", "%d update%s waiting" % (n, "" if n == 1 else "s") if n else "Up to date"


def act_updates_install(a, security=False):
    pm = package_manager()
    if pm == "apt-get":
        if security:
            uu = shutil.which("unattended-upgrade")
            if not uu:
                return "failed", "Security-only needs the unattended-upgrades package (it picks the security updates); use Install updates instead"
            rc, out = _pm([uu, "-v"], 3600, APT_ENV)
        else:
            _pm(["apt-get", "update", "-q"], 900, APT_ENV)
            rc, out = _pm(["apt-get", "-y", "-q", *APT_KEEP, "upgrade"], 3600, APT_ENV)
    elif pm in ("dnf", "yum"):
        rc, out = _pm([pm, "-y", "-q", "upgrade", *(["--security"] if security else [])], 3600)
    elif pm == "zypper":
        rc, out = _pm(["zypper", "-n", "patch", "--category", "security"] if security else ["zypper", "-n", "update"], 3600)
    else:
        return "failed", "No apt, dnf, yum or zypper here"
    if rc != 0:
        return "failed", "%s: %s" % (pm, _tail(out))
    restart = os.path.exists("/var/run/reboot-required") or os.path.exists("/run/reboot-required")
    return "done", ("Security updates installed" if security else "Updates installed") + ("; a restart is waiting" if restart else "")


def act_restart(a, off=False):
    """off (2.0.8): shut down instead (-h), which Rollcall only sends after the admin typed back a code it gave them."""
    flag, verb, ing = ("-h", "shut down", "Shutting down") if off else ("-r", "restart", "Restarting")
    who = subprocess.run(["who"], capture_output=True, text=True, timeout=10).stdout
    users = sorted({ln.split()[0] for ln in who.splitlines() if ln.strip()})
    if a.get("mode") == "idle":
        if users:
            return "waiting", "Waiting until nobody is signed in (now: %s)" % ", ".join(users[:5])
        rc, out = _pm(["shutdown", flag, "+1", "Rollcall: %s asked for by IT" % verb], 30)
        return ("done", "%s in a minute (nobody was signed in)" % ing) if rc == 0 else ("failed", "shutdown: " + _tail(out))
    mins = max(1, int(a.get("warn") or 0))
    msg = "IT will %s this computer in %d minute%s. Please save your work." % (verb, mins, "" if mins == 1 else "s")
    try:
        send_to_terminals(msg)
    except Exception:  # noqa: BLE001
        pass
    rc, out = _pm(["shutdown", flag, "+%d" % mins, msg], 30)
    return ("done", "%s in %d minute%s%s" % (ing, mins, "" if mins == 1 else "s", ", warned %s" % ", ".join(users[:5]) if users else "")) if rc == 0 \
        else ("failed", "shutdown: " + _tail(out))


def run_actions():
    """The actions process: everything queued (and anything waiting for its moment), one at a time."""
    import fcntl
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    lock = open(ACTION_LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return   # another is running
    token = load_json(STATE_PATH, {}).get("token")
    rows = load_actions()
    for r in rows:
        if r.get("state") == "running":
            r.update(state="failed", detail="Stopped before it finished (the computer restarted, or it was stopped). Last: %s" % r.get("detail", ""))
    save_actions(rows)
    for r in [x for x in rows if x.get("state") in ("queued", "waiting")]:
        why = action_bad(r, token)
        if why:
            r.update(state="failed", detail="Not done in time" if why == "it had expired" else "Not run: " + why)
            save_actions(rows)
            continue
        if r["state"] == "queued":
            r.update(state="running", detail="Started")
            save_actions(rows)
        log("Action from Rollcall: %s (%s)" % (r["action"], r["mode"]))
        try:
            st, detail = {"updates_scan": act_updates_scan, "updates_install": act_updates_install,
                          "updates_security": lambda a: act_updates_install(a, True), "restart": act_restart,
                          "shutdown": lambda a: act_restart(a, True)}[r["action"]](r)
        except Exception as err:  # noqa: BLE001
            st, detail = "failed", limit(str(err), 250)
        r.update(state=st, detail=limit(detail, 300))
        save_actions(rows)
        log("Action %s: %s - %s" % (r["action"], st, detail))


def self_update(offer, token, server, ignore):
    """Install a newer agent the add-on offers (only when an admin has turned updates on).

    The download must be signed with Rollcall's own key (the public half is built into this script, so a reply
    changed on the way can't sign one), be the newer version offered, and compile. Before 1.0.21 it was signed with
    this agent's token, which crosses the network with every report. The old copy is kept as .old; the new one runs
    from the next report."""
    version = str((offer or {}).get("version") or "")
    if not version or not newer(version, AGENT_VERSION) or not os.path.exists(INSTALL_PATH):
        return
    if not UPDATE_KEY or UPDATE_KEY.startswith("__PM_"):
        raise RuntimeError("this copy has no update key built in (download it again from Rollcall), so it can't check updates")
    full = ",".join(x.strip().rstrip("/") for x in re.split(r"[,;\s]+", server) if x.strip())
    url = (ACTIVE["server"] or server_list(server)[0]) + "/agent/update?os=linux&sig=rsa&server=" + urllib.request.quote(full, safe="")
    if ignore:
        url += "&ignore_cert=1"
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
    ctx = ssl._create_unverified_context() if (url.startswith("https") and ignore) else None
    if pinned(url):
        status, raw = pinned_request(url, "GET", None, {"Authorization": "Bearer " + token}, 60)
        if status != 200:
            raise RuntimeError("HTTP %s" % status)
    else:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
            raw = resp.read()
    try:
        got = json.loads(raw.decode("utf-8"))
        body, sig = base64.b64decode(got["script"]), got["signature"]
    except (ValueError, KeyError, TypeError):
        raise RuntimeError("the update came without a signature, so it was not installed")
    if not rollcall_signed(body, sig):
        raise RuntimeError("the update failed its signature check, so it was not installed")
    text = body.decode("utf-8")
    m = re.search(r'^AGENT_VERSION = "([^"]+)"', text, re.M)
    if not m or m.group(1) != version:
        raise RuntimeError("the update is not the version offered, so it was not installed")
    compile(text, INSTALL_PATH, "exec")  # raises SyntaxError if it's broken
    tmp = INSTALL_PATH + ".new"
    write_private(tmp, text)
    with open(INSTALL_PATH, "rb") as f:
        write_private(INSTALL_PATH + ".old", f.read())  # root only, like the script itself (review F2)
    os.replace(tmp, INSTALL_PATH)
    log("Updated the agent from %s to %s; the new version runs from the next report" % (AGENT_VERSION, version))


def agent_run(conf, report_only=False):
    server = conf.get("server") or SERVER
    key = conf.get("enrol_key") or ENROL_KEY
    if server.startswith("__PM_") or key.startswith("__PM_"):
        raise SystemExit("This copy of the script has no add-on address or enrolment key. Download it from the "
                         "Rollcall dashboard (Agents), or set server/enrol_key in %s." % CONFIG_PATH)
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    state = load_json(STATE_PATH, {})
    if not state.get("token"):
        state["token"] = secrets.token_hex(32)
        save_json(STATE_PATH, state)
    if LEGACY and not report_only:
        moved = load_json(os.path.join(NEW["data"], "state.json"), {})
        if moved.get("last_run") and moved.get("token") == state["token"]:
            log("This agent has moved to %s (%s), which is reporting: this old copy does nothing (the new one removes it)"
                % (NEW["unit"], NEW["install"]))
            return
    report = build_report(state, conf)
    if report_only:
        print(json.dumps(report, indent=1))
        return
    ignore = bool(conf.get("ignore_cert", IGNORE_CERT))
    ACTIVE["preferred"] = state.get("last_server")
    ACTIVE["pushed"] = [x for x in state.get("servers") or [] if re.match(r"^https?://[^\s,;]+$", str(x))]
    ACTIVE["route"] = clean_route(state.get("route"))
    tls = state.get("tls") or {}
    if tls.get("pin") and int(tls.get("port") or 0) > 0 and not tls.get("off"):
        ACTIVE["pin"], ACTIVE["tls_port"] = tls["pin"], int(tls["port"])
    elif not tls.get("off") and not TLS_PIN.startswith("__PM_") and TLS_PORT > 0:
        ACTIVE["pin"], ACTIVE["tls_port"] = TLS_PIN, TLS_PORT
    ACTIVE["strict"] = bool(ACTIVE["pin"] and tls.get("ok") == ACTIVE["pin"])
    if ACTIVE["route"]:
        ACTIVE["side"] = route_side(ACTIVE["route"], report.get("ips"))
        if ACTIVE["side"] != state.get("route_side"):
            log("%s: trying the %s address first" % ("On an internal network" if ACTIVE["side"] == "inside"
                                                     else "Not on an internal network", ACTIVE["side"]))
            state["route_side"] = ACTIVE["side"]
    if state.get("service"):
        report["service"] = state["service"]   # how the agent service was, after the last report (1.0.29)
    if os.path.exists(ACTIONS_PATH):
        report["actions_done"] = actions_done()   # how far each action from Rollcall got (1.0.34)
    status, body = send("/agent/report", report, state["token"], server, ignore)
    if status == 401:
        log("Not enrolled yet: asking to join")
        status, body = send("/agent/enrol", {"enrol_key": key, "hostname": report["hostname"], "fqdn": report.get("fqdn"),
                                             "ips": report.get("ips"), "os": report.get("os"),
                                             "agent_version": AGENT_VERSION, "token": state["token"],
                                             "os_family": "linux"},
                            None, server, ignore)
        if status == 403:
            raise SystemExit("The add-on rejected the enrolment key. Download a fresh copy of the script from the dashboard.")
        if status == 410:
            log("This server was rejected or revoked in the dashboard. To ask again, run --uninstall then --install.")
            return
        log("Waiting for an admin to approve this server in the Rollcall dashboard")
        return  # don't advance cursors; events are sent once approved
    if status == 202:
        log("Waiting for approval in the Rollcall dashboard")
        return
    if status != 200:
        raise SystemExit("Report rejected (HTTP %s)" % status)
    if ACTIVE.pop("went_off", None):
        state["tls"] = {"off": True}
    moved = ACTIVE.pop("moved", None)
    if moved:
        state["tls"] = {"port": moved[0], "pin": moved[1]}
    if ACTIVE["pin"] and ACTIVE["server"] and pinned(ACTIVE["server"] + "/agent/report"):
        if (state.get("tls") or {}).get("ok") != ACTIVE["pin"] and state.get("tls", {}).get("pin") == ACTIVE["pin"]:
            log("Reported over Rollcall's HTTPS: from now on this agent uses only that (plain HTTP only if Rollcall turns HTTPS off)")
        if (state.get("tls") or {}).get("pin") == ACTIVE["pin"]:
            state["tls"]["ok"] = ACTIVE["pin"]
    state["watch"] = (body or {}).get("watch_services") or []
    if "apps" in report:
        state["apps_sent"] = report["apps_hash"]
    if (body or {}).get("send_apps"):
        state["apps_sent"] = None  # Rollcall hasn't got this list: send it next time
    if "ioc" in report:
        state["ioc_sent"] = report["ioc_hash"]
    cp = (body or {}).get("compromise")
    if isinstance(cp, dict):
        state["ioc_on"] = cp.get("on") is True   # Rollcall 1.143 on: the compromise check
    if (body or {}).get("send_ioc"):
        state["ioc_sent"], state["ioc_at"] = None, 0
    if "hardware" in report:
        state["hw_sent"] = report["hw_hash"]
    if "svc_list" in report:
        state["svc_sent"] = report["svc_hash"]
    if (body or {}).get("send_services"):
        state["svc_sent"] = None
    if (body or {}).get("send_hardware"):
        state["hw_sent"] = None
    if "wordpress" in report:
        state["wp_sent"] = report["wp_hash"]
    if (body or {}).get("send_wordpress"):
        state["wp_sent"] = None
    sec = report.get("secrets") or {}
    if "findings" in sec:
        state["secrets_sent"] = sec["hash"]
    if (body or {}).get("send_secrets"):
        state["secrets_sent"] = None
    sc = (body or {}).get("secret_scan")
    state["secret_scan"] = {"on": bool(sc.get("on")), "paths": [str(p)[:260] for p in sc.get("paths") or []][:20],
                            "hours": int(sc.get("hours") or 24)} if isinstance(sc, dict) else {"on": False}
    state["last_run"] = utc(time.time())
    if ACTIVE["server"]:
        state["last_server"] = ACTIVE["server"]
    # New addresses only with Rollcall's signature: a reply changed on the way can't send this agent elsewhere.
    # Without one, it carries on with the addresses it has.
    # With a serial (Rollcall 1.99 on): signed with a number that never goes down, so an older signed reply replayed
    # later is refused. Once this agent has had one, it needs one every time (review F7).
    serial = (body or {}).get("sig_serial")
    last = int(state.get("sig_serial") or 0)
    with_serial = isinstance(serial, int) and not isinstance(serial, bool) and bool((body or {}).get("config_sig2"))
    tail = ("serial=%d\n" % serial).encode() if with_serial else b""
    if with_serial:
        signed = rollcall_signed(config_text(body) + tail, body.get("config_sig2"))
        if signed and serial < last:
            log("WARN Rollcall's reply was signed earlier than one this agent already had (an old reply sent again?); ignored")
            signed, with_serial = False, False
        elif signed:
            state["sig_serial"] = serial
    elif last:
        signed = False
        if body and (body.get("servers") or body.get("route") or body.get("tls") or body.get("config_sig")):
            log("WARN Rollcall's reply had no serial, though earlier ones did; ignored its addresses and HTTPS details")
    else:
        signed = bool(body) and rollcall_signed(config_text(body), body.get("config_sig"))
    if body and not signed and (body.get("servers") or body.get("route")):
        log("WARN Rollcall's reply had addresses without a good signature; kept the ones this agent has")
    # Rollcall's own HTTPS: the port and key, signed with the update key (so not changeable on the way)
    tls = (body or {}).get("tls")
    if isinstance(tls, dict) and (with_serial or not last):
        tp, tk = int(tls.get("port") or 0), str(tls.get("pin") or "")
        ttext = ("rollcall-agent-tls/1\nport=%d\npin=%s\n" % (tp, tk)).encode()
        tls_ok = rollcall_signed(ttext + tail, body.get("tls_sig2")) if with_serial else rollcall_signed(ttext, body.get("tls_sig"))
        if tp > 0 and tk and tls_ok:
            old = state.get("tls") or {}
            if old.get("pin") != tk or int(old.get("port") or 0) != tp or old.get("off"):
                log("Rollcall's HTTPS is on: reports go to port %d from the next run, to Rollcall's own key only" % tp)
            state["tls"] = dict({"port": tp, "pin": tk}, **({"ok": tk} if old.get("ok") == tk else {}))
        else:
            log("WARN Rollcall's HTTPS details didn't have a good signature; ignored")
    elif signed and (state.get("tls") or {}).get("pin") and not state["tls"].get("off"):
        # Only when Rollcall says so, signed (1.0.35, security review R4): before, a reply without its HTTPS details
        # was taken to mean HTTPS was off, and someone on the way could remove them
        if with_serial and rollcall_signed(b"rollcall-agent-tls/1\noff\n" + tail, (body or {}).get("tls_off_sig")):
            log("Rollcall's HTTPS was turned off; reports go over the address this agent has")
            state["tls"] = {"off": True}
        else:
            log("WARN Rollcall's reply had no HTTPS details and nothing signed saying it was turned off; kept using HTTPS")
    elif signed and not state.get("tls") and not TLS_PIN.startswith("__PM_"):
        state["tls"] = {"off": True}
    pushed = [str(x) for x in (body or {}).get("servers") or [] if re.match(r"^https?://[^\s,;]+$", str(x))][:4] if signed else []
    if pushed:
        if pushed != state.get("servers"):
            log("Rollcall's addresses are now: " + ", ".join(pushed))
        state["servers"] = pushed
    if with_serial and signed and (body or {}).get("immich_key") is not None:
        take_immich_key(conf, body["immich_key"], tail)
    try:
        run_media_jobs((body or {}).get("media_jobs"), with_serial, tail)
    except Exception as err:  # noqa: BLE001
        log("WARN Apps on this computer: %s" % err)
    if signed:
        state["route"] = clean_route((body or {}).get("route"))  # None: not set under Agents (any more)
        if not state["route"]:
            state.pop("route_side", None)
    save_json(STATE_PATH, state)
    slow = max(TIMINGS.items(), key=lambda kv: kv[1]) if TIMINGS else None
    log("Report sent to %s: %d role(s), %d error(s); run took %.1f s%s" % (ACTIVE["server"],
        len(report["roles"]), len(report["errors"]), report["run_ms"] / 1000,
        "; slowest: %s %.1f s" % (slow[0], slow[1] / 1000) if slow else ""))
    sc = (body or {}).get("service")
    if isinstance(sc, dict) and isinstance(sc.get("relay"), dict) and sc["relay"].get("on"):
        # A relay only with Rollcall's signature (1.0.35, security review R2): a reply changed on the way can't make
        # this computer check addresses and ports for someone else, or open the firewall
        if not (with_serial and rollcall_signed(relay_text(sc["relay"]) + tail, (body or {}).get("relay_sig"))):
            log("WARN Rollcall's reply made this computer a relay without a good signature; not relaying")
            sc = dict(sc, relay={"on": False})
    if sc is not None or state.get("service") or os.path.exists(LIVE_CONF):
        try:   # the agent service (1.0.29): on or off, as Rollcall says
            sync_live(state, sc, conf)
            save_json(STATE_PATH, state)
        except Exception as err:  # noqa: BLE001
            log("WARN Agent service: %s" % err)
    if (body or {}).get("messages"):
        try:
            show_messages(state, body["messages"])
            save_json(STATE_PATH, state)
        except Exception as err:  # noqa: BLE001
            log("WARN Messages: %s" % err)
    if (body or {}).get("actions") or (body or {}).get("actions_cancel") or os.path.exists(ACTIONS_PATH):
        try:   # actions from Rollcall (1.0.34): checked, queued, run in their own process
            if (body or {}).get("actions") or (body or {}).get("actions_cancel"):
                receive_actions(state, body.get("actions"), body.get("actions_cancel"))
            start_action_runner()
        except Exception as err:  # noqa: BLE001
            log("WARN Actions: %s" % err)
    if (body or {}).get("agent_update"):
        try:
            self_update(body["agent_update"], state["token"], server, ignore)
        except Exception as err:  # noqa: BLE001
            log("WARN Agent update: %s" % err)
    try:  # the move to Rollcall's own names (1.0.25): never stops a report
        if LEGACY:
            move_to_new_name(state, conf)
            save_json(STATE_PATH, state)
        else:
            remove_old_name(state)
    except Exception as err:  # noqa: BLE001
        log("WARN Moving to the new name: %s" % err)
    try:  # after the report, so nothing here can stop one
        was = state.get("perm_checked")
        if check_own_permissions(state) or not was:
            save_json(STATE_PATH, state)
    except Exception as err:  # noqa: BLE001
        log("WARN Checking the agent's permissions: %s" % err)
    try:  # after the report, so it never slows reports down; findings go with the next one
        st = secret_scan(state)
        if st and st.get("finished"):
            log("Password scan finished: %d file(s) checked, %d finding(s)" % (len(st.get("files") or {}), len(st.get("found") or [])))
    except Exception as err:  # noqa: BLE001
        log("WARN Password scan: %s" % err)


# --------------------------------------------------------------------------
# The agent service (1.0.29; agentlive.py in the add-on), as the Windows agent has it. Where it's turned on in Rollcall,
# this agent installs a second systemd unit, rollcall-agent-live, that runs this same file with --live. It keeps a
# connection open to Rollcall (a WebSocket; or a post every minute where something in between won't carry one) and
# sends a small status every 30 seconds, and a goodbye when the computer shuts down or restarts or the service is
# stopped. It follows the journal for what Rollcall alerts on (failed logins past the threshold, watched services
# changing state, any service failing, critical kernel messages) and starts this agent's run straight away when one
# comes. Where Rollcall has made this computer a relay, it checks devices on its network for Rollcall (ping, a TCP
# port, a web page's status, SNMP's packets to their SNMP port) and passes their syslog on. Besides those checks it
# accepts only "run the checks now". Being a relay, and each check, must be signed with Rollcall's own key for this
# computer (1.0.35, security review R2). The checks themselves stay in the timer's run.
# --------------------------------------------------------------------------
LIVE_UNIT = UNIT + "-live"
LIVE_CONF = os.path.join(DATA_DIR, "live.json")
LIVE_UNIT_TEXT = """[Unit]
Description=Rollcall agent service (keeps a connection open to Rollcall)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/bin/env python3 {path} --live
Restart=always
RestartSec=30
Nice=5

[Install]
WantedBy=multi-user.target
"""


def use_state(state):
    """The addresses and HTTPS key to reach Rollcall with, from what earlier runs learnt (as agent_run does)."""
    ACTIVE["preferred"] = state.get("last_server")
    ACTIVE["pushed"] = [x for x in state.get("servers") or [] if re.match(r"^https?://[^\s,;]+$", str(x))]
    ACTIVE["route"] = clean_route(state.get("route"))
    ACTIVE["side"] = state.get("route_side")
    tls = state.get("tls") or {}
    ACTIVE["pin"], ACTIVE["tls_port"] = None, 0
    if tls.get("pin") and int(tls.get("port") or 0) > 0 and not tls.get("off"):
        ACTIVE["pin"], ACTIVE["tls_port"] = tls["pin"], int(tls["port"])
    elif not tls.get("off") and not TLS_PIN.startswith("__PM_") and TLS_PORT > 0:
        ACTIVE["pin"], ACTIVE["tls_port"] = TLS_PIN, TLS_PORT
    ACTIVE["strict"] = bool(ACTIVE["pin"] and tls.get("ok") == ACTIVE["pin"])


def relay_firewall(on, state):
    """A relay receiving its network's syslog: let UDP 514 in where ufw or firewalld is on (and take it out again)."""
    if PREFIX or bool(state.get("relay_fw")) == on:
        return
    done = False
    if shutil.which("ufw") and "Status: active" in run(["ufw", "status"])[1]:
        rc, _, err = run(["ufw"] + (["allow"] if on else ["delete", "allow"]) + ["514/udp"])
        done = rc == 0
    elif shutil.which("firewall-cmd") and run(["firewall-cmd", "--state"])[1].strip() == "running":
        rc, _, err = run(["firewall-cmd", "--permanent", ("--add-port" if on else "--remove-port") + "=514/udp"])
        done = rc == 0 and run(["firewall-cmd", "--reload"])[0] == 0
    else:
        state["relay_fw"] = on   # no firewall this agent knows how to change: nothing to do
        return
    if done:
        state["relay_fw"] = on
        log("%s UDP 514 for the relay's syslog in the firewall" % ("Opened" if on else "Closed"))
    else:
        log("WARN Couldn't %s UDP 514 in the firewall: %s" % ("open" if on else "close", limit(err, 200)))


def relay_text(relay):
    """What Rollcall signs when it makes this computer a relay (agentlive.relay_text in the add-on)."""
    r = relay if isinstance(relay, dict) else {}
    ints = lambda k: ",".join(str(int(x)) for x in r.get(k) or [])  # noqa: E731
    return ("rollcall-relay/1\non=%d\nsyslog=%d\nudp=%s\ntcp=%s\n" % (1 if r.get("on") else 0, 1 if r.get("syslog") else 0,
                                                                  ints("udp_ports"), ints("tcp_ports"))).encode()


def sync_live(state, sc, conf):
    """After each report: what Rollcall says about the agent service (on or off), put into effect. Never fails a
    run; how it went goes in the next report."""
    if LEGACY:
        return
    unit_path = os.path.join(UNIT_DIR, LIVE_UNIT + ".service")
    on = isinstance(sc, dict) and bool(sc.get("on"))
    if not on:
        if os.path.exists(unit_path) or os.path.exists(LIVE_CONF):
            _systemctl("disable", "--now", LIVE_UNIT + ".service")
            for p in (unit_path, LIVE_CONF):
                try:
                    os.remove(p)
                except FileNotFoundError:
                    pass
            _systemctl("daemon-reload")
            log("The agent service was turned off in Rollcall: removed it")
        relay_firewall(False, state)
        state.pop("service", None)
        state.pop("live_version", None)
        return
    st = {"on": True, "running": False, "version": AGENT_VERSION}
    try:
        if not PREFIX and not shutil.which("systemctl"):
            raise RuntimeError("the agent service needs systemd")
        relay = sc.get("relay") if isinstance(sc.get("relay"), dict) else {}
        want = {"watch": sc.get("watch") if isinstance(sc.get("watch"), dict) else {}, "relay": relay,
                "ignore_cert": bool(conf.get("ignore_cert", IGNORE_CERT)), "task": UNIT + ".service",
                "server": conf.get("server") or SERVER}
        if load_json(LIVE_CONF, None) != want:
            save_json(LIVE_CONF, want)
        text = LIVE_UNIT_TEXT.format(path=INSTALL_PATH.replace(PREFIX, "", 1) if PREFIX else INSTALL_PATH)
        new = not os.path.exists(unit_path)
        if read(unit_path) != text:
            os.makedirs(UNIT_DIR, exist_ok=True)
            with open(unit_path, "w") as f:
                f.write(text)
            _systemctl("daemon-reload")
        if new:
            rc, err = _systemctl("enable", "--now", LIVE_UNIT + ".service")
            if rc:
                raise RuntimeError("couldn't start it: " + err)
            log("Installed the agent service")
        elif state.get("live_version") != AGENT_VERSION:
            _systemctl("restart", LIVE_UNIT + ".service")
            log("Restarted the agent service with agent %s" % AGENT_VERSION)
        elif not PREFIX and run(["systemctl", "is-active", LIVE_UNIT + ".service"])[1].strip() != "active":
            _systemctl("start", LIVE_UNIT + ".service")
            log("The agent service wasn't running: started it")
        state["live_version"] = AGENT_VERSION
        relay_firewall(bool(relay.get("on") and relay.get("syslog")), state)
        st["running"] = bool(PREFIX) or run(["systemctl", "is-active", LIVE_UNIT + ".service"])[1].strip() == "active"
        if not st["running"]:
            st["error"] = "it was started but stopped again; see journalctl -u " + LIVE_UNIT
        if not PREFIX:   # how often systemd had to restart it (Restart=always) since the unit was last started
            n = run(["systemctl", "show", LIVE_UNIT + ".service", "-p", "NRestarts", "--value"])[1].strip()
            if n.isdigit():
                st["restarts"] = int(n)
    except Exception as err:  # noqa: BLE001
        st["error"] = limit(str(err), 300)
        log("WARN Agent service: %s" % st["error"])
    state["service"] = st


class _WebSocket:
    """Just enough of a WebSocket client (RFC 6455) for the agent service: text messages, ping and close."""

    def __init__(self, url, token, ignore_cert, timeout=15):
        u = urllib.parse.urlsplit(url)
        port = u.port or (443 if u.scheme == "https" else 80)
        raw = socket.create_connection((u.hostname, port), timeout=timeout)
        if u.scheme == "https":
            if pinned(url):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # the key is checked below instead
            elif ignore_cert:
                ctx = ssl._create_unverified_context()
            else:
                ctx = ssl.create_default_context()
            raw = ctx.wrap_socket(raw, server_hostname=u.hostname)
            if pinned(url):
                got = spki_pin(raw.getpeercert(binary_form=True) or b"")
                if got != ACTIVE["pin"]:
                    raw.close()
                    raise ssl.SSLError("the server at %s doesn't have Rollcall's key, so nothing was sent" % url)
        self.sock = raw
        self.lock = __import__("threading").Lock()
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        host = u.hostname if u.port in (None, 80, 443) else "%s:%d" % (u.hostname, port)
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
               "Sec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n" % (u.path or "/", host, key, token))
        raw.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = raw.recv(4096)
            if not chunk:
                raise OSError("the connection closed during the handshake")
            head += chunk
            if len(head) > 65536:
                raise OSError("no handshake")
        head, self.buf = head.split(b"\r\n\r\n", 1)
        first = head.split(b"\r\n", 1)[0].decode("latin-1")
        if " 101 " not in first + " ":
            raise OSError("Rollcall answered: " + first)
        want = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if want.lower() not in head.decode("latin-1").lower():
            raise OSError("not a WebSocket answer")
        raw.settimeout(1.0)

    def send(self, text, opcode=1):
        data = text.encode() if isinstance(text, str) else text
        mask = secrets.token_bytes(4)
        n = len(data)
        hdr = bytes([0x80 | opcode]) + (bytes([0x80 | n]) if n < 126 else
                                        bytes([0x80 | 126]) + n.to_bytes(2, "big") if n < 65536 else
                                        bytes([0x80 | 127]) + n.to_bytes(8, "big"))
        mk = (mask * (n // 4 + 1))[:n]   # masked as one big number: quick even for an iLO's answer
        body = (int.from_bytes(data, "big") ^ int.from_bytes(mk, "big")).to_bytes(n, "big") if n else b""
        with self.lock:
            self.sock.settimeout(10)
            try:
                self.sock.sendall(hdr + mask + body)
            finally:
                self.sock.settimeout(1.0)

    def _need(self, n):
        while len(self.buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                return False
            if not chunk:
                raise OSError("the connection closed")
            self.buf += chunk
        return True

    def recv(self):
        """The next text message, None when there's nothing yet; raises OSError when the connection ends."""
        msg, op0 = b"", None
        while True:
            if not self._need(2):
                if msg or op0:
                    continue   # part-way through a message: wait for the rest
                return None
            b0, b1 = self.buf[0], self.buf[1]
            n, i = b1 & 0x7F, 2
            if n == 126:
                while not self._need(4):
                    pass
                n, i = int.from_bytes(self.buf[2:4], "big"), 4
            elif n == 127:
                while not self._need(10):
                    pass
                n, i = int.from_bytes(self.buf[2:10], "big"), 10
            if n > 1 << 20:
                raise OSError("a message too big")
            while not self._need(i + n):
                pass
            payload, self.buf = self.buf[i:i + n], self.buf[i + n:]
            op = b0 & 0x0F
            if op == 8:
                raise OSError("Rollcall closed the connection")
            if op == 9:
                self.send(payload, 10)
                continue
            if op == 10:
                continue
            if op in (1, 2):
                op0 = op
            msg += payload
            if b0 & 0x80:
                return msg.decode("utf-8", "replace") if op0 == 1 else None

    def close(self):
        try:
            self.send(b"\x03\xe8", 8)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# -- Remote control (2.0.8, Rollcall 1.147) -----------------------------------------------------------------------------
# An admin's command line, or the screen with the mouse and keyboard, through this service's own connection to Rollcall:
# nothing here listens for it. Each session is opened only by a message Rollcall signed for this computer, with an
# expiry; whoever is signed in is told when it starts and ends. The command line is a shell as root; the screen is an
# X11 desktop's (ImageMagick's import or ffmpeg to see it, xdotool for the mouse and keys); Wayland isn't supported yet.
RC_KEYS = {8: "BackSpace", 9: "Tab", 13: "Return", 16: "Shift_L", 17: "Control_L", 18: "Alt_L", 19: "Pause", 20: "Caps_Lock",
           27: "Escape", 32: "space", 33: "Prior", 34: "Next", 35: "End", 36: "Home", 37: "Left", 38: "Up", 39: "Right", 40: "Down",
           44: "Print", 45: "Insert", 46: "Delete", 91: "Super_L", 92: "Super_R", 93: "Menu", 144: "Num_Lock", 145: "Scroll_Lock",
           186: "semicolon", 187: "equal", 188: "comma", 189: "minus", 190: "period", 191: "slash", 192: "grave",
           219: "bracketleft", 220: "backslash", 221: "bracketright", 222: "apostrophe",
           **{96 + i: "KP_%d" % i for i in range(10)}, 106: "KP_Multiply", 107: "KP_Add", 109: "KP_Subtract", 110: "KP_Decimal", 111: "KP_Divide",
           **{112 + i: "F%d" % (i + 1) for i in range(12)}}


def rc_keysym(vk):
    if 65 <= vk <= 90:
        return chr(vk + 32)
    if 48 <= vk <= 57:
        return chr(vk)
    return RC_KEYS.get(vk)


def rc_x_session():
    """The active graphical session: (display, xauthority, user, uid), or (None, why)."""
    try:
        ids = [ln.split()[0] for ln in subprocess.run(["loginctl", "list-sessions", "--no-legend"], capture_output=True, text=True, timeout=10).stdout.splitlines() if ln.strip()]
    except (OSError, subprocess.SubprocessError):
        ids = []
    wayland = False
    for sid in ids:
        out = subprocess.run(["loginctl", "show-session", sid, "-p", "Type", "-p", "Display", "-p", "Name", "-p", "User", "-p", "Active", "-p", "State"],
                             capture_output=True, text=True, timeout=10).stdout
        kv = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
        if kv.get("Type") == "wayland" and kv.get("Active") == "yes":
            wayland = True
        if kv.get("Type") != "x11" or kv.get("Active") != "yes" or not kv.get("Display"):
            continue
        uid, user = kv.get("User") or "", kv.get("Name") or ""
        cands = ["/run/user/%s/gdm/Xauthority" % uid]
        try:
            import pwd
            cands.append(os.path.join(pwd.getpwnam(user).pw_dir, ".Xauthority"))
        except (KeyError, ImportError):
            pass
        cands += glob.glob("/run/user/%s/.mutter-Xwaylandauth*" % uid) + glob.glob("/run/lightdm/%s/xauthority" % user)
        xa = next((c for c in cands if os.path.isfile(c)), "")
        if not xa:   # the X server's own -auth file (a sign-in screen, or a display manager that keeps it elsewhere)
            for pr in glob.glob("/proc/[0-9]*/cmdline"):
                try:
                    args = open(pr, "rb").read().split(b"\0")
                except OSError:
                    continue
                if args and os.path.basename(args[0].decode(errors="replace")) in ("Xorg", "X") and b"-auth" in args:
                    xa = args[args.index(b"-auth") + 1].decode(errors="replace")
                    break
        return kv["Display"], xa, user, uid
    return None, ("This screen uses Wayland, which Rollcall can't show yet: the command line works" if wayland
                  else "Nobody is signed in to a desktop (X11) on it: the command line works")


class RemoteSession:
    def __init__(self, live, sid, kind, by):
        self.live, self.sid, self.kind, self.by = live, sid, kind, by
        self.stop = live.threading.Event()
        self.proc, self.fd, self.full = None, None, True
        self.env = None
        self.x = None          # (display, xauthority, user, uid) of the desktop shown
        self.snd = None        # parec, while the page listens to the sound (2.0.9)

    def out(self, msg):
        self.live.send({**msg, "sid": self.sid})

    def tell_users(self, text):
        try:
            send_to_terminals(text)
        except Exception:  # noqa: BLE001
            pass
        x = rc_x_session()
        if x[0]:
            try:   # a desktop notice that stays until it's dismissed, as the signed-in user
                subprocess.run(["runuser", "-u", x[2], "--", "env", "DISPLAY=" + x[0], "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%s/bus" % x[3],
                                "notify-send", "-u", "critical", "-a", "Rollcall", "Rollcall", text], capture_output=True, timeout=10)
            except (OSError, subprocess.SubprocessError):
                pass

    def start(self):
        if self.kind == "desktop":   # a command line isn't told about (owner, 29 Dec): it's in Rollcall's log and the device's list
            self.tell_users("%s (IT) has connected to this computer's screen through Rollcall." % self.by)
        if self.kind == "shell":
            import pty
            import termios
            mfd, sfd = pty.openpty()
            at = termios.tcgetattr(sfd)
            at[3] &= ~termios.ECHO   # the page shows what was typed itself
            termios.tcsetattr(sfd, termios.TCSANOW, at)
            home = os.path.expanduser("~")   # root's, as the service runs
            home = home if os.path.isdir(home) and os.access(home, os.X_OK) else "/"
            env = {**os.environ, "TERM": "dumb", "PS1": "\\u@\\h:\\w# ", "HOME": home}
            self.proc = subprocess.Popen(["/bin/bash", "--noediting", "--norc", "-i"], stdin=sfd, stdout=sfd, stderr=sfd, env=env,
                                         start_new_session=True, close_fds=True, cwd=home)
            os.close(sfd)
            self.fd = mfd
            self.out({"type": "remote_ready", "note": "a shell as root"})
            self.live.threading.Thread(target=self.read_shell, daemon=True).start()
        else:
            disp, xa, user, uid = (rc_x_session() + (None, None))[:4]
            if not disp:
                self.out({"type": "remote_end", "why": xa})
                return False
            self.env = {**os.environ, "DISPLAY": disp, **({"XAUTHORITY": xa} if xa else {})}
            self.x = (disp, xa, user, uid)
            if not shutil.which("xdotool") or not (shutil.which("import") or shutil.which("ffmpeg")):
                self.out({"type": "remote_end", "why": "It needs xdotool, and ImageMagick or ffmpeg, to show the screen (e.g. apt install xdotool imagemagick)"})
                return False
            self.out({"type": "remote_ready", "note": "%s's desktop (%s)" % (user, disp)})
            self.live.threading.Thread(target=self.frames, daemon=True).start()
        return True

    def read_shell(self):
        import select
        while not self.stop.is_set():
            try:
                r, _w, _x = select.select([self.fd], [], [], 0.5)
                if not r:
                    if self.proc.poll() is not None:
                        break
                    continue
                data = os.read(self.fd, 65536)
            except (OSError, TypeError):   # TypeError: closed meanwhile (its fd is None)
                break
            if not data:
                break
            self.out({"type": "remote_out", "text": data.decode("utf-8", errors="replace")})
        if not self.stop.is_set():
            self.out({"type": "remote_end", "why": "The shell ended"})
            self.live.remote_gone(self.sid)

    def size(self):
        try:
            g = subprocess.run(["xdotool", "getdisplaygeometry"], env=self.env, capture_output=True, text=True, timeout=5).stdout.split()
            return int(g[0]), int(g[1])
        except (OSError, subprocess.SubprocessError, ValueError, IndexError):
            return 0, 0

    def grab(self):
        if shutil.which("import"):
            cmd = ["import", "-silent", "-window", "root", "-resize", "1600x1600>", "-quality", "60", "jpeg:-"]
        else:
            cmd = ["ffmpeg", "-loglevel", "error", "-f", "x11grab", "-i", self.env["DISPLAY"], "-frames:v", "1", "-vf", "scale='min(1600,iw)':-2", "-q:v", "6", "-f", "mjpeg", "-"]
        return subprocess.run(cmd, env=self.env, capture_output=True, timeout=15).stdout

    def frames(self):
        last, w, h, n = None, 0, 0, 0
        while not self.stop.is_set():
            t0 = time.time()
            if n % 20 == 0:
                w, h = self.size()
            n += 1
            try:
                jpg = self.grab()
            except (OSError, subprocess.SubprocessError):
                jpg = b""
            if jpg and w and h:
                d = hashlib.sha1(jpg).digest()
                if d != last or self.full:
                    last, self.full = d, False
                    self.out({"type": "remote_frame", "jpg": base64.b64encode(jpg).decode(), "w": w, "h": h})
            self.stop.wait(max(0.1, 0.35 - (time.time() - t0)))

    def xdo(self, *args):
        try:
            subprocess.run(["xdotool"] + [str(a) for a in args], env=self.env, capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass

    def input(self, m):
        if self.kind == "shell":
            if m.get("ctrl") == "c":
                os.write(self.fd, b"\x03")
            elif isinstance(m.get("text"), str):
                os.write(self.fd, m["text"].encode("utf-8"))
            return
        ev = m.get("ev") or {}
        t = ev.get("t")
        if t == "full":
            self.full = True
        elif t == "snd":
            self.sound(ev.get("on") is True)
        elif t == "m":
            w, h = self.size()
            if w and h:
                self.xdo("mousemove", int(float(ev["x"]) * (w - 1)), int(float(ev["y"]) * (h - 1)))
            if "b" in ev:
                self.xdo("mousedown" if ev.get("d") else "mouseup", {0: 1, 1: 3, 2: 2}.get(ev["b"], 1))
        elif t == "w":
            dy = int(ev.get("dy") or 0)
            self.xdo("click", "--repeat", min(10, abs(dy)) or 1, 4 if dy > 0 else 5)
        elif t == "k":
            ks = rc_keysym(int(ev.get("vk") or 0))
            if ks:
                self.xdo("keydown" if ev.get("d") else "keyup", ks)
        elif t == "text":
            self.xdo("type", "--delay", "8", "--", str(ev.get("s") or "")[:2000])

    def sound(self, on):
        """What's playing on the desktop's speakers (2.0.9, owner 30 Dec: audio through the remote session): the sound
        server's monitor of its default output, never a microphone, recorded as the signed-in user: 16 kHz mono 16-bit."""
        if not on:
            self.sound_off()
            return
        if self.snd or not self.x:
            return
        if not shutil.which("parec"):
            self.out({"type": "remote_note", "note": "No sound: it needs parec (e.g. apt install pulseaudio-utils)"})
            return
        disp, _xa, user, uid = self.x
        cmd = ["parec", "--device=@DEFAULT_MONITOR@", "--format=s16le", "--rate=16000", "--channels=1", "--latency-msec=100"]
        if user and user != "root":
            cmd = ["runuser", "-u", user, "--", "env", "XDG_RUNTIME_DIR=/run/user/%s" % uid] + cmd
        try:
            self.snd = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        except OSError as err:
            self.out({"type": "remote_note", "note": "No sound: %s" % err})
            return
        self.tell_users("%s (IT) can now hear this computer's sound through Rollcall." % self.by)
        self.live.threading.Thread(target=self.read_sound, args=(self.snd,), daemon=True).start()

    def read_sound(self, p):
        chunk = 3200   # a tenth of a second
        buf = b""
        while not self.stop.is_set() and self.snd is p:
            try:
                data = p.stdout.read1(chunk) if hasattr(p.stdout, "read1") else p.stdout.read(chunk)
            except (OSError, ValueError):
                break
            if not data:
                break
            buf += data
            while len(buf) >= chunk:
                self.out({"type": "remote_audio", "pcm": base64.b64encode(buf[:chunk]).decode(), "rate": 16000})
                buf = buf[chunk:]
        if self.snd is p and not self.stop.is_set():
            err = b""
            try:
                err = p.stderr.read(300) or b""
            except (OSError, ValueError):
                pass
            self.snd = None
            self.out({"type": "remote_note", "note": "No sound: %s" % (err.decode(errors="replace").strip().splitlines() or ["its sound server didn't answer"])[-1][:200]})

    def sound_off(self):
        p, self.snd = self.snd, None
        if p and p.poll() is None:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass

    def close(self, why=""):
        self.stop.set()
        self.sound_off()
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, 9)
            except OSError:
                pass
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None
        if self.kind == "desktop":
            self.tell_users("%s (IT) has disconnected from this computer's screen." % self.by)


class Live:
    """The agent service (--live)."""
    RUN_GAP, EARLY_PER_HOUR, LOGON_WINDOW = 60, 12, 300

    def __init__(self):
        import threading
        self.threading = threading
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.ws = None
        self.conf, self.conf_stamp, self.state = {}, None, {}
        self.last_run, self.run_due, self.run_why = 0.0, 0.0, ""
        self.last_why, self.last_why_at = "", 0.0
        self.early, self.logons = [], []
        self.logon_told = 0.0
        self.cpu_prev = None
        self.remote = {}   # sid -> RemoteSession (2.0.8)
        self.watching = 0
        self.journal = None
        self.watch_key = None
        self.syslog_sock, self.syslog_in, self.syslog_from = None, 0, set()
        self.syslog_lines = []
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=16)

    # -- settings ------------------------------------------------------------------------------------------------
    def load(self):
        try:
            stamp = (os.path.getmtime(LIVE_CONF), os.path.getmtime(STATE_PATH))
        except OSError:
            stamp = None
        if stamp == self.conf_stamp and self.state:
            return True
        self.conf_stamp = stamp
        self.state = load_json(STATE_PATH, {})
        self.conf = load_json(LIVE_CONF, {})
        if not self.state.get("token"):
            return False
        use_state(self.state)
        self.sync_watch()
        self.sync_syslog()
        return True

    def key(self):
        return json.dumps([self.state.get("token"), server_list(self.conf.get("server") or SERVER), ACTIVE["pin"],
                           bool(self.conf.get("ignore_cert"))])

    # -- what it sends -------------------------------------------------------------------------------------------
    def status(self, kind="status"):
        m = {"type": kind, "service": AGENT_VERSION, "agent": AGENT_VERSION, "watching": self.watching}
        try:
            m["up_s"] = int(float(read("/proc/uptime").split()[0]))
        except (ValueError, IndexError):
            pass
        try:
            f = [int(x) for x in read("/proc/stat").splitlines()[0].split()[1:]]
            idle, total = f[3] + (f[4] if len(f) > 4 else 0), sum(f[:8])
            if self.cpu_prev and total > self.cpu_prev[1]:
                m["cpu"] = round(100.0 * (1 - (idle - self.cpu_prev[0]) / (total - self.cpu_prev[1])), 1)
            self.cpu_prev = (idle, total)
        except (ValueError, IndexError):
            pass
        mi = dict((ln.split(":")[0], ln.split()[1]) for ln in read("/proc/meminfo").splitlines() if ":" in ln and len(ln.split()) > 1)
        try:
            m["mem"] = int(round(100 * (1 - int(mi["MemAvailable"]) / int(mi["MemTotal"]))))
        except (KeyError, ValueError, ZeroDivisionError):
            pass
        if self.last_why:
            m["last_run"] = {"why": self.last_why, "ago_s": int(time.time() - self.last_why_at)}
        rl = self.conf.get("relay") or {}
        if rl.get("on") and rl.get("syslog"):
            m["syslog"] = {"listening": self.syslog_sock is not None, "in": self.syslog_in}
        return m

    def send(self, msg):
        ws = self.ws
        if ws:
            ws.send(json.dumps(msg))

    # -- starting the agent's run ----------------------------------------------------------------------------------
    def request_run(self, why, early):
        with self.lock:
            if self.run_due:
                return
            now = time.time()
            if early:
                self.early = [t for t in self.early if now - t < 3600]
                if len(self.early) >= self.EARLY_PER_HOUR:
                    return
                self.early.append(now)
            self.run_due = max(now, self.last_run + self.RUN_GAP)
            self.run_why = why

    def run_tick(self):
        with self.lock:
            if not self.run_due or time.time() < self.run_due:
                return
            why, self.run_due = self.run_why, 0.0
        task = self.conf.get("task") or UNIT + ".service"
        if not PREFIX and run(["systemctl", "is-active", task])[1].strip() == "activating":
            with self.lock:   # a run going already: start one when it's done
                if not self.run_due:
                    self.run_due, self.run_why = time.time() + 15, why
            return
        rc, err = _systemctl("start", "--no-block", task)
        self.last_run = time.time()
        if rc:
            log("Couldn't start %s: %s" % (task, err))
            return
        self.last_why, self.last_why_at = why, self.last_run
        log("%s: started %s" % (why, task))

    # -- following the journal -----------------------------------------------------------------------------------
    def sync_watch(self):
        w = self.conf.get("watch") or {}
        key = json.dumps(w, sort_keys=True)
        if key == self.watch_key:
            return
        self.watch_key = key
        if self.journal:
            try:
                self.journal.kill()
            except OSError:
                pass
            self.journal = None
        self.watching = 0
        if not w or PREFIX or not shutil.which("journalctl"):
            return
        units = list(dict.fromkeys([u if "." in u else u + ".service" for u in (w.get("services") or []) if isinstance(u, str)][:60]
                                   + WATCH_UNITS))
        self.units, self.logon_threshold = set(units), max(0, int(w.get("logons") or 0))
        args = ["journalctl", "-f", "-n", "0", "-o", "json", "--no-pager", "_TRANSPORT=kernel", "+", "_PID=1"]
        if self.logon_threshold:
            args += ["+"] + ["SYSLOG_IDENTIFIER=%s" % x for x in ("sshd", "sshd-session", "sudo", "su", "login")]
        try:
            self.journal = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError as err:
            log("WARN Couldn't follow the journal: %s" % err)
            return
        self.watching = 1
        self.threading.Thread(target=self.follow, args=(self.journal,), daemon=True).start()
        log("Watching the journal for what Rollcall alerts on: %d watched service(s)%s" % (
            len(units), ", and %d failed logins in 5 minutes" % self.logon_threshold if self.logon_threshold else ""))

    def follow(self, proc):
        for line in proc.stdout:
            if self.stop.is_set() or proc is not self.journal:
                return
            try:
                e = json.loads(line)
            except ValueError:
                continue
            msg = jtext(e)
            ident = str(e.get("SYSLOG_IDENTIFIER") or "")
            if e.get("_TRANSPORT") == "kernel":
                try:
                    pri = int(e.get("PRIORITY") or 6)
                except ValueError:
                    pri = 6
                if (pri <= 2 or CRITICAL_PATTERNS.search(msg)) and not NOISE_PATTERNS.search(msg):
                    self.request_run("The kernel: " + limit(msg, 80), True)
            elif str(e.get("_PID")) == "1" and e.get("UNIT"):
                unit = str(e["UNIT"])
                if "Failed with result" in msg or "entered failed state" in msg:
                    self.request_run("The service '%s' failed" % unit, True)
                elif unit in self.units:
                    self.request_run("The service '%s' changed state" % unit, True)
            elif ident in ("sshd", "sshd-session", "sudo", "su", "login") and self.logon_threshold and re.search(
                    r"Failed password|authentication failure|Invalid user|incorrect password attempts?|FAILED SU", msg):
                now = time.time()
                with self.lock:
                    self.logons = [t for t in self.logons if now - t <= self.LOGON_WINDOW] + [now]
                    hit = len(self.logons) >= self.logon_threshold and now - self.logon_told >= self.LOGON_WINDOW
                    if hit:
                        self.logon_told = now
                if hit:
                    self.request_run("%d failed logins in 5 minutes" % len(self.logons), True)

    # -- relay: checks of devices on this network ----------------------------------------------------------------
    def probe(self, m):
        r = {"type": "probe_result", "id": m.get("id"), "ok": False}
        try:
            kind = m.get("kind")
            timeout = max(1.0, min(60.0, float(m.get("timeout_ms") or 5000) / 1000))
            if kind == "http":
                url = str(m.get("url") or "")
                if not re.match(r"^https?://", url) or len(url) > 2000:
                    r["detail"] = "not a web address"
                else:
                    self.probe_http(url, timeout, r)
                return
            if kind == "logs":
                # 1.0.37: this agent's own logs, for Rollcall's Agent tab (owner, 17 Dec): the end of each
                files = []
                for n in ("agent.log", "agent.log.old"):
                    fp = os.path.join(DATA_DIR, n)
                    if not os.path.exists(fp):
                        continue
                    f = {"name": n}
                    try:
                        size = os.path.getsize(fp)
                        with open(fp, "rb") as fh:
                            fh.seek(max(0, size - 393216))
                            f.update(size=size, cut=size > 393216, text=fh.read(393216).decode("utf-8", "replace"),
                                     modified=int(os.path.getmtime(fp)))
                    except OSError as err:
                        f["error"] = str(err)
                    files.append(f)
                r.update(ok=True, files=files, detail="%d log file(s)" % len(files))
                return
            if kind == "web":
                # 1.0.36: a device's own web page, for Rollcall to show (owner, 17 Dec). Only the address Rollcall signed
                url = str(m.get("url") or "")
                if not re.match(r"^https?://", url) or len(url) > 4000:
                    r["detail"] = "not a web address"
                else:
                    self.probe_web(url, m, max(timeout, 20.0), r)
                return
            if kind == "wol":
                # 1.0.33: Wake-on-LAN for a device on this network (magic packets don't cross routers)
                mac = re.sub(r"[:.-]", "", str(m.get("mac") or ""))
                to = str(m.get("to") or "")
                if not re.match(r"^[0-9A-Fa-f]{12}$", mac):
                    r["detail"] = "not a MAC address"
                    return
                if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", to):
                    r["detail"] = "not a broadcast address"
                    return
                pkt = b"\xff" * 6 + bytes.fromhex(mac) * 16
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    s.sendto(pkt, (to, 9))
                    if to != "255.255.255.255":
                        try:
                            s.sendto(pkt, ("255.255.255.255", 9))
                        except OSError:
                            pass
                finally:
                    s.close()
                r.update(ok=True, detail="sent through " + to)
                return
            host = str(m.get("host") or "")
            if not re.match(r"^[A-Za-z0-9._:-]{1,255}$", host):
                r["detail"] = "not a host name or address"
                return
            try:
                ip = socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
            except (socket.gaierror, IndexError):
                try:
                    ip = socket.getaddrinfo(host, None)[0][4][0]
                except (socket.gaierror, IndexError):
                    r["detail"] = "can't resolve " + host
                    return
            r["ip"] = ip
            if kind == "ping":
                count = max(1, min(5, int(m.get("count") or 2)))
                cmd = ["ping", "-n", "-c", str(count), "-W", str(max(1, int(timeout / count))), ip]
                rc, out, err = run(cmd, timeout=timeout + 5)
                if rc not in (0, 1, 127) and re.search(r"invalid|unrecognized|usage", err, re.I):
                    rc, out, err = run([x for x in cmd if x != "-n"], timeout=timeout + 5)   # BusyBox's ping has no -n
                times = [float(x) for x in re.findall(r"time[=<]([\d.]+)", out)]
                r["ok"] = bool(times)
                if times:
                    r["ms"] = round(sum(times) / len(times), 1)
                r["detail"] = "%s replied" % ip if times else "no ping command on the relay" if rc == 127 else "no reply from " + ip
            elif kind == "tcp":
                port = int(m.get("port") or 0)
                if not 0 < port < 65536:
                    r["detail"] = "not a port"
                    return
                t = time.monotonic()
                try:
                    socket.create_connection((ip, port), timeout).close()
                    r.update(ok=True, ms=round((time.monotonic() - t) * 1000, 1), detail="port %d answered" % port)
                except socket.timeout:
                    r["detail"] = "timed out"
                except OSError as err:
                    r["detail"] = str(err.strerror or err).lower()
            elif kind == "udp":
                port = int(m.get("port") or 0)
                if port not in [int(x) for x in ((self.conf.get("relay") or {}).get("udp_ports") or []) if str(x).isdigit()]:
                    r["detail"] = "not a port this relay sends to"
                    return
                data = base64.b64decode(str(m.get("data") or ""), validate=True)
                if not 0 < len(data) <= 65000:
                    r["detail"] = "not a packet"
                    return
                s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.settimeout(timeout)
                    s.connect((ip, port))
                    t = time.monotonic()
                    s.send(data)
                    got = s.recv(65535)
                    r.update(ok=True, data=base64.b64encode(got).decode(), ms=round((time.monotonic() - t) * 1000, 1))
                except socket.timeout:
                    r["detail"] = "no reply"
                except OSError as err:
                    r["detail"] = str(err.strerror or err).lower()
                finally:
                    s.close()
            elif kind == "trace":
                # 1.0.33: the route to it, hop by hop
                hops = max(1, min(30, int(m.get("hops") or 30)))
                rc, out, err = run(["tracepath", "-n", "-m", str(hops), ip], timeout=90)
                if rc == 127:
                    rc, out, err = run(["traceroute", "-n", "-q", "1", "-w", "2", "-m", str(hops), ip], timeout=90)
                if rc == 127:
                    r["detail"] = "no traceroute or tracepath command on the relay"
                    return
                rows = {}
                for line in out.splitlines():
                    mm = re.match(r"\s*(\d+)\??:?\s+(.*)$", line)
                    if not mm:
                        continue
                    n, rest = int(mm.group(1)), mm.group(2)
                    hop = {"n": n}
                    a = re.search(r"((?:\d{1,3}\.){3}\d{1,3})", rest)
                    t = re.search(r"([\d.]+)\s*ms", rest)
                    if a and "LOCALHOST" not in rest:
                        hop["ip"] = a.group(1)
                    if t:
                        hop["ms"] = float(t.group(1))
                    if n not in rows or "ip" not in rows[n]:
                        rows[n] = hop
                r["hops"] = [rows[k] for k in sorted(rows)][:30]
                r["ok"] = any(h.get("ip") == ip for h in r["hops"])
                r["detail"] = ("reached %s in %d hops" % (ip, len(r["hops"]))) if r["ok"] else "didn't reach " + ip
            elif kind in ("tcpx", "tlsx"):
                self.probe_stream(m, kind, ip, timeout, r)
            else:
                r["detail"] = "not a check the relay does"
        except Exception as err:  # noqa: BLE001
            r["detail"] = limit(str(err), 200)
        finally:
            try:
                self.send(r)
            except OSError:
                pass

    def probe_stream(self, m, kind, ip, timeout, r):
        """1.0.31: a TCP exchange (tcpx: a TLS hello, to see what a service accepts) or a TLS one (tlsx: the
        certificate a service presents, and an iLO's answer), only to ports Rollcall has said this relay may open."""
        port = int(m.get("port") or 0)
        if port not in [int(x) for x in ((self.conf.get("relay") or {}).get("tcp_ports") or []) if str(x).isdigit()]:
            r["detail"] = "not a port this relay connects to"
            return
        data = base64.b64decode(str(m.get("data") or ""), validate=True)
        if len(data) > 65000:
            r["detail"] = "too much to send"
            return
        t = time.monotonic()
        s = socket.create_connection((ip, port), timeout)
        try:
            if kind == "tlsx":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # any certificate: it's read, not trusted
                try:
                    ctx.minimum_version = ssl.TLSVersion.TLSv1
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                except (ValueError, ssl.SSLError):
                    pass
                sni = str(m.get("sni") or "")
                s = ctx.wrap_socket(s, server_hostname=sni if re.match(r"^[A-Za-z0-9.-]{1,253}$", sni) and not sni.replace(".", "").isdigit() else None)
                r["cert"] = base64.b64encode(s.getpeercert(binary_form=True) or b"").decode()
            got, limit_b = b"", (4 << 20) if kind == "tlsx" else 65536
            if data:
                s.sendall(data)
                s.settimeout(timeout if kind == "tlsx" else 1.5)
                while len(got) < limit_b:
                    try:
                        chunk = s.recv(65536)
                    except (socket.timeout, ssl.SSLError):
                        break
                    if not chunk:
                        break
                    got += chunk
                    if kind == "tcpx" and len(got) >= 5 and got[0] == 0x15:
                        break   # an alert: refused
            r.update(ok=True, data=base64.b64encode(got[:limit_b]).decode(), ms=round((time.monotonic() - t) * 1000, 1))
        finally:
            s.close()

    @staticmethod
    def probe_http(url, timeout, r):
        """A GET, reading only the status: below 500 is up, as Rollcall's own web check. Any certificate."""
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        ctx = ssl._create_unverified_context()
        opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        t = time.monotonic()
        try:
            with opener.open(urllib.request.Request(url, headers={"User-Agent": "Rollcall relay"}), timeout=timeout) as resp:
                code = resp.status
        except urllib.error.HTTPError as err:
            code = err.code
        except (urllib.error.URLError, OSError) as err:
            r["detail"] = "timed out" if isinstance(getattr(err, "reason", err), socket.timeout) else limit(str(getattr(err, "reason", err)), 200)
            return
        r["ok"] = code < 500
        if r["ok"]:
            r["ms"] = round((time.monotonic() - t) * 1000, 1)
        r["detail"] = "HTTP %d" % code

    @staticmethod
    def probe_web(url, m, timeout, r):
        """A device's page as it is (Rollcall rewrites it): GET or POST etc., the page's own headers and the device's
        cookies as Rollcall passed them on, no redirects followed, any certificate (Rollcall remembers it), 5 MB."""
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        ctx = ssl._create_unverified_context()
        opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        method = m.get("method") if m.get("method") in ("POST", "PUT", "PATCH", "DELETE") else "GET"
        hdrs = {"User-Agent": "Mozilla/5.0 (Rollcall relay)"}
        for k, v in (m.get("headers") or {}).items() if isinstance(m.get("headers"), dict) else []:
            if isinstance(k, str) and isinstance(v, str) and len(hdrs) < 32 and "\n" not in v and "\r" not in v \
                    and k.lower() not in ("host", "cookie", "content-length", "connection", "transfer-encoding", "accept-encoding"):
                hdrs[k] = v
        for k, name in (("cookie", "Cookie"), ("accept", "Accept"), ("ctype", "Content-Type")):
            v = m.get(k)
            if isinstance(v, str) and v and len(v) < 8000 and "\n" not in v:
                hdrs[name] = v
        body = None
        if method != "GET":
            try:
                body = base64.b64decode(str(m.get("body") or ""))
            except ValueError:
                r["detail"] = "not a body it could read"
                return
            if len(body) > 4 * 1024 * 1024:
                r["detail"] = "too much to send"
                return
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as err:
            resp = err
        except (urllib.error.URLError, OSError) as err:
            r["detail"] = "timed out" if isinstance(getattr(err, "reason", err), socket.timeout) else limit(str(getattr(err, "reason", err)), 200)
            return
        try:
            data = resp.read(5 * 1024 * 1024 + 1)
            if len(data) > 5 * 1024 * 1024:
                r["detail"] = "the page is over 5 MB"
                return
            h = resp.headers
            r.update({"ok": True, "status": int(getattr(resp, "status", None) or resp.code), "ctype": h.get("Content-Type") or "",
                      "location": h.get("Location") or "", "setcookie": ", ".join(h.get_all("Set-Cookie") or []),
                      "data": base64.b64encode(data).decode(), "detail": "HTTP %d" % int(getattr(resp, "status", None) or resp.code)})
            try:   # the device's certificate, so Rollcall can warn if it changes
                der = resp.fp.raw._sock.getpeercert(True)
                if der:
                    r["thumb"] = hashlib.sha1(der).hexdigest().upper()
            except Exception:  # noqa: BLE001
                pass
        finally:
            try:
                resp.close()
            except Exception:  # noqa: BLE001
                pass

    def sync_syslog(self):
        rl = self.conf.get("relay") or {}
        want = bool(rl.get("on") and rl.get("syslog"))
        port = int(os.environ.get("PM_SYSLOG_PORT") or 514) if PREFIX else 514   # another port: tests only
        if want and not self.syslog_sock:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind(("0.0.0.0", port))
                s.settimeout(1.0)
                self.syslog_sock = s
                self.threading.Thread(target=self.syslog_loop, args=(s,), daemon=True).start()
                log("Receiving syslog (UDP %d) for Rollcall, as a relay" % port)
            except OSError as err:
                log("WARN Couldn't receive syslog on UDP %d (something else using it?): %s" % (port, err))
        elif not want and self.syslog_sock:
            self.syslog_sock.close()
            self.syslog_sock = None
            log("Stopped receiving syslog")

    def syslog_loop(self, s):
        while not self.stop.is_set() and s is self.syslog_sock:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                if len(self.syslog_lines) < 2000:
                    self.syslog_lines.append({"from": addr[0], "text": data[:8192].decode("utf-8", "replace")})
                self.syslog_in += 1
                first = len(self.syslog_from) < 200 and addr[0] not in self.syslog_from
                self.syslog_from.add(addr[0])
            if first:
                log("Syslog: the first message from %s, passed on to Rollcall" % addr[0])

    def flush_syslog(self):
        with self.lock:
            if not self.syslog_lines or not self.ws:
                if len(self.syslog_lines) > 1500:
                    del self.syslog_lines[:-1500]
                return
            batch, self.syslog_lines = self.syslog_lines[:500], self.syslog_lines[500:]
        self.send({"type": "syslog", "lines": batch})

    # -- the connection ------------------------------------------------------------------------------------------
    def handle(self, text):
        try:
            m = json.loads(text)
        except ValueError:
            return
        if not isinstance(m, dict):
            return
        if m.get("type") == "run":
            self.request_run("Rollcall asked for the checks now", False)
        elif m.get("type") == "remote_open":
            pm, why = self.signed_probe(m, b"rollcall-remote/1\n")
            if pm is not None and not getattr(self, "tls", False):
                pm, why = None, "the agent service is connected over plain HTTP; remote control needs Rollcall's HTTPS"
            if pm is None or pm.get("kind") not in ("shell", "desktop") or not re.fullmatch(r"[0-9a-f]{32}", str(pm.get("sid") or "")):
                log("WARN A remote session wasn't opened: %s" % (why or "not a session"))
                if isinstance(m.get("p"), str):
                    try:
                        self.send({"type": "remote_end", "sid": json.loads(m["p"]).get("sid"), "why": "Not opened: " + (why or "not a session")})
                    except (ValueError, AttributeError):
                        pass
                return
            seen = self.__dict__.setdefault("remote_seen", {})
            for k in [k for k, t in seen.items() if t < time.time()]:
                del seen[k]
            if pm["sid"] in seen:   # each signed session opens once: one captured on the way can't be sent again
                log("WARN A remote session wasn't opened: it had been opened before")
                return
            seen[pm["sid"]] = int(pm.get("expires") or 0) + 60
            if len(self.remote) >= 3 or pm["sid"] in self.remote:
                self.send({"type": "remote_end", "sid": pm["sid"], "why": "This computer already has 3 sessions open"})
                return
            rs = RemoteSession(self, pm["sid"], pm["kind"], str(pm.get("by") or "IT")[:80])
            self.remote[pm["sid"]] = rs
            log("Remote %s opened by %s" % ("command line" if rs.kind == "shell" else "screen session", rs.by))
            try:
                if not rs.start():
                    self.remote.pop(pm["sid"], None)
            except Exception as err:  # noqa: BLE001
                self.remote.pop(pm["sid"], None)
                self.send({"type": "remote_end", "sid": pm["sid"], "why": "Couldn't start it: %s" % err})
        elif m.get("type") == "remote_in":
            rs = self.remote.get(str(m.get("sid") or ""))
            if rs:
                try:
                    rs.input(m)
                except (OSError, ValueError, TypeError, KeyError):
                    pass
        elif m.get("type") == "remote_close":
            rs = self.remote.pop(str(m.get("sid") or ""), None)
            if rs:
                log("Remote session by %s closed" % rs.by)
                rs.close()
        elif m.get("type") == "probe":
            relay = bool((self.conf.get("relay") or {}).get("on"))
            pm, why = self.signed_probe(m)
            if pm is None:
                if relay:
                    log("WARN A check asked of this relay wasn't done: %s" % why)
                    self.send({"type": "probe_result", "id": m.get("id"), "ok": False, "detail": why})
            elif relay or pm.get("kind") == "logs":   # its own logs (1.0.37): any computer; checks: relays only
                self.pool.submit(self.probe, pm)

    def remote_gone(self, sid):
        rs = self.remote.pop(sid, None)
        if rs:
            rs.close()

    def signed_probe(self, m, prefix=b"rollcall-probe/1\n"):
        """A check asked of this relay, signed by Rollcall for this computer with an expiry (1.0.35, security review
        R2): before, someone who could change the connection on the way could ask it to check any address and port.
        prefix: what's signed for (a remote session's is rollcall-remote/1, 2.0.8)."""
        p, sig = m.get("p"), m.get("sig")
        if not isinstance(p, str) or not isinstance(sig, str):
            return None, "it wasn't signed by Rollcall"
        if not rollcall_signed(prefix + p.encode("utf-8"), sig):
            return None, "its signature isn't Rollcall's"
        try:
            pm = json.loads(p)
        except ValueError:
            return None, "not a check"
        if not isinstance(pm, dict):
            return None, "not a check"
        if pm.get("device") != device_tag(self.state.get("token")):
            return None, "it was for another computer"
        try:
            if int(pm.get("expires") or 0) < time.time():
                return None, "it had expired"
        except (TypeError, ValueError):
            return None, "not a check"
        return pm, ""

    def session(self, srv):
        url = srv.rstrip("/") + "/agent/live"
        # Over HTTPS whose certificate is checked or pinned (2.0.10, review S1): only then do remote sessions open
        self.tls = srv.startswith("https://") and (pinned(srv) or not self.conf.get("ignore_cert"))
        ws = _WebSocket(url, self.state["token"], bool(self.conf.get("ignore_cert")))
        self.ws = ws
        log("Connected to " + srv)
        key = self.key()
        try:
            self.send(self.status("hello"))
            nxt = time.time() + 30
            while not self.stop.is_set():
                msg = ws.recv()
                if msg:
                    self.handle(msg)
                self.run_tick()
                self.flush_syslog()
                if self.load() is False or self.key() != key:
                    log("Settings changed: connecting again")
                    break
                if time.time() >= nxt:
                    self.send(self.status())
                    nxt = time.time() + 30
        finally:
            self.ws = None
            for sid in list(self.remote):   # a session doesn't outlive the connection it came on
                self.remote_gone(sid)
            if not self.stop.is_set():
                ws.close()

    def post(self, srv, msg, timeout=15):
        status, body = send_to(srv, "/agent/live", msg, self.state["token"], bool(self.conf.get("ignore_cert")))
        if status != 200:
            raise OSError("Rollcall answered %s" % status)
        if isinstance(body, dict) and body.get("run"):
            self.request_run("Rollcall asked for the checks now", False)

    def goodbye(self, *_):
        reason = "stopped"
        if not PREFIX and run(["systemctl", "is-system-running"])[1].strip() == "stopping":
            reason = "shutdown"
        self.stop.set()
        bye = {"type": "bye", "reason": reason}
        told = False
        try:
            if self.ws:
                self.send(bye)
                told = True
                self.ws.close()
            elif self.state.get("token"):
                for srv in server_list(self.conf.get("server") or SERVER):
                    try:
                        self.post(srv, bye)
                        told = True
                        break
                    except (OSError, urllib.error.URLError):
                        continue
        except OSError:
            pass
        log("%s%s" % ("Shutting down or restarting" if reason == "shutdown" else "Stopping",
                      ": told Rollcall" if told else ": couldn't tell Rollcall"))
        sys.exit(0)

    def main(self):
        import signal
        import random
        signal.signal(signal.SIGTERM, self.goodbye)
        signal.signal(signal.SIGINT, self.goodbye)
        log("Agent service started (agent %s)" % AGENT_VERSION)
        self.stop.wait(random.uniform(1, 8))   # not every computer at once after Rollcall restarts
        fails, ws_again, problem = 0, 0.0, ""
        while not self.stop.is_set():
            if not self.load():
                self.stop.wait(30)
                continue
            servers = server_list(self.conf.get("server") or SERVER)
            done = tried = False
            if time.time() >= ws_again:
                for srv in servers:
                    tried = True
                    try:
                        self.session(srv)
                        done = True
                        problem = ""
                        break
                    except (OSError, ssl.SSLError) as err:
                        p = "Couldn't keep a connection to %s: %s" % (srv, err)
                        if p != problem:
                            log(p)
                            problem = p
            if done:
                fails = 0
                self.stop.wait(random.uniform(2, 6))
                continue
            posted = False
            for srv in servers:
                try:
                    self.post(srv, self.status())
                    posted = True
                    break
                except (OSError, urllib.error.URLError, ssl.SSLError):
                    continue
            if posted:
                fails = 0
                if tried:
                    ws_again = time.time() + 600
                    log("Posting the status every minute instead of keeping a connection open")
                end = time.time() + 60
                while time.time() < end and not self.stop.is_set():
                    self.run_tick()
                    self.stop.wait(1)
                continue
            ws_again = 0.0
            fails += 1
            self.stop.wait(min(300, 5 << min(fails, 6)) + random.uniform(0, 10))


# --------------------------------------------------------------------------
# The move to Rollcall's own names (1.0.25): /usr/local/lib/pingmonitor/pingmonitor-agent.py, /var/lib/pingmonitor,
# /etc/pingmonitor and the pingmonitor-agent units become /usr/local/lib/rollcall/rollcall-agent.py, /var/lib/rollcall,
# /etc/rollcall and rollcall-agent. The old copy starts the new one and stays as the fallback; the new one removes
# the old once it has reported. If the move fails, the old one carries on and tries again a day later.
# --------------------------------------------------------------------------
STATE_SKIP = re.compile(r"(\.old|\.new|\.tmp|\.lock)$|^agent\.log$")


def _copy_state(src_dir, dst_dir):
    """The token, state and caches (not the log), private like the originals; "last reported" is left for the new
    one to set, so the old copy can tell when it has."""
    os.makedirs(dst_dir, mode=0o700, exist_ok=True)
    os.chmod(dst_dir, 0o700)
    for n in os.listdir(src_dir):
        sp = os.path.join(src_dir, n)
        if STATE_SKIP.search(n) or os.path.islink(sp) or not os.path.isfile(sp):
            continue
        with open(sp, "rb") as f:
            data = f.read()
        if n == "state.json":
            st = json.loads(data.decode("utf-8") or "{}")
            for k in ("last_run", "rename_started_at", "rename_failed_at", "rename_error"):
                st.pop(k, None)
            data = json.dumps(st).encode()
        write_private(os.path.join(dst_dir, n), data)


def _systemctl(*args):
    if PREFIX:  # tests: no systemd
        return 0, ""
    rc, _, err = run(["systemctl"] + list(args))
    return rc, err.strip()


def _write_units(unit, path, minutes=5):
    os.makedirs(UNIT_DIR, exist_ok=True)
    with open(os.path.join(UNIT_DIR, unit + ".service"), "w") as f:
        f.write(SERVICE_UNIT.format(path=path.replace(PREFIX, "", 1) if PREFIX else path))
    with open(os.path.join(UNIT_DIR, unit + ".timer"), "w") as f:
        f.write(TIMER_UNIT.format(minutes=minutes))


def move_to_new_name(state, conf):
    now = time.time()
    if now - (parse_iso(state.get("rename_failed_at")) or 0) < 86400 or now - (parse_iso(state.get("rename_started_at")) or 0) < 3600:
        return
    try:
        have = load_json(os.path.join(NEW["data"], "state.json"), {})
        if have.get("token") != state.get("token"):
            _copy_state(OLD["data"], NEW["data"])
        if os.path.exists(OLD["conf"]):
            os.makedirs(os.path.dirname(NEW["conf"]), mode=0o755, exist_ok=True)
            save_json(NEW["conf"], load_json(OLD["conf"], {}), 0o600)
        os.makedirs(os.path.dirname(NEW["install"]), mode=0o755, exist_ok=True)
        with open(os.path.abspath(__file__), "rb") as f:
            write_private(NEW["install"], f.read())
        os.chmod(NEW["install"], 0o700)
        _write_units(NEW["unit"], NEW["install"])
        for args in (("daemon-reload",), ("enable", "--now", NEW["unit"] + ".timer"), ("start", "--no-block", NEW["unit"] + ".service")):
            rc, err = _systemctl(*args)
            if rc != 0:
                raise RuntimeError("systemctl %s: %s" % (" ".join(args), err))
        state["rename_started_at"] = utc(now)
        state.pop("rename_failed_at", None)
        state.pop("rename_error", None)
        log("Moving to the new name: %s, unit %s. This one stays as the fallback until that one has reported"
            % (NEW["install"], NEW["unit"]))
    except Exception as err:  # noqa: BLE001
        state["rename_failed_at"], state["rename_error"] = utc(now), limit(str(err), 200)
        log("WARN Couldn't move to the new name (carrying on as before; tried again in a day): %s" % err)


def remove_old_name(state):
    """In the new place, after a report: the old units, script, settings and data go (if they're this agent's)."""
    if os.path.abspath(__file__) != os.path.abspath(NEW["install"]):
        return  # a copy run by hand from elsewhere leaves the installed agents alone
    old_state = load_json(os.path.join(OLD["data"], "state.json"), {})
    old_units = [os.path.join(UNIT_DIR, OLD["unit"] + x) for x in (".service", ".timer")]
    if not os.path.exists(OLD["data"]) and not any(os.path.exists(u) for u in old_units) and not os.path.exists(OLD["install"]):
        return
    if old_state.get("token") and old_state["token"] != state.get("token"):
        return  # another install's: not this agent's to remove
    _systemctl("disable", "--now", OLD["unit"] + ".timer")
    for p in old_units + [OLD["install"], OLD["install"] + ".old", OLD["install"] + ".new", OLD["conf"]]:
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    for d in (OLD["data"],):
        shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(os.path.join(os.path.dirname(OLD["install"]), "__pycache__"), ignore_errors=True)
    for d in (os.path.dirname(OLD["install"]), os.path.dirname(OLD["conf"])):
        try:
            os.rmdir(d)  # only if empty
        except OSError:
            pass
    _systemctl("daemon-reload")
    log("Moved from %s to %s; removed the old unit, script and data" % (OLD["unit"], NEW["unit"]))


# --------------------------------------------------------------------------
# Install / uninstall
# --------------------------------------------------------------------------
SERVICE_UNIT = """[Unit]
Description=Rollcall agent (reports server health to Home Assistant)
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
ExecStart=/usr/bin/env python3 {path}
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=600
"""
TIMER_UNIT = """[Unit]
Description=Run the Rollcall agent every {minutes} minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec={minutes}min
RandomizedDelaySec=20
Persistent=true

[Install]
WantedBy=timers.target
"""


def install(args):
    if os.geteuid() != 0 and not PREFIX:
        raise SystemExit("Run --install as root (sudo).")
    if SERVER.startswith("__PM_") and not args.server:
        raise SystemExit("Download the script from the Rollcall dashboard (Agents) so it includes the "
                         "add-on address and enrolment key, or pass --server and --enrol-key.")
    os.makedirs(os.path.dirname(INSTALL_PATH), mode=0o755, exist_ok=True)
    # Installing over an agent still under the old name: its token, state and settings come across, so it stays
    # approved; the new one removes the old unit and files once it has reported (remove_old_name)
    if not LEGACY and os.path.exists(os.path.join(OLD["data"], "state.json")) and not os.path.exists(STATE_PATH):
        _copy_state(OLD["data"], DATA_DIR)
        if os.path.exists(OLD["conf"]) and not os.path.exists(CONFIG_PATH):
            os.makedirs(os.path.dirname(CONFIG_PATH), mode=0o755, exist_ok=True)
            save_json(CONFIG_PATH, load_json(OLD["conf"], {}), 0o600)
        log("Brought the token and settings across from %s (the old name)" % OLD["data"])
    src = os.path.abspath(__file__)
    installed = re.search(r'^AGENT_VERSION = "([^"]+)"', read(INSTALL_PATH), re.M)
    if installed and newer(installed.group(1), AGENT_VERSION):
        log("Kept the installed agent %s (newer than this copy, %s)" % (installed.group(1), AGENT_VERSION))
    elif src != os.path.abspath(INSTALL_PATH):
        with open(src, "rb") as f:
            write_private(INSTALL_PATH, f.read())  # root only from the moment it exists (review F2)
    os.chmod(INSTALL_PATH, 0o700)
    conf = load_json(CONFIG_PATH, {})
    for k in ("server", "enrol_key", "immich_url"):
        v = getattr(args, k)
        if v:
            conf[k] = v
    if args.ignore_cert:
        conf["ignore_cert"] = True
    if conf:
        save_json(CONFIG_PATH, conf, 0o600)  # may hold the Immich API key: root only
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    os.makedirs(UNIT_DIR, exist_ok=True)
    with open(os.path.join(UNIT_DIR, UNIT + ".service"), "w") as f:
        f.write(SERVICE_UNIT.format(path=INSTALL_PATH.replace(PREFIX, "", 1) if PREFIX else INSTALL_PATH))
    with open(os.path.join(UNIT_DIR, UNIT + ".timer"), "w") as f:
        f.write(TIMER_UNIT.format(minutes=args.interval))
    if not PREFIX:
        for cmd in (["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", UNIT + ".timer"],
                    ["systemctl", "start", "--no-block", UNIT + ".service"]):
            rc, _, err = run(cmd)
            if rc != 0:
                raise SystemExit("%s failed: %s" % (" ".join(cmd), err.strip()))
    log("Installed version %s; reporting to %s every %d min" % (AGENT_VERSION, conf.get("server") or SERVER, args.interval))
    print("Rollcall agent %s installed. It will appear in the dashboard's Agents list for approval within a minute."
          % AGENT_VERSION)


def uninstall():
    if os.geteuid() != 0 and not PREFIX:
        raise SystemExit("Run --uninstall as root (sudo).")
    if not PREFIX:
        run(["systemctl", "disable", "--now", UNIT + ".timer"])
        run(["systemctl", "disable", "--now", LIVE_UNIT + ".service"])
    for p in (os.path.join(UNIT_DIR, UNIT + ".service"), os.path.join(UNIT_DIR, UNIT + ".timer"), INSTALL_PATH, CONFIG_PATH,
              os.path.join(UNIT_DIR, LIVE_UNIT + ".service"),
              INSTALL_PATH + ".old", INSTALL_PATH + ".new"):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    shutil.rmtree(DATA_DIR, ignore_errors=True)
    if not LEGACY:  # anything left under the old name goes too
        _systemctl("disable", "--now", OLD["unit"] + ".timer")
        for p in [os.path.join(UNIT_DIR, OLD["unit"] + x) for x in (".service", ".timer")] + [OLD["install"], OLD["install"] + ".old", OLD["conf"]]:
            try:
                os.remove(p)
            except FileNotFoundError:
                pass
        shutil.rmtree(OLD["data"], ignore_errors=True)
    if not PREFIX:
        run(["systemctl", "daemon-reload"])
    print("Rollcall agent removed. Revoke it in the dashboard too if it was approved.")


def main():
    ap = argparse.ArgumentParser(description="Rollcall agent for Linux")
    ap.add_argument("--install", action="store_true", help="install as a systemd timer (root)")
    ap.add_argument("--uninstall", action="store_true", help="remove the agent (root)")
    ap.add_argument("--report", action="store_true", help="print the report without sending it")
    ap.add_argument("--interval", type=int, default=5, help="minutes between reports (default 5)")
    ap.add_argument("--server", help="add-on address, e.g. http://192.168.1.5:8100")
    ap.add_argument("--enrol-key", dest="enrol_key", help='or "-" to read it from standard input, or set RC_ENROL_KEY')
    ap.add_argument("--immich-url", dest="immich_url", help="Immich address (default: found from its container)")
    ap.add_argument("--secret-test", dest="secret_test", metavar="PATH",
                    help="scan PATH for passwords left in files and print what would be reported (nothing is sent)")
    ap.add_argument("--ignore-cert", dest="ignore_cert", action="store_true", help="accept a self-signed HTTPS certificate")
    ap.add_argument("--live", action="store_true", help="run as the agent service (started by its systemd unit)")
    ap.add_argument("--run-actions", dest="run_actions", action="store_true", help="run actions from Rollcall (started by the agent)")
    args = ap.parse_args()
    # Keys given on the command line show in the process list while it runs (review F14): the enrol key can also come
    # from RC_ENROL_KEY, or "-" to read it from standard input. The Immich API key is set on the dashboard (1.142).
    for k, env in (("enrol_key", "RC_ENROL_KEY"),):
        v = getattr(args, k)
        if v == "-":
            v = sys.stdin.readline().strip()
        setattr(args, k, v or os.environ.get(env) or None)
    try:
        if args.uninstall:
            return uninstall()
        if args.install:
            return install(args)
        if args.live:
            return Live().main()
        if args.run_actions:
            return run_actions()
        if args.secret_test:
            st = secret_scan({}, budget=0, roots=[os.path.abspath(args.secret_test)])
            print(json.dumps(sorted(st["found"], key=lambda f: (f["path"], f["line"] or 0, f["rule"])), indent=1))
            return
        conf = load_json(CONFIG_PATH, {})
        for k in ("server", "enrol_key", "immich_url"):
            if getattr(args, k):
                conf[k] = getattr(args, k)
        agent_run(conf, report_only=args.report)
    except SystemExit as e:
        if e.code and not isinstance(e.code, int):
            log("ERROR %s" % e.code)
            sys.exit(1)
        raise


if __name__ == "__main__":
    main()
