#!/bin/sh
# Rollcall agent for macOS: a shell script, so nothing needs installing (macOS has curl and openssl).
#
# Reports to the Rollcall add-on every 5 minutes (launchd): uptime, CPU, memory, load, disks, network interfaces
# with their traffic and errors, macOS updates waiting (checked once a day) and when one was last installed, the
# security basics (FileVault, the firewall, Gatekeeper and System Integrity Protection), the installed applications
# and Homebrew packages (once a day), and the compromise check's list. Read only: it never
# changes the Mac's settings. Works on macOS 10.15 and later (a 2015 iMac's Monterey included).
#
#   sudo sh rollcall-agent-macos.sh --install     copy to /usr/local/rollcall and run every 5 minutes
#   sudo sh rollcall-agent-macos.sh --uninstall   remove it again
#   sh rollcall-agent-macos.sh --report           print the report instead of sending it
#   sudo sh rollcall-agent-macos.sh               send one report now
#
# Where the agent service is turned on in Rollcall (1.1.0), it also runs a second launchd job, com.rollcall.agent.live,
# that keeps posting a small status (uptime, CPU, memory) every 30 seconds: Rollcall then knows within a minute or two
# when the Mac has gone, shows a shutdown as Restarting rather than down, and Check now runs the checks at once. It
# only ever accepts that one request from Rollcall.
#
# The first report asks to join; approve it in the Rollcall dashboard (Manage > Agents).
# Downloaded from the dashboard, the add-on's address and enrolment key are already filled in.

AGENT_VERSION="1.3.1"
SERVER="__PM_SERVER__"
ENROL_KEY="__PM_ENROL_KEY__"
IGNORE_CERT=0
# Rollcall's own HTTPS certificate authority, built in when the script is downloaded with HTTPS on. Only this is
# trusted; a certificate in a reply never replaces it.
TLS_CA='__PM_TLS_CA__'
TLS_CA_ID=''   # which authorities those are, as Rollcall named them: sent back in reports
TLS_PORT=''    # Rollcall's HTTPS port, built in with the authorities: a new install's first report uses it, so it
               # joins when plain HTTP is off (issue 30)
# Rollcall's public key, the one the other agents check updates with. Checked with macOS's openssl (LibreSSL): an
# update, or word that Rollcall's HTTPS is off or has moved, is taken only when Rollcall signed it.
RC_KEY='__PM_RC_KEY__'
umask 077   # everything this agent writes (its token, the report it sends) is root's only

R="${RC_ROOT:-}"   # tests only: a folder standing in for / (the system's files under it)
DIR="${RC_DIR:-/usr/local/rollcall}"   # /usr/local isn't protected by SIP, and survives macOS updates
STATE="$DIR/token"
PEM="$DIR/rollcall.pem"; TLSPORT="$DIR/tls_port"
UPDCHECK="$DIR/update_check"     # the daily update check's answer (softwareupdate -l takes a while)
PB="${RC_PB:-/usr/libexec/PlistBuddy}"
LOG="${RC_LOG:-/var/log/rollcall-agent.log}"
[ -L "$LOG" ] && rm -f "$LOG"
RUN="${RC_RUN:-/var/run}"
LOCK="$RUN/rollcall.lock"
PLIST="${RC_PLIST:-/Library/LaunchDaemons/com.rollcall.agent.plist}"
LIVE_PLIST="${RC_LIVE_PLIST:-/Library/LaunchDaemons/com.rollcall.agent.live.plist}"
TMPD=$(mktemp -d "${TMPDIR:-/tmp}/rollcall.XXXXXX" 2>/dev/null) || { TMPD="${TMPDIR:-/tmp}/rollcall.$$"; rm -rf "$TMPD"; mkdir -m 700 "$TMPD" || exit 1; }
find "${TMPDIR:-/tmp}" -maxdepth 1 -type d -name 'rollcall.??????' -user "$(id -u)" -mmin +60 ! -path "$TMPD" -exec rm -rf {} \; 2>/dev/null
TMP="$TMPD/r"
ERRORS=""
PATH="$PATH:/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec"

why() {   # why the last request failed: Rollcall's own reason, or what curl said
    m=$(sed -n 's/.*"error": *"\([^"]*\)".*/\1/p' "$TMP.reply" 2>/dev/null | head -1)
    [ -n "$m" ] || m=$(tr '\n' ' ' < "$TMP.err" 2>/dev/null | head -c 200)
    [ -n "$m" ] && printf ': %s' "$m"
}
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; [ -t 1 ] && echo "$*"
    [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 262144 ] && tail -c 131072 "$LOG" | sed 1d > "$LOG.new" && mv "$LOG.new" "$LOG"
    return 0
}
err() { ERRORS="$ERRORS${ERRORS:+,}$(js "$1")"; }
have() { command -v "$1" >/dev/null 2>&1; }
js() { printf '%s' "$1" | js_in "${2:-240}"; }
js_in() {   # stdin as a JSON string, its first N bytes
    head -c "$1" | tr '\011' ' ' | tr -d '\000-\010\013-\037' |
        sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'BEGIN{ORS=""} {if (NR>1) print "\\n"; print}' |
        { printf '"'; cat; printf '"'; }
}
join() { awk 'BEGIN{ORS=""} NR>1{print ","} {print}'; }
jl() { js "$@"; echo; }
num() { case "$1" in ''|*[!0-9.-]*) echo null ;; *) echo "$1" ;; esac; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sc() { sysctl -n "$1" 2>/dev/null; }


# --- the Mac itself ------------------------------------------------------------------------------------------
# Addresses from ifconfig: IPv4, and IPv6 (1.2.0; owner, 25 Dec) other than link-local, loopback and the temporary
# privacy addresses macOS makes a new one of each day
addrs() {
    awk '($1=="inet" && $2!~/^127\./ && $2!~/^169\.254\./) || ($1=="inet6" && $2!~/^fe80/ && $2!="::1" && $0!~/temporary|deprecated|detached/) {sub(/%.*/, "", $2); print $2}'
}
os_version() { sw_vers -productVersion 2>/dev/null; }

system_info() {
    HOSTNAME=$(scutil --get LocalHostName 2>/dev/null || hostname -s 2>/dev/null || hostname)
    fq=$(hostname 2>/dev/null)
    pv=$(os_version); build=$(sw_vers -buildVersion 2>/dev/null)
    os="macOS $pv${build:+ ($build)}"
    model=$(sc hw.model)
    serial=$(ioreg -c IOPlatformExpertDevice -d 2 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/ {print $4; exit}')
    case "$(sc kern.hv_vmm_present)" in 1) virt=true ;; *) virt=false ;; esac
    boot=$(sc kern.boottime | sed -n 's/^{ *sec = \([0-9]*\).*/\1/p')   # "{ sec = 1764000000, usec = 123 } ..."
    now=$(date +%s); up=$(( now - ${boot:-$now} ))
    bootiso=$(date -u -r "${boot:-$now}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || utc)
    mt=$(( $(sc hw.memsize || echo 0) / 1048576 ))
    # Free memory as macOS counts what can be given out at once: free, inactive and speculative pages
    fr=$(vm_stat 2>/dev/null | awk '/page size of/ {ps=$8} /Pages free/ {f=$3} /Pages inactive/ {i=$3} /Pages speculative/ {s=$3}
        END {gsub(/\./,"",f); gsub(/\./,"",i); gsub(/\./,"",s); if (ps=="") ps=4096; printf "%d", (f+i+s)*ps/1048576}')
    set -- $(sc vm.loadavg | tr -d '{}')
    load="[$(num "$1"),$(num "$2"),$(num "$3")]"
    cores=$(sc hw.ncpu)
    # CPU use over a second: top's second sample ("CPU usage: 3.3% user, 5.0% sys, 91.6% idle")
    cpu=$(top -l 2 -n 0 -s 1 2>/dev/null | awk '/CPU usage/ {for (i=1;i<=NF;i++) if ($i ~ /idle/) idle=$(i-1)} END {gsub(/%/,"",idle); if (idle!="") printf "%.1f", 100-idle; else print "null"}')
    ips=$(ifconfig -a 2>/dev/null | addrs)
    ipj=$(for i in $ips; do jl "$i"; done | head -16 | join)
    printf '"hostname":%s,"fqdn":%s,"os":%s,"os_build":%s,"os_id":"macos","os_version_id":%s,"hw_model":%s,"hw_vendor":"Apple","virtual":%s,' \
        "$(js "$HOSTNAME" 60)" "$(js "$fq" 120)" "$(js "$os" 120)" "$(js "$build" 60)" "$(js "$pv" 30)" "$(js "$model" 80)" "$virt"
    [ -n "$serial" ] && printf '"serial":%s,' "$(js "$serial" 60)"
    printf '"boot_time":"%s","uptime_s":%s,"mem_total_mb":%s,"mem_free_mb":%s,"load":%s,"cpu_cores":%s,"cpu_pct":%s,"ips":[%s],' \
        "$bootiso" "$(num "$up")" "$(num "$mt")" "$(num "$fr")" "$load" "$(num "$cores")" "$cpu" "$ipj"
    printf '"domain":"","part_of_domain":false,"workstation":true,'
}

# --- disks: the startup disk (its Data volume, where files are kept) and other local disks under /Volumes ----
# (macOS's /bin/sh is bash 3.2: no case inside $( ), and no escaped quotes inside nested $( ) - both break there)
gb() { awk -v k="$1" 'BEGIN { printf "%.3f", k / 1048576 }'; }
has_ca() { case "$TLS_CA" in *"BEGIN CERTIFICATE"*) echo true ;; *) [ -s "$PEM" ] && echo true || echo false ;; esac; }
disks() {
    df -kPl 2>/dev/null | awk 'NR>1 && $2>0 {m=$6; for (i=7;i<=NF;i++) m=m" "$i; print $2 "|" $4 "|" $1 "|" m}' | while IFS='|' read -r size free dev mnt; do
        case "$mnt" in
            /System/Volumes/Data) name="Macintosh HD" ;;
            /) [ -d "$R/System/Volumes/Data" ] && continue; name="Macintosh HD" ;;   # before Catalina: / holds the files
            /Volumes/*) name=${mnt#/Volumes/} ;;
            *) continue ;;   # the system's own volumes (Preboot, VM, Update...) share the startup disk's space
        esac
        printf '{"name":%s,"label":%s,"size_gb":%s,"free_gb":%s}\n' "$(js "$name" 80)" "$(js "$dev" 80)" \
            "$(gb "$size")" "$(gb "$free")"
    done | head -20 | join
}

nics() {
    netstat -ibn 2>/dev/null | awk '$3 ~ /^<Link#/ {n=$1; if (NF>=11) print n, $5, $6, 0, $7, $8, $9, $10; else print n, $4, $5, 0, $6, $7, $8, $9}' > "$TMP.ns"
    for n in $(ifconfig -l 2>/dev/null); do
        case "$n" in lo*|gif*|stf*|awdl*|llw*|utun*|anpi*|ap*|bridge*|XHC*|pktap*|ipsec*) continue ;; esac
        i=$(ifconfig "$n" 2>/dev/null) || continue
        st=down
        echo "$i" | head -1 | grep -q '<UP' || st=disabled
        if [ "$st" != disabled ]; then
            s=$(echo "$i" | sed -n 's/^[[:space:]]*status: //p' | head -1)
            case "$s" in active|"") st=up ;; esac
            [ "$s" = inactive ] && st=down
        fi
        speed=$(echo "$i" | awk '/media:/ { if (match($0, /\([0-9]+G?base/)) { s = substr($0, RSTART + 1, RLENGTH - 5); g = (s ~ /G$/); sub(/G$/, "", s); print (g ? s * 1000 : s + 0); exit } }')
        [ "$st" = up ] || speed=0
        mac=$(echo "$i" | awk '$1=="ether"{print $2; exit}')
        desc=$(networksetup -listallhardwareports 2>/dev/null | awk -v d="$n" '/^Hardware Port:/ {sub(/^Hardware Port: /, ""); p=$0} $0=="Device: " d {print p; exit}')
        ipj=$(echo "$i" | addrs | while read -r a; do jl "$a"; done | head -16 | join)
        set -- $(awk -v n="$n" '$1==n{print $2, $3, $4, $5, $6, $7, $8; exit}' "$TMP.ns")
        virt=true; case "$n" in en*) virt=false ;; esac
        printf '{"name":%s,"desc":%s,"status":"%s","speed_mbps":%s,"mac":%s,"virtual":%s,"media":"","ips":[%s]' \
            "$(js "$n" 40)" "$(js "$desc" 120)" "$st" "${speed:-0}" "$(js "$mac" 40)" "$virt" "$ipj"
        [ $# -ge 7 ] && printf ',"rx_errors":%s,"rx_drops":%s,"rx_bytes":%s,"tx_errors":%s,"tx_bytes":%s' "$(num "$2")" "$(num "$3")" "$(num "$4")" "$(num "$6")" "$(num "$7")"
        printf '}\n'
    done | head -40 | join
}

# --- macOS updates: what's waiting (once a day, or when the version changes) and when one was last installed --
updates() {
    now=$(date +%s); last=$(head -1 "$UPDCHECK" 2>/dev/null | cut -d' ' -f1)
    every=86400; grep -q ' unknown' "$UPDCHECK" 2>/dev/null && every=3600
    cur=$(os_version)
    [ "$(sed -n 2p "$UPDCHECK" 2>/dev/null)" = "installed $cur" ] || last=""
    if [ -z "$last" ] || [ $((now - ${last:-0})) -gt "$every" ]; then
        out=$(softwareupdate -l 2>&1)
        if echo "$out" | grep -qi 'No new software available'; then a="0 0 0"
        elif echo "$out" | grep -q '^\* Label:'; then
            # "* Label: ...", then "Title: ..., Recommended: YES, Action: restart,"
            a="$(echo "$out" | grep -c '^\* Label:') $(echo "$out" | grep -ci 'Recommended: YES') $(echo "$out" | grep -ci 'Action: restart')"
        else a="unknown"; log "softwareupdate said something this agent can't read: $(echo "$out" | tail -1 | head -c 160)"; fi
        mkdir -p "$DIR"; printf '%s %s\ninstalled %s\n' "$now" "$a" "$cur" > "$UPDCHECK"
    fi
    set -- $(head -1 "$UPDCHECK")
    if [ "$2" = unknown ]; then printf '"updates_pending":null,"security_updates":null,"pending_reboot":false,'
    else printf '"updates_pending":%s,"security_updates":%s,"pending_reboot":false,' "$(num "$2")" "$(num "$3")"; fi
    # The last update macOS's own updater installed, from the install history
    lp=$(plutil -convert json -o - "$R/Library/Receipts/InstallHistory.plist" 2>/dev/null | tr '{' '\n' \
        | grep '"processName" *: *"\(softwareupdated\|Software Update\)"' | sed -n 's/.*"date" *: *"\([^"]*\)".*/\1/p' | sort | tail -1)
    [ -n "$lp" ] && printf '"last_patch":%s,' "$(js "$lp" 30)"
    return 0   # (1.1.0, owner 25 Dec) with no update in the history, the line above failed the whole check on 10.15
}

# --- security basics: each true (on), false (off) or null (couldn't tell) ------------------------------------
onoff() { case "$1" in *[Oo]n.*|*enabled*|*"State = 1"*|*"State = 2"*) echo true ;; *[Oo]ff.*|*disabled*|*"State = 0"*) echo false ;; *) echo null ;; esac; }
macsec() {
    fv=$(onoff "$(fdesetup status 2>/dev/null | head -1)")
    fw=$(onoff "$("$R/usr/libexec/ApplicationFirewall/socketfilterfw" --getglobalstate 2>/dev/null)")
    gk=$(onoff "$(spctl --status 2>/dev/null)")
    sip=$(onoff "$(csrutil status 2>/dev/null)")
    printf '{"filevault":%s,"firewall":%s,"gatekeeper":%s,"sip":%s}' "$fv" "$fw" "$gk" "$sip"
}

# --- installed applications (1.2.0; owner 25 Dec): system_profiler once a day (it's slow), or when /Applications
# changes or Rollcall asks; Homebrew's formulae and casks too, with the newer versions Homebrew already knows of
# (its own cache: nothing is downloaded). Read with macOS's JavaScript (osascript), which every Mac has.
APPS_JS='function rcApps(sp, brew, scan) {
  var out = [], d = (JSON.parse(sp || "{}").SPApplicationsDataType) || [], seen = {};
  // Bundles read straight from the Applications folders, for any system_profiler missed (it relies on Spotlight)
  d.forEach(function (a) { seen[String(a.path || "")] = 1; });
  String(scan || "").split("\n").forEach(function (l) {
    var f = l.split("\t");
    if (f.length < 4 || seen[f[0]]) return;
    d.push({path: f[0], _name: f[1] || f[0].replace(/^.*\//, "").replace(/\.app$/, ""), version: f[2],
            obtained_from: /^com\.apple\./.test(f[3]) ? "apple" : ""});
  });
  var ARCH = {arch_arm_i64: "arm64", arch_ios: "arm64", arch_i64: "x64"};
  d.forEach(function (a) {
    var p = String(a.path || "");
    var sb = (a.signed_by || [])[0] || "", pub = "";
    var cryptex = /\/Cryptexes\/App\/System\/Applications\/[^\/]+\.app$/.test(p);   // Safari, macOS 13 on
    if (!p || p.indexOf(".app/") > 0 || (!cryptex && (/^\/(System|usr)\//.test(p) || /^\/Library\/Apple\//.test(p)))) return;
    // Apple apps: only those in Applications, not its helpers all over /Library
    if ((a.obtained_from === "apple" || sb === "Software Signing") && !cryptex && !/^\/Applications\//.test(p)) return;
    var m = /^(?:Developer ID Application|Apple Development|Mac Developer|Apple Distribution): (.*?)(?: \([A-Z0-9]{10}\))?$/.exec(sb);
    if (m) pub = m[1];
    if (a.obtained_from === "apple" || sb === "Software Signing") pub = "Apple";
    else if (a.obtained_from === "mac_app_store" || /^Apple Mac OS Application Signing/.test(sb)) pub = pub || "Mac App Store";
    var user = (/^\/Users\/([^\/]+)\//.exec(p) || [])[1] || "";
    var e = {name: String(a._name || "").slice(0, 150), version: String(a.version || "").slice(0, 60), publisher: pub.slice(0, 100),
      installed: String(a.lastModified || "").slice(0, 10), size_mb: 0, arch: ARCH[a.arch_kind] || "", scope: user ? "user" : "machine",
      file: p.slice(0, 260)};
    if (user) e.user = user.slice(0, 60);
    if (e.name) out.push(e);
  });
  var b = brew ? JSON.parse(brew) : {};
  (b.formulae || []).forEach(function (f) {
    var v = ((f.installed || [])[0] || {}).version || "";
    var e = {name: String(f.name).slice(0, 150), version: String(v).slice(0, 60), publisher: "Homebrew", installed: "", size_mb: 0, arch: "", scope: "machine"};
    if (f.outdated && f.versions && f.versions.stable) e.available = String(f.versions.stable).slice(0, 60);
    out.push(e);
  });
  (b.casks || []).forEach(function (c) {
    var e = {name: String(c.token).slice(0, 150), version: String(c.installed || "").slice(0, 60), publisher: "Homebrew (cask)", installed: "", size_mb: 0, arch: "", scope: "machine"};
    if (c.outdated && c.version) e.available = String(c.version).slice(0, 60);
    out.push(e);
  });
  out.sort(function (x, y) { var a = x.name.toLowerCase(), c = y.name.toLowerCase(); return a < c ? -1 : a > c ? 1 : (x.version < y.version ? -1 : 1); });
  return JSON.stringify(out.slice(0, 5000));
}
function readf(p) { var s = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null); return s.isNil() ? "" : s.js; }
function run(argv) { return rcApps(readf(argv[0]), argv[1] ? readf(argv[1]) : "", argv[2] ? readf(argv[2]) : ""); }'
hash32() {   # hash32 FILE: 32 hex characters of its SHA-256 (cksum where there's no SHA-256 tool)
    h=$( { openssl dgst -sha256 || shasum -a 256 || sha256sum; } < "$1" 2>/dev/null | awk 'NR==1 && length($0) > 40 {print ($NF == "-" ? $1 : $NF)}' | cut -c1-32)
    [ -n "$h" ] || h=$(cksum < "$1" | awk '{printf "%032d", $1}')
    printf '%s' "$h"
}
brew_json() {   # Homebrew's installed formulae and casks, as its owner (Homebrew won't run as root)
    for b in /opt/homebrew/bin/brew /usr/local/bin/brew; do
        [ -x "$R$b" ] || continue
        o=$(stat -f %Su "$R$b" 2>/dev/null || stat -c %U "$R$b" 2>/dev/null)
        [ -n "$o" ] && [ "$o" != root ] || continue
        sudo -u "$o" -H env HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1 "$R$b" info --json=v2 --installed 2>/dev/null
        return
    done
}
apps_part() {   # ,"apps_hash":..,"apps":.. in the report
    now=$(date +%s); at=$(cat "$DIR/apps_at" 2>/dev/null)
    mt=$(stat -f %m "$R/Applications" 2>/dev/null || stat -c %Y "$R/Applications" 2>/dev/null)
    if [ ! -s "$DIR/apps.json" ] || [ $((now - ${at:-0})) -ge 86400 ] || [ "$mt" != "$(cat "$DIR/apps_mtime" 2>/dev/null)" ] || [ ! -s "$DIR/apps_sent" ]; then
        system_profiler SPApplicationsDataType -json > "$TMP.sp" 2>/dev/null
        brew_json > "$TMP.brew"
        printf '%s\n' "$APPS_JS" > "$TMP.js"
        for b in "$R"/Applications/*.app "$R"/Applications/*/*.app "$R"/Users/*/Applications/*.app; do
            [ -f "$b/Contents/Info.plist" ] || continue
            printf '%s\t%s\t%s\t%s\n' "${b#$R}" "$(pb "$b/Contents/Info.plist" CFBundleName)" \
                "$(pb "$b/Contents/Info.plist" CFBundleShortVersionString)" "$(pb "$b/Contents/Info.plist" CFBundleIdentifier)"
        done > "$TMP.scan"
        [ -s "$TMP.sp" ] || echo '{}' > "$TMP.sp"
        set -- "$TMP.sp" "$TMP.brew" "$TMP.scan"
        if osascript -l JavaScript "$TMP.js" "$@" > "$TMP.apps" 2>"$TMP.jserr" && [ -s "$TMP.apps" ]; then
            mkdir -p "$DIR"; cp "$TMP.apps" "$DIR/apps.json"; echo "$now" > "$DIR/apps_at"; echo "$mt" > "$DIR/apps_mtime"
        else
            err "installed applications: $(head -c 120 "$TMP.jserr" 2>/dev/null)"
        fi
    fi
    [ -s "$DIR/apps.json" ] || return 0
    h=$(hash32 "$DIR/apps.json")
    printf '"apps_hash":"%s",' "$h"
    [ "$h" = "$(cat "$DIR/apps_sent" 2>/dev/null)" ] || { printf '"apps":%s,' "$(cat "$DIR/apps.json")"; echo "$h" > "$TMP.appssent"; }
}
logs_reply() {
    [ -f "$TMP.logsent" ] && rm -f "$DIR/send_logs"
    grep -q '"send_logs": *true' "$TMP.reply" 2>/dev/null && echo 1 > "$DIR/send_logs"
    return 0
}
apps_reply() {
    [ -f "$TMP.appssent" ] && cp "$TMP.appssent" "$DIR/apps_sent"
    grep -q '"send_apps": *true' "$TMP.reply" 2>/dev/null && rm -f "$DIR/apps_sent"
    return 0
}

# --- compromise check (1.1.0; Rollcall 1.143, owner 25 Dec): the ways an intruder stays in, every 15 minutes -------
# Sent only when something changed; Rollcall compares it with this Mac's normal (its first list). Read only. SSH keys
# go as fingerprints, never the keys.
pb() { "$PB" -c "Print :$2" "$1" 2>/dev/null; }
plist_runs() {   # what a launchd plist runs: Program, else ProgramArguments joined
    p=$(pb "$1" Program)
    [ -n "$p" ] || p=$(pb "$1" ProgramArguments | sed '1d;$d' | sed 's/^ *//' | tr '\n' ' ' | sed 's/ *$//')
    printf '%s' "$p"
}
item() { printf '{"k":"%s","n":%s,"c":%s,"x":%s}\n' "$1" "$(js "$2" 200)" "$(js "$3" 300)" "$(js "$4" 120)"; }
launchd_items() {   # launchd_items KIND FOLDER FOR
    for f in "$2"/*.plist; do
        [ -f "$f" ] || continue
        l=$(pb "$f" Label); [ -n "$l" ] || l=$(basename "$f" .plist)
        case "$l" in com.rollcall.agent|com.rollcall.agent.live) continue ;; esac
        item "$1" "$l" "$(plist_runs "$f")" "$3"
    done
}
cron_items() {   # cron_items FILE USER ("" for a table that names the user first)
    grep -v '^[[:space:]]*#' "$1" 2>/dev/null | grep -v '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=' | while read -r a b c d e rest; do
        [ -n "$a" ] || continue
        case "$a" in @*) when=$a; rest="$b $c $d $e $rest" ;; *) when="$a $b $c $d $e" ;; esac
        who=$2
        if [ -z "$who" ]; then who=${rest%% *}; rest=${rest#* }; fi
        rest=$(printf '%s' "$rest" | sed 's/[[:space:]]*$//')
        [ -n "$rest" ] || continue
        item task "${1#$R} $when" "$rest" "$who"
    done
}
key_items() {   # key_items FILE USER: each key's fingerprint and comment
    [ -s "$1" ] || return 0
    ssh-keygen -lf "$1" 2>/dev/null | while read -r bits fp rest; do
        case "$fp" in SHA256:*|MD5:*) ;; *) continue ;; esac
        typ=$(printf '%s' "$rest" | sed -n 's/.*(\([A-Z0-9-]*\))$/\1/p'); cm=$(printf '%s' "$rest" | sed 's/ *([A-Z0-9-]*)$//')
        item sshkey "$2: ${cm:-$typ}" "$fp" "$typ"
    done
}
ioc_report() {
    {
        launchd_items service "$R/Library/LaunchDaemons" ""
        launchd_items launch "$R/Library/LaunchAgents" "everyone"
        for h in "$R"/Users/*; do
            [ -d "$h" ] || continue; u=$(basename "$h"); [ "$u" = Shared ] && continue
            launchd_items launch "$h/Library/LaunchAgents" "$u"
            key_items "$h/.ssh/authorized_keys" "$u"
        done
        key_items "$R/var/root/.ssh/authorized_keys" root
        [ -f "$R/etc/crontab" ] && cron_items "$R/etc/crontab" ""
        for t in "$R"/private/var/at/tabs/*; do [ -f "$t" ] && cron_items "$t" "$(basename "$t")"; done
        for k in LoginHook LogoutHook; do
            v=$(pb "$R/Library/Preferences/com.apple.loginwindow.plist" "$k")
            [ -n "$v" ] && item login "$k" "$v" "loginwindow"
        done
        for f in "$R/etc/sudoers" "$R"/etc/sudoers.d/*; do
            [ -f "$f" ] || continue
            grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | grep -v '^[[:space:]]*\(Defaults\|@include\)' | while IFS= read -r l; do
                item sudo "$l" "" "${f#$R}"
            done
        done
        if [ -z "$R" ]; then
            profiles list -all 2>/dev/null | sed -n 's/^\([^ []*\)\[[0-9]*\] attribute: profileIdentifier: \(.*\)$/\1|\2/p' | while IFS='|' read -r lv id; do
                case "$lv" in _computerlevel) lv="the whole Mac" ;; *) lv="for $lv" ;; esac
                item profile "$id" "" "$lv"
            done
        fi
    } | head -3000 | join > "$TMP.items"
    printf '{"items":[%s],' "$(cat "$TMP.items")"
    if [ -z "$R" ]; then
        roots=$(dscl . -list /Users UniqueID 2>/dev/null | awk '$2 == 0 && $1 != "root" {print $1}' | while read -r u; do jl "$u"; done | head -20 | join)
        hid=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership://' | tr ' ' '\n' | while read -r u; do
            [ -n "$u" ] && [ "$u" != root ] || continue
            id=$(dscl . -read "/Users/$u" UniqueID 2>/dev/null | awk '{print $2}')
            hd=$(dscl . -read "/Users/$u" IsHidden 2>/dev/null | awk '{print $2}')
            { [ "$hd" = 1 ] || { [ -n "$id" ] && [ "$id" -lt 500 ] 2>/dev/null; }; } && jl "$u"
        done | head -20 | join)
    fi
    printf '"root_users":[%s],"hidden_admins":[%s],"unix":{' "$roots" "$hid"
    st=$(macsec)   # {"filevault":..,"firewall":..,"gatekeeper":..,"sip":..}
    u=""
    for k in firewall:fw gatekeeper:gatekeeper sip:sip; do
        v=$(printf '%s' "$st" | sed -n "s/.*\"${k%%:*}\":\([a-z]*\).*/\1/p")
        [ "$v" = true ] || [ "$v" = false ] && u="$u${u:+,}\"${k#*:}\":$v"
    done
    if [ -z "$R" ]; then
        launchctl list com.openssh.sshd >/dev/null 2>&1 && v=true || v=false; u="$u${u:+,}\"ssh\":$v"
        launchctl list com.apple.screensharing >/dev/null 2>&1 && v=true || v=false; u="$u${u:+,}\"screenshare\":$v"
    fi
    printf '%s}}' "$u"
}
ioc_part() {   # ,"ioc_hash":..,"ioc":.. in the report, when Rollcall has the check on and it's time
    [ -f "$DIR/ioc_on" ] || return 0
    now=$(date +%s); at=$(cat "$DIR/ioc_at" 2>/dev/null); sent=$(cat "$DIR/ioc_sent" 2>/dev/null)
    [ -n "$sent" ] && [ $((now - ${at:-0})) -lt 840 ] && return 0
    ioc_report > "$TMP.ioc" 2>/dev/null || { err "compromise check failed"; return 0; }
    h=$(hash32 "$TMP.ioc")
    echo "$now" > "$TMP.iocat"
    printf '"ioc_hash":"%s",' "$h"
    [ "$h" = "$sent" ] || { printf '"ioc":%s,' "$(cat "$TMP.ioc")"; echo "$h" > "$TMP.iocsent"; }
}
ioc_reply() {   # after a report Rollcall took
    [ -f "$TMP.iocat" ] && cp "$TMP.iocat" "$DIR/ioc_at"
    [ -f "$TMP.iocsent" ] && cp "$TMP.iocsent" "$DIR/ioc_sent"
    on=$(sed -n 's/.*"compromise": *{ *"on": *\([a-z]*\).*/\1/p' "$TMP.reply" 2>/dev/null | head -1)
    [ "$on" = true ] && echo 1 > "$DIR/ioc_on"
    [ "$on" = false ] && rm -f "$DIR/ioc_on" "$DIR/ioc_sent"
    grep -q '"send_ioc": *true' "$TMP.reply" 2>/dev/null && rm -f "$DIR/ioc_sent" "$DIR/ioc_at"
    return 0
}

# --- actions Rollcall asks for (1.3.0, owner 29 Dec: "can shutdown and restart options be added to the MAC side?"):
# restart and shut down, as the other agents do them. Each is checked as the Linux agent checks one: Rollcall's
# signature (its own key, built in) over the action bound to this Mac (the start of its token's SHA-256), not expired,
# never taken twice. Kept in $ACTS, root only: id, action, mode, warn, expires, state, when, detail (tab separated).
ACTS="$DIR/actions"; ACTS_SEEN="$DIR/actions_seen"
act_bad() {   # act_bad ID ACTION MODE WARN EXPIRES SIG: why it can't be taken, or nothing
    case "$2" in restart|shutdown) ;; *) echo "not something this agent does"; return ;; esac
    case "$3" in idle|warn) ;; *) echo "not a way it can be done"; return ;; esac
    case " 0 5 10 15 30 60 " in *" $4 "*) ;; *) echo "not a warning time"; return ;; esac
    [ "$5" -gt "$(date +%s)" ] 2>/dev/null || { echo "it had expired"; return; }
    sig_ok || { echo "this Mac's openssl can't check Rollcall's signature"; return; }
    dev=$(printf '%s' "$token" | shasum -a 256 2>/dev/null | cut -c1-16)
    printf 'rollcall-action/1\nid=%s\ndevice=%s\naction=%s\nmode=%s\nwarn=%s\nexpires=%s\n' "$1" "$dev" "$2" "$3" "$4" "$5" > "$TMP.atext"
    signed "$TMP.atext" "$6" || echo "its signature isn't Rollcall's for this Mac"
}
act_row() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$ACTS"; }
act_set() {   # act_set ID STATE DETAIL
    awk -F'\t' -v id="$1" -v st="$2" -v dt="$3" 'BEGIN{OFS="\t"} $1==id {$6=st; $8=dt} {print}' "$ACTS" > "$TMP.a2" && cat "$TMP.a2" > "$ACTS"
}
actions_reply() {   # after a report Rollcall took: new actions checked and kept, withdrawn ones dropped
    grep -q '"actions' "$TMP.reply" 2>/dev/null || return 0
    osascript -l JavaScript -e 'function run(a){var r=JSON.parse(a[0]),o=[],w=function(x){return String(x==null?"":x).replace(/[^A-Za-z0-9_+\/=-]/g,"").slice(0,700);};
(r.actions_cancel||[]).slice(0,20).forEach(function(c){o.push("C "+w(c));});
(r.actions||[]).slice(0,5).forEach(function(x){o.push(["A",w(x.id),w(x.action),w(x.mode),parseInt(x.warn,10)||0,parseInt(x.expires,10)||0,w(x.sig)].join(" "));});
return o.join("\n");}' "$(cat "$TMP.reply")" > "$TMP.acts" 2>/dev/null || return 0
    touch "$ACTS" "$ACTS_SEEN"; chmod 600 "$ACTS" "$ACTS_SEEN"; now=$(date +%s)
    awk -v n="$now" '$2 > n' "$ACTS_SEEN" > "$TMP.seen" && cat "$TMP.seen" > "$ACTS_SEEN"   # forgotten once expired
    while read -r k id act mode warn exp sig; do
        case "$id" in ????????????????) ;; *) continue ;; esac
        case "$id" in *[!0-9a-f]*) continue ;; esac
        if [ "$k" = C ]; then
            awk -F'\t' -v id="$id" '$1==id && $6=="waiting" {f=1} END{exit !f}' "$ACTS" && { act_set "$id" failed "Withdrawn in Rollcall"; log "Rollcall withdrew an action: $id"; }
            continue
        fi
        [ "$k" = A ] || continue
        awk -F'\t' -v id="$id" '$1==id {f=1} END{exit !f}' "$ACTS" && continue
        grep -q "^$id " "$ACTS_SEEN" && continue
        why=$(act_bad "$id" "$act" "$mode" "$warn" "$exp" "$sig")
        if [ -n "$why" ]; then
            log "WARN An action from Rollcall wasn't accepted: $why"; act_row "$id" "$act" "$mode" "$warn" "$exp" failed "$now" "Not accepted: $why"
            continue
        fi
        echo "$id $exp" >> "$ACTS_SEEN"
        verb=$([ "$act" = shutdown ] && echo "shut down" || echo restart)
        if [ "$mode" = warn ] && [ "$warn" -gt 0 ]; then
            at=$((now + warn * 60))
            rc_tell "IT will $verb this Mac in $warn minute$([ "$warn" = 1 ] || echo s). Please save your work."
            act_row "$id" "$act" "$mode" "$warn" "$exp" waiting "$at" "Will $verb at $(date -r "$at" +%H:%M) (warned whoever is signed in)"
        else
            act_row "$id" "$act" "$mode" "$warn" "$exp" waiting "$now" "$([ "$mode" = idle ] && echo "Waiting until nobody is signed in" || echo "Starting")"
        fi
        log "Rollcall asked for: $act ($mode, warning $warn min)"
    done <<EOF
$(cat "$TMP.acts")
EOF
    tail -n 20 "$ACTS" > "$TMP.a2" && cat "$TMP.a2" > "$ACTS"
    return 0   # anything due now: the service sees it (act_soon), sends a report and does it within seconds
}
act_users() { who 2>/dev/null | awk '{print $1}' | sort -u | head -5 | tr '\n' ' ' | sed 's/ $//'; }
act_soon() {   # anything waiting that's due (or out of time) now
    [ -s "$ACTS" ] || return 1
    u=$(act_users)
    awk -F'\t' -v n="$(date +%s)" -v u="$u" '$6=="waiting" && ($5<=n || ($3=="warn" && $7<=n) || ($3=="idle" && u=="")) {f=1} END{exit !f}' "$ACTS"
}
actions_due() {   # before a report: what's due is marked done (so Rollcall hears it) and left to do once it's sent
    [ -s "$ACTS" ] || return 0
    now=$(date +%s); u=$(act_users); rm -f "$DIR/act_cmd"
    awk -F'\t' '$6=="waiting"' "$ACTS" > "$TMP.aw"
    while IFS="$(printf '\t')" read -r id act mode warn exp st at dt; do
        if [ "$exp" -le "$now" ]; then act_set "$id" failed "Not done in time"; continue; fi
        if [ "$mode" = idle ] && [ -n "$u" ]; then act_set "$id" waiting "Waiting until nobody is signed in (now: $u)"; continue; fi
        [ "$mode" = warn ] && [ "$at" -gt "$now" ] && continue
        [ -f "$DIR/act_cmd" ] && continue   # one at a time
        if [ "$act" = shutdown ]; then echo h > "$DIR/act_cmd"; act_set "$id" done "Shutting down now"
        else echo r > "$DIR/act_cmd"; act_set "$id" done "Restarting now"; fi
        log "Action from Rollcall: $act, now"
    done < "$TMP.aw"
}
actions_part() {   # ,"actions_done":[..] in the report: how far each got
    [ -s "$ACTS" ] || return 0
    printf '"actions_done":['; sep=""
    awk -F'\t' '{print $1"\t"$6"\t"$8}' "$ACTS" | while IFS="$(printf '\t')" read -r id st dt; do
        printf '%s{"id":"%s","state":"%s","detail":%s}' "${sep:-}" "$id" "$st" "$(js "$dt" 300)"; sep=,
    done
    printf '],'
}
act_go() {   # after the report: restart or shut down, if that's what's due
    [ -f "$DIR/act_cmd" ] || return 0
    f=$(cat "$DIR/act_cmd"); rm -f "$DIR/act_cmd"
    case "$f" in h) log "Shutting down, as Rollcall asked"; shutdown -h now ;; r) log "Restarting, as Rollcall asked"; shutdown -r now ;; esac
}

build_report() {
    started=$(date +%s)
    printf '{"agent_version":"%s","agent_kind":"sh","os_family":"linux","platform":"macos","ps_version":"sh (macOS)","collected":"%s","tls_capable":true,"tls_ca":%s,"tls_ca_id":"%s","sigcheck":%s,' \
        "$AGENT_VERSION" "$(utc)" "$(has_ca)" \
        "$TLS_CA_ID" "$(sig_ok && echo true || echo false)"
    system_info || err "system info failed"
    updates || err "update check failed"
    printf '"disks":[%s],' "$(disks)"
    printf '"services":{"watched":[],"stopped_auto":[]},"roles":["Mac"],"events":{"counts":{},"recent":[]},"sessions":[],'
    printf '"security":{"failed_logons":{"count":0,"top":[]},"items":[],"admins":[]},'
    n=$(nics) || err "network interfaces failed"
    c="\"macsec\":$(macsec)"
    [ -n "$n" ] && c="$c,\"nics\":{\"adapters\":[$n]}"
    printf '"checks":{%s},' "$c"
    ioc_part
    apps_part
    actions_part
    if [ -f "$DIR/send_logs" ]; then   # an admin asked for this agent's log (1.2.0): its newest 200 KB
        printf '"agent_logs":[{"name":"rollcall-agent.log","text":%s}],' "$(tail -c 200000 "$LOG" 2>/dev/null | js_in 200000)"
        : > "$TMP.logsent"
    fi
    printf '"errors":[%s],"run_ms":%s}' "$ERRORS" "$(( ($(date +%s) - started) * 1000 ))"
}

# --- talking to Rollcall (curl, which macOS has) --------------------------------------------------------
post() {
    url="$SRV$1"; rm -f "$TMP.reply"
    have curl || { echo 000; return; }
    set -- -sS -o "$TMP.reply" -w '%{http_code}' -m 30 -H 'Content-Type: application/json' --data-binary "@$2"
    [ "$IGNORE_CERT" = 1 ] && set -- "$@" -k
    [ -n "$CA" ] && set -- "$@" --cacert "$CA"
    code=$(curl "$@" "$url" 2>"$TMP.err"); echo "${code:-000}" | tail -c 4 | head -c 3; echo
}
# Rollcall's signature checked with openssl (1.0.2): RSA, SHA-256, PKCS#1 v1.5, as the other agents check it
sig_ok() { have openssl && case "$RC_KEY" in *"BEGIN PUBLIC KEY"*) return 0 ;; *) return 1 ;; esac; }
signed() {   # signed FILE BASE64-SIGNATURE: Rollcall signed FILE
    sig_ok || return 1
    printf '%s\n' "$RC_KEY" > "$TMP.pub"
    printf '%s' "$2" | openssl base64 -d -A > "$TMP.sigbin" 2>/dev/null || return 1
    openssl dgst -sha256 -verify "$TMP.pub" -signature "$TMP.sigbin" "$1" >/dev/null 2>&1
}
get() {   # get URL OUT: a plain GET without the token. Prints the HTTP code, 000 if no answer
    have curl || { echo 000; return; }
    code=$(curl -sS -o "$2" -w '%{http_code}' -m 30 "$1" 2>"$TMP.err"); echo "${code:-000}" | tail -c 4 | head -c 3; echo
}

tls_builtin() {
    case "$TLS_CA" in *"BEGIN CERTIFICATE"*) ;; *) return 1 ;; esac
    mkdir -p "$DIR"
    printf '%s\n' "$TLS_CA" > "$TMP.ca"
    cmp -s "$TMP.ca" "$PEM" || { cp "$TMP.ca" "$PEM"; chmod 600 "$PEM"; }
    # The built-in port, once per install (not again after Rollcall says, signed, that HTTPS is off or moved)
    case "$TLS_PORT" in ""|*[!0-9]*) ;; *) [ -f "$DIR/tls_seeded" ] || { echo "$TLS_PORT" > "$TLSPORT"; echo 1 > "$DIR/tls_seeded"; } ;; esac
}
# The reply only says which port Rollcall's HTTPS is on. A copy without Rollcall's authority built in stays on
# plain HTTP (1.0.1, security review F-04: before, it trusted the certificate its first reply sent, which someone on
# the way could swap); one it saved then is kept. Nothing in a reply turns HTTPS off: from 1.0.2, once it has reported
# over HTTPS it uses only that, and asks Rollcall for a signed answer if HTTPS stops answering (https_state).
tls_reply() {
    # (JSON from Rollcall has a space after each colon: before 1.0.2 this missed the port, so it never moved to HTTPS)
    port=$(sed -n 's/.*"tls": *{[^}]*"port": *\([0-9]*\).*/\1/p' "$TMP.reply" 2>/dev/null | head -1)
    case "$port" in ''|*[!0-9]*) return 0 ;; esac
    if [ ! -s "$PEM" ]; then
        [ -s "$DIR/tls_told" ] || { log "Rollcall's HTTPS is on, but this copy of the agent hasn't got its certificate built in: it stays on plain HTTP. Download the agent again from Rollcall (Agents) to move it to HTTPS"; echo 1 > "$DIR/tls_told"; }
        return 0
    fi
    [ "$(cat "$TLSPORT" 2>/dev/null)" = "$port" ] || echo "$port" > "$TLSPORT"
}

addresses() {   # the addresses to try: Rollcall's HTTPS first; plain HTTP after it only until HTTPS has worked (1.0.2)
    for SRV in $(echo "$SERVER" | tr ',;' '  '); do
        SRV=${SRV%/}
        case "$SRV" in http://*)
            if [ -s "$PEM" ] && [ -s "$TLSPORT" ]; then
                h=${SRV#http://}; h=${h%%/*}; case "$h" in \[*) h=${h%%]*}]; ;; *) h=${h%%:*} ;; esac
                echo "https://$h:$(cat "$TLSPORT")"
            fi
            [ -f "$DIR/tls_used" ] && continue   # (2.0.1, review R2) never plain HTTP once HTTPS has been used
            ;;
        esac
        echo "$SRV"
    done
}

deliver() {
    code=000
    for SRV in $(addresses); do
        CA=""; case "$SRV" in https://*:"$(cat "$TLSPORT" 2>/dev/null)") CA="$PEM" ;; esac
        { printf '{"sent_to":%s,' "$(js "$SRV" 200)"; tail -c +2 "$TMP.json"; } > "$TMP.send"
        code=$(post /agent/report "$TMP.send")
        [ "$code" = 000 ] && { log "WARN $SRV didn't answer: $(head -c 200 "$TMP.err" 2>/dev/null)"; continue; }
        break
    done
}

# HTTPS didn't answer and this agent doesn't fall back: ask Rollcall over plain HTTP, without the token, whether its
# HTTPS is off or on another port. Only an answer signed with Rollcall's key for the number made up here counts.
https_state() {
    nonce=$(LC_ALL=C tr -dc 'a-f0-9' < /dev/urandom | head -c 32)
    for s in $(echo "$SERVER" | tr ',;' '  '); do
        s=${s%/}; case "$s" in http://*) ;; *) continue ;; esac
        [ "$(get "$s/agent/tls-state?nonce=$nonce&fmt=lines" "$TMP.st")" = 200 ] || continue
        sig=$(sed -n '1s/^sig=//p' "$TMP.st"); sed 1d "$TMP.st" > "$TMP.stm"
        signed "$TMP.stm" "$sig" || { log "WARN $s answered whether HTTPS is on without Rollcall's signature; ignored"; continue; }
        grep -qx "nonce=$nonce" "$TMP.stm" || continue
        if grep -qx 'https=off' "$TMP.stm"; then
            log "Rollcall says, signed, that its HTTPS is off: reports go over plain HTTP"
            rm -f "$DIR/tls_used" "$TLSPORT"; return 0
        fi
        port=$(sed -n 's/^port=\([0-9]*\)$/\1/p' "$TMP.stm")
        if [ -n "$port" ] && [ "$port" != "$(cat "$TLSPORT" 2>/dev/null)" ]; then
            log "Rollcall says, signed, that its HTTPS is now on port $port"; echo "$port" > "$TLSPORT"; return 0
        fi
        return 1
    done
    return 1
}

# A newer agent when Rollcall offers one (1.0.2): only if Rollcall's key signed it
self_update() {
    want=$(sed -n 's/.*"agent_update": *{ *"version": *"\([0-9.]*\)".*/\1/p' "$TMP.reply" | head -1)
    [ -n "$want" ] && sig_ok || return 0
    printf '{"agent_token":"%s","server":%s,"ignore_cert":%s,"part":"script"}' "$token" "$(js "$SERVER" 400)" "$IGNORE_CERT" > "$TMP.ur"
    uc=$(post /agent/router-update "$TMP.ur")
    [ "$uc" = 200 ] && mv "$TMP.reply" "$TMP.new" || { log "WARN Couldn't fetch agent $want from $SRV (HTTP $uc$(why))"; return 0; }
    sed 's/"part":"script"/"part":"sig"/' "$TMP.ur" > "$TMP.us"
    uc=$(post /agent/router-update "$TMP.us")
    [ "$uc" = 200 ] || { log "WARN Couldn't fetch agent $want's signature from $SRV (HTTP $uc$(why))"; return 0; }
    if ! signed "$TMP.new" "$(tr -d '\n' < "$TMP.reply")"; then
        log "WARN Agent $want from Rollcall didn't have Rollcall's signature; not installed"; return 0
    fi
    head -1 "$TMP.new" | grep -q '^#!/bin/sh' && grep -qx "AGENT_VERSION=\"$want\"" "$TMP.new" || { log "WARN Agent $want isn't what was offered; not installed"; return 0; }
    cat "$TMP.new" > "$DIR/agent.sh.new" && chmod 700 "$DIR/agent.sh.new" && mv "$DIR/agent.sh.new" "$DIR/agent.sh" \
        && log "Updated to agent $want (signed by Rollcall); it runs from the next report"
}

send() {
    tls_builtin
    [ -s "$STATE" ] || { mkdir -p "$DIR"; LC_ALL=C tr -dc 'a-f0-9' < /dev/urandom | head -c 64 > "$STATE"; chmod 600 "$STATE"; }
    token=$(cat "$STATE")
    actions_due
    build_report > "$TMP.body"
    { printf '{"agent_token":"%s",' "$token"; tail -c +2 "$TMP.body"; } > "$TMP.json"
    deliver
    if [ "$code" = 000 ] && [ -f "$DIR/tls_used" ]; then
        if sig_ok; then
            https_state && deliver
        fi
        [ "$code" = 000 ] && log "WARN Rollcall's HTTPS didn't answer. This agent has used it, so it won't send its token over plain HTTP.$(sig_ok || echo " It can't check Rollcall's signature, so it can't be told HTTPS was turned off or moved: if it was, download the agent again from Rollcall (Agents).")"
    fi
    case "$code" in
        200) log "Report sent to $SRV"
             if [ -n "$CA" ] && [ ! -f "$DIR/tls_used" ]; then
                 echo 1 > "$DIR/tls_used"
                 log "Reported over Rollcall's HTTPS: from now on this agent uses only that (plain HTTP only if Rollcall says, signed, that HTTPS is off)"
             fi
             tls_reply
             ioc_reply
             apps_reply
             logs_reply
             service_reply
             actions_reply
             self_update ;;
        202) log "Waiting for approval in the Rollcall dashboard" ;;
        401) log "Not enrolled yet: asking to join"
             printf '{"enrol_key":%s,"hostname":%s,"fqdn":%s,"os":%s,"agent_version":"%s","agent_kind":"sh","os_family":"linux","platform":"macos","token":"%s","ips":%s}' \
                 "$(js "$ENROL_KEY")" "$(js "$HOSTNAME" 60)" "$(js "$HOSTNAME" 120)" \
                 "$(sed -n 's/.*"os":\("[^"]*"\).*/\1/p' "$TMP.json")" "$AGENT_VERSION" "$token" \
                 "$(sed -n 's/.*"ips":\(\[[^]]*\]\).*/\1/p' "$TMP.json")" > "$TMP.enrol"
             code=$(post /agent/enrol "$TMP.enrol")
             case "$code" in
                 403) log "The add-on rejected the enrolment key. Download a fresh copy of the script from the dashboard." ;;
                 410) log "This device was rejected or revoked in the dashboard. To ask again, run --uninstall then --install." ;;
                 *) log "Waiting for an admin to approve this device in the Rollcall dashboard (HTTP $code)" ;;
             esac ;;
        000) log "ERROR Couldn't reach Rollcall at $SERVER$(have curl || echo ' (curl is missing)')" ;;
        *) log "ERROR Report rejected (HTTP $code)" ;;
    esac
    act_go
    rm -f "$TMP".*
}

# --- the agent service (1.1.0): a launchd job kept running, posting its status to Rollcall ---------------------------
live_plist() {
    cat <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.rollcall.agent.live</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>$DIR/agent.sh</string><string>--live</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>ExitTimeOut</key><integer>10</integer>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
PL
}
service_reply() {   # after a report: install or remove the service as Rollcall says
    on=$(sed -n 's/.*"service": *{ *"on": *\([a-z]*\).*/\1/p' "$TMP.reply" 2>/dev/null | head -1)
    if [ "$on" = true ]; then
        live_plist > "$TMP.lp"
        if ! cmp -s "$TMP.lp" "$LIVE_PLIST"; then
            cat "$TMP.lp" > "$LIVE_PLIST" && chmod 644 "$LIVE_PLIST" && chown root:wheel "$LIVE_PLIST" 2>/dev/null
            launchctl unload "$LIVE_PLIST" 2>/dev/null; launchctl load -w "$LIVE_PLIST" 2>/dev/null; log "Agent service started"
        elif [ -z "$R" ] && ! launchctl list com.rollcall.agent.live >/dev/null 2>&1; then
            launchctl load -w "$LIVE_PLIST" 2>/dev/null && log "Agent service wasn't running: started it again"
        fi
    elif [ "$on" = false ] && [ -f "$LIVE_PLIST" ]; then
        live_stop; log "Agent service turned off in Rollcall: removed"
    fi
    return 0
}
live_stop() {
    echo 1 > "$DIR/live_stopping"
    launchctl unload -w "$LIVE_PLIST" 2>/dev/null; rm -f "$LIVE_PLIST" "$DIR/live_stopping"
}
live_status() {
    bt=$(sc kern.boottime | sed -n 's/^{ *sec = \([0-9]*\).*/\1/p'); now=$(date +%s)
    up=$(( now - ${bt:-$now} ))
    cpu=$(top -l 2 -n 0 -s 1 2>/dev/null | awk '/CPU usage/ {for (i=1;i<=NF;i++) if ($i ~ /idle/) idle=$(i-1)} END {gsub(/%/,"",idle); if (idle!="") printf "%.1f", 100-idle; else print "null"}')
    mt=$(sc hw.memsize)
    mem=$(vm_stat 2>/dev/null | awk -v t="${mt:-0}" '/page size of/ {ps=$8} /Pages free/ {f=$3} /Pages inactive/ {i=$3} /Pages speculative/ {s=$3}
        END {gsub(/\./,"",f); gsub(/\./,"",i); gsub(/\./,"",s); if (ps=="") ps=4096; if (t>0) printf "%.1f", 100-(f+i+s)*ps*100/t; else print "null"}')
    printf '{"type":"status","up_s":%s,"cpu":%s,"mem":%s,"service":"%s","agent":"%s"}' "$(num "$up")" "${cpu:-null}" "${mem:-null}" "$AGENT_VERSION" "$AGENT_VERSION"
}
live_send() {   # live_send FILE [SECONDS] [PATH]: post it to the first address that answers; the reply in $TMP.reply
    code=000; secs=${2:-20}; path=${3:-/agent/live}
    for SRV in $(addresses); do
        CA=""; case "$SRV" in https://*:"$(cat "$TLSPORT" 2>/dev/null)") CA="$PEM" ;; esac
        [ -n "$RC_TLS_ONLY" ] && ! live_tls && continue   # a remote session's posts: only over checked HTTPS (1.3.1)
        set -- -sS -o "$TMP.reply" -w '%{http_code}' -m "$secs" -H 'Content-Type: application/json' -H "Authorization: Bearer $token" --data-binary "@$1"
        [ "$IGNORE_CERT" = 1 ] && set -- "$@" -k
        [ -n "$CA" ] && set -- "$@" --cacert "$CA"
        code=$(curl "$@" "$SRV$path" 2>"$TMP.err" | tail -c 3)
        [ -n "$code" ] && [ "$code" != 000 ] && break
        code=000
    done
}
live_tls() {   # $SRV is HTTPS whose certificate is checked (Rollcall's own, pinned, or not ignored)
    case "$SRV" in https://*) [ -n "$CA" ] || [ "$IGNORE_CERT" != 1 ] ;; *) false ;; esac
}
live_bye() {
    reason=shutdown; [ -f "$DIR/live_stopping" ] && reason=stopped
    printf '{"type":"bye","reason":"%s"}' "$reason" > "$TMP.bye"; live_send "$TMP.bye" 5
    exit 0
}
# --- remote control (1.2.3, Rollcall 1.147) ----------------------------------------------------------------------
# An admin's command line (zsh, as root) or the screen with the mouse and keyboard. Rollcall's reply to the service's
# status names a session to open, signed by Rollcall for this Mac with an expiry; nothing is opened without that. The
# session then posts what it has and asks what's waiting, every half second, to /agent/remote. Whoever is signed in is
# told when it starts and ends (and every few minutes while it's on). The screen needs Screen Recording, and the mouse
# and keys Accessibility, allowed for the agent in System Settings, Privacy & Security; macOS asks the first time.
rc_b64() { openssl base64 -A; }
rc_user() { stat -f %Su /dev/console 2>/dev/null; }
rc_uid() { stat -f %u /dev/console 2>/dev/null; }
rc_tell() {   # a notification to whoever is at the screen
    u=$(rc_uid); [ -n "$u" ] && [ "$u" != 0 ] || return 0
    t=$(printf '%s' "$1" | sed 's/["\\]/ /g')
    launchctl asuser "$u" osascript -e "display notification \"$t\" with title \"Rollcall\" sound name \"Ping\"" </dev/null >/dev/null 2>&1
}
remote_spawn() {   # each session named in the reply: checked, then run in the background
    # Only when that reply came over checked HTTPS (1.3.1, review S1): on plain HTTP what's typed and shown could be
    # read, or a session taken over, by anyone on the way
    if ! live_tls; then log "WARN A remote session wasn't opened: the agent service is connected over plain HTTP; remote control needs Rollcall's HTTPS"; return 0; fi
    osascript -l JavaScript -e 'function run(a){var r=JSON.parse(a[0]),o=[];(r.remote||[]).forEach(function(m){o.push($.NSString.alloc.initWithUTF8String(String(m.p)).dataUsingEncoding($.NSUTF8StringEncoding).base64EncodedStringWithOptions(0).js+" "+String(m.sig).replace(/[^A-Za-z0-9+\/=]/g,""))});return o.join("\n")}' "$(cat "$TMP.reply")" 2>/dev/null > "$TMP.rlist"
    tag=$(printf '%s' "$token" | { openssl dgst -sha256 2>/dev/null || shasum -a 256; } | awk '{print ($NF == "-" ? $1 : $NF)}' | cut -c1-16)
    while read -r p64 sig; do
        [ -n "$p64" ] || continue
        printf 'rollcall-remote/1\n' > "$TMP.rs"; printf '%s' "$p64" | openssl base64 -d -A >> "$TMP.rs" 2>/dev/null
        if ! sig_ok || ! signed "$TMP.rs" "$sig"; then log "WARN A remote session wasn't opened: its signature isn't Rollcall's"; continue; fi
        f=$(osascript -l JavaScript -e 'function run(a){var p=JSON.parse(a[0]);return [p.sid,p.kind,p.device,p.expires,String(p.by||"IT").replace(/[^ -~]/g,"").replace(/\t/g," ").slice(0,80)].join("\t")}' "$(tail -c +19 "$TMP.rs")" 2>/dev/null)
        sid=$(printf '%s' "$f" | cut -f1); kind=$(printf '%s' "$f" | cut -f2); dev=$(printf '%s' "$f" | cut -f3); exp=$(printf '%s' "$f" | cut -f4); by=$(printf '%s' "$f" | cut -f5)
        case "$sid" in *[!0-9a-f]*|'') log "WARN A remote session wasn't opened: not a session"; continue ;; esac
        [ ${#sid} -eq 32 ] || continue
        case "$kind" in shell|desktop) ;; *) continue ;; esac
        [ "$dev" = "$tag" ] || { log "WARN A remote session wasn't opened: it was for another computer"; continue; }
        [ "${exp:-0}" -ge "$(date +%s)" ] 2>/dev/null || { log "WARN A remote session wasn't opened: it had expired"; continue; }
        mkdir -p "$DIR/remote" && chmod 700 "$DIR/remote"
        [ -e "$DIR/remote/$sid" ] && continue
        grep -qx "$sid" "$DIR/remote/seen" 2>/dev/null && { log "WARN A remote session wasn't opened: it had been opened before"; continue; }
        echo "$sid" >> "$DIR/remote/seen"; tail -200 "$DIR/remote/seen" > "$DIR/remote/seen.new" && mv "$DIR/remote/seen.new" "$DIR/remote/seen"
        [ "$(ls "$DIR/remote" | grep -c '^[0-9a-f]*$')" -lt 3 ] || continue
        : > "$DIR/remote/$sid"
        log "Remote $( [ "$kind" = shell ] && echo command line || echo screen session ) opened by $by"
        sh "$DIR/agent.sh" --remote "$sid" "$kind" "$by" </dev/null >/dev/null 2>&1 &
    done < "$TMP.rlist"
}
remote_keys='var K={8:51,9:48,13:36,16:56,17:59,18:58,20:57,27:53,32:49,33:116,34:121,35:119,36:115,37:123,38:126,39:124,40:125,46:117,91:55,92:55,186:41,187:24,188:43,189:27,190:47,191:44,192:50,219:33,220:42,221:30,222:39,112:122,113:120,114:99,115:118,116:96,117:97,118:98,119:100,120:101,121:109,122:103,123:111};
var A={a:0,s:1,d:2,f:3,h:4,g:5,z:6,x:7,c:8,v:9,b:11,q:12,w:13,e:14,r:15,y:16,t:17,o:31,u:32,i:34,p:35,l:37,j:38,k:40,n:45,m:46};
for(var ch in A){K[ch.toUpperCase().charCodeAt(0)]=A[ch];}
var D={0:29,1:18,2:19,3:20,4:21,5:23,6:22,7:26,8:28,9:25};for(var dd in D){K[48+Number(dd)]=D[dd];}'
# Posting the mouse and keys (1.2.7, owner 29 Dec on macOS 10.15: "NSGetSizeAndAlignment(): unsupported type encoding
# spec 'G'"): the script bridge there can't pass or return a point or rectangle, so nothing here does. The screen size
# comes as two numbers, and the event calls are bound by hand with the point as two doubles, which is how a point of two
# doubles is passed anyway (in two floating-point registers, on Intel and Apple silicon alike).
remote_post='ObjC.import("CoreGraphics");var RCB=false;try{
ObjC.bindFunction("CGEventCreateMouseEvent",["void *",["void *","int","double","double","int"]]);
ObjC.bindFunction("CGEventCreateKeyboardEvent",["void *",["void *","int","bool"]]);
ObjC.bindFunction("CGEventCreateScrollWheelEvent2",["void *",["void *","int","int","int","int","int"]]);
ObjC.bindFunction("CGEventPost",["void",["int","void *"]]);
ObjC.bindFunction("CFRelease",["void",["void *"]]);
ObjC.bindFunction("CGMainDisplayID",["int",[]]);
ObjC.bindFunction("CGDisplayPixelsWide",["long",["int"]]);
ObjC.bindFunction("CGDisplayPixelsHigh",["long",["int"]]);RCB=true;}catch(x){}
function rcSize(){var d=$.CGMainDisplayID();return [Number($.CGDisplayPixelsWide(d)),Number($.CGDisplayPixelsHigh(d))];}
function rcPost(ev){if(ev){$.CGEventPost(0,ev);$.CFRelease(ev);}}
function rcEvent(e,W,H){
 if(e.t==="m"){var t=5,b=0;if("b" in e){b=e.b===1?1:e.b===2?2:0;t=b===0?(e.d?1:2):b===1?(e.d?3:4):(e.d?25:26);}
  rcPost($.CGEventCreateMouseEvent(null,t,e.x*W,e.y*H,b));return true;}
 if(e.t==="w"){rcPost($.CGEventCreateScrollWheelEvent2(null,1,1,Math.round(e.dy)||0,0,0));return true;}
 if(e.t==="k"&&K[e.vk]!==undefined){rcPost($.CGEventCreateKeyboardEvent(null,K[e.vk],!!e.d));return true;}
 return false;}'
# The mouse and keyboard come from a small app of Rollcall's own (1.2.6, owner 29 Dec: "Maybe build this helper"): macOS
# only lets a program it trusts with Accessibility send them, and for the agent that would be /bin/sh (launchd runs it),
# which would let any shell script control the Mac. "Rollcall Remote" is made here by macOS's own osacompile, once (kept
# while its script is the same, so the permission sticks), started as the signed-in user, and asks for Accessibility
# itself, so that's the one entry to turn on in System Settings > Privacy & Security > Accessibility. It reads what to do
# from a folder only that user and root can open, and quits when the session ends or the agent stops looking after it.
# The agent never writes into that folder through a name the user could have pointed elsewhere: each file is made in
# the agent's own folder and moved in (a rename doesn't follow links), and what the app leaves is read only if it's a
# plain file.
RC_APP="$DIR/Rollcall Remote.app"
RC_APP_VER=3
rc_app_js() {
    printf '%s\n' 'ObjC.import("CoreGraphics");ObjC.import("AppKit");ObjC.import("ApplicationServices");ObjC.import("Foundation");'
    printf '%s\n' "$remote_keys" "$remote_post"
    cat <<'JS'
function rd(p){var s=$.NSString.stringWithContentsOfFileEncodingError(p,4,null);return s.isNil()?"":s.js;}
function wr(p,t){$(t).writeToFileAtomicallyEncodingError(p,true,4,null);}
function run(){
 var fm=$.NSFileManager.defaultManager,dir=$.NSBundle.mainBundle.bundlePath.stringByDeletingLastPathComponent.js+"/rcui/"+$.NSUserName().js;
 if(!fm.fileExistsAtPath(dir))return;
 var opt=$.NSDictionary.dictionaryWithObjectForKey($.NSNumber.numberWithBool(true),$("AXTrustedCheckOptionPrompt"));
 wr(dir+"/ax",$.AXIsProcessTrustedWithOptions(opt)?"yes":"no");
 var se=null,said=false,quiet=0;
 while(true){
  if(!fm.fileExistsAtPath(dir))break;
  var at=fm.attributesOfItemAtPathError(dir+"/alive",null);
  if(at.isNil()||(Date.now()-at.fileModificationDate.timeIntervalSince1970*1000)>15000)break;   // the agent stopped looking after it
  var names=fm.contentsOfDirectoryAtPathError(dir,null).js.map(function(x){return x.js;}).filter(function(x){return /^in\.\d+$/.test(x);});
  names.sort(function(a,b){return Number(a.slice(3))-Number(b.slice(3));});
  names.forEach(function(nm){
   var r;try{r=JSON.parse(rd(dir+"/"+nm));}catch(x){r={};}
   fm.removeItemAtPathError(dir+"/"+nm,null);
   if(!RCB){if(!said){said=true;wr(dir+"/err","this Mac can't send mouse or key events from a script");}return;}
   var sz=rcSize(),W=sz[0],H=sz[1];
   (r["in"]||[]).forEach(function(m){var e=m.ev||{};try{
    if(rcEvent(e,W,H)){}
    else if(e.t==="text"){se=se||Application("System Events");se.keystroke(String(e.s));}
   }catch(x){if(!said){said=true;wr(dir+"/err",String(x));}}});
  });
  if(++quiet%30===0)wr(dir+"/ax",$.AXIsProcessTrusted()?"yes":"no");   // turned on while connected: said again
  delay(0.03);
 }
}
JS
}
rc_app_make() {   # the app, made once (and again only when its script changes)
    [ -f "$RC_APP/Contents/Resources/rollcall-version" ] && [ "$(cat "$RC_APP/Contents/Resources/rollcall-version")" = "$RC_APP_VER" ] && return 0
    command -v osacompile >/dev/null 2>&1 || return 1
    rm -rf "${RC_APP:?}"; rc_app_js > "$TMP.app.js"
    osacompile -l JavaScript -o "$RC_APP" "$TMP.app.js" >/dev/null 2>&1 || { rm -f "$TMP.app.js"; return 1; }
    rm -f "$TMP.app.js"
    /usr/libexec/PlistBuddy -c "Add :LSUIElement bool true" -c "Set :CFBundleName Rollcall Remote" \
        -c "Add :CFBundleIdentifier string local.rollcall.remote" "$RC_APP/Contents/Info.plist" >/dev/null 2>&1
    printf '%s' "$RC_APP_VER" > "$RC_APP/Contents/Resources/rollcall-version"   # before signing: a file added after breaks the seal
    command -v codesign >/dev/null 2>&1 && codesign -f -s - "$RC_APP" >/dev/null 2>&1
    chown -R root:wheel "$RC_APP"; chmod -R go-w "$RC_APP"
    log "Made the Rollcall Remote app (for the mouse and keyboard in remote screen sessions)"
}
rc_file() {   # rc_file NAME: what the app left there, if it's a plain file (never through a link)
    [ -f "$rcd/$1" ] && [ ! -L "$rcd/$1" ] && head -c 300 "$rcd/$1"
}
rc_put() {   # rc_put NAME SOURCE: a file for the app, made in the agent's own folder, then moved in
    cp "$2" "$d/.rc.$$" && chmod 600 "$d/.rc.$$" && chown "$(rc_uid)" "$d/.rc.$$" && mv -f "$d/.rc.$$" "$rcd/$1"
}
rc_app_start() {   # rc_app_start UID: its folder, then the app, as that user; "" if it can't run
    name=$(stat -f %Su /dev/console 2>/dev/null)
    case "$name" in ""|*[!A-Za-z0-9._-]*) rcd=""; return ;; esac
    mkdir -p -m 755 "$DIR/rcui" && chown root:wheel "$DIR/rcui" && chmod 755 "$DIR/rcui"
    rcd="$DIR/rcui/$name"; rm -rf "${rcd:?}"; mkdir -m 700 "$rcd" || { rcd=""; return; }
    chown "$1" "$rcd"; : > "$TMP.alive"; rc_put alive "$TMP.alive"
    if ! rc_app_make; then log "WARN Remote screen: couldn't make the Rollcall Remote app ($(command -v osacompile >/dev/null 2>&1 && echo "osacompile failed" || echo "no osacompile")), so the mouse and keyboard go through osascript"; rm -rf "${rcd:?}"; rcd=""; return; fi
    if ! launchctl asuser "$1" open -g -j "$RC_APP" > "$TMP.open" 2>&1; then
        log "WARN Remote screen: couldn't start the Rollcall Remote app ($(head -c 200 "$TMP.open" | tr -d '\000-\037')), so the mouse and keyboard go through osascript"; rm -rf "${rcd:?}"; rcd=""; return
    fi
    i=0; while [ $i -lt 30 ] && [ -z "$(rc_file ax)" ]; do sleep 0.2; i=$((i + 1)); done
    if [ "$(rc_file ax)" != yes ]; then
        [ "$(wc -c < "$TMP.ro")" -gt 1 ] && printf ',' >> "$TMP.ro"
        printf '{"type":"remote_note","note":"The mouse and keyboard need Accessibility for Rollcall Remote: on the Mac, System Settings > Security & Privacy (or Privacy & Security) > Privacy > Accessibility, tick Rollcall Remote (unlock with the padlock first). It works straight away."}' >> "$TMP.ro"
        log "WARN Remote screen: Rollcall Remote isn't allowed Accessibility yet, so the mouse and keyboard won't work"
    fi
}
rc_level() {   # rc_level N: max width and JPEG quality, the same levels as the Windows agent (Sharp .. Fast)
    case "$1" in 0) echo "16384 80" ;; 1) echo "1920 70" ;; 2) echo "1600 60" ;; 3) echo "1280 50" ;; *) echo "1024 40" ;; esac
}
rc_ms() { perl -MTime::HiRes=time -e 'printf "%d", time * 1000' 2>/dev/null || echo $(( $(date +%s) * 1000 )); }
rc_quality() {   # tells the page the mode and level it's on
    [ "$(wc -c < "$TMP.ro")" -gt 1 ] && printf ',' >> "$TMP.ro"
    printf '{"type":"remote_quality","quality":"%s %s"}' "$qm" "$ql" >> "$TMP.ro"
}
rc_judge() {   # rc_judge MS: how long a picture took to reach Rollcall. Auto only: slow, down a level; 5 quick, up one
    [ "$qm" = -1 ] || return 0
    if [ "$1" -gt 1500 ] && [ "$ql" -lt 4 ]; then ql=$((ql + 1)); qeasy=0; rc_quality
    elif [ "$1" -lt 400 ]; then
        qeasy=$((qeasy + 1))
        if [ "$qeasy" -ge 5 ] && [ "$ql" -gt 0 ]; then ql=$((ql - 1)); qeasy=0; rc_quality; fi
    else qeasy=0
    fi
}
remote_session() {   # remote_session SID KIND BY
    sid=$1; kind=$2; by=$3; token=$(cat "$STATE"); d="$DIR/remote"; off=0; last=""; told=$(date +%s); fr=0; spid=""; done_=""; said_err=""; sent_pic=""
    # Only a screen session is told about (1.2.4, owner 29 Dec): a command line is in Rollcall's log and the Mac's list
    rcd=""
    trap 'kill $spid 2>/dev/null; [ -n "$rcd" ] && rm -rf "${rcd:?}"; rm -f "${d:?}/${sid:?}" "${d:?}/${sid:?}".*; [ "$kind" = desktop ] && rc_tell "$by (IT) has disconnected from the screen of this Mac."; exit 0' EXIT TERM INT HUP
    what=$( [ "$kind" = shell ] && echo "command line" || echo "screen, and can use the mouse and keyboard" )
    if [ "$kind" = shell ]; then
        mkfifo "$d/$sid.in" || exit 0
        ( cd /var/root 2>/dev/null; exec /bin/zsh -i < "$d/$sid.in" > "$d/$sid.out" 2>&1 ) & spid=$!
        exec 3> "$d/$sid.in"
        printf '[{"type":"remote_ready","note":"zsh, as root"}' > "$TMP.ro"
    else
        u=$(rc_uid)
        if [ -z "$u" ] || [ "$u" = 0 ]; then
            printf '{"sid":"%s","out":[{"type":"remote_end","why":"Nobody is signed in at the screen of this Mac"}]}' "$sid" > "$TMP.rq"
            live_send "$TMP.rq" 15 /agent/remote; exit 0
        fi
        printf '[{"type":"remote_ready","note":"%s screen (it needs Screen Recording and Accessibility allowed for the agent)"}' "$(rc_user | sed 's/["\\]//g')" > "$TMP.ro"
        rc_app_start "$u"; rcn=0; ax_said=""; alive_at=$(date +%s)
        # Picture quality, as the Windows agent (1.2.9, owner 29 Dec: "bring it inline with the other remote controls"):
        # Sharp (full size) .. Fast, or Auto, which times each picture's trip and steps down when the link struggles,
        # back up when it's easy
        qm=-1; ql=1; qeasy=0; rc_quality
    fi
    [ "$kind" = desktop ] && rc_tell "$by (IT) has connected to this Mac's $what through Rollcall."
    while :; do
        if [ "$kind" = shell ]; then
            n=$(wc -c < "$d/$sid.out" 2>/dev/null || echo 0); n=$((n + 0))
            if [ "$n" -gt "$off" ]; then
                [ "$(wc -c < "$TMP.ro")" -gt 1 ] && printf ',' >> "$TMP.ro"
                printf '{"type":"remote_out","text":' >> "$TMP.ro"
                tail -c +$((off + 1)) "$d/$sid.out" | head -c 262144 | js_in 262144 >> "$TMP.ro"; printf '}' >> "$TMP.ro"; off=$n
            fi
            if ! kill -0 "$spid" 2>/dev/null; then
                [ "$(wc -c < "$TMP.ro")" -gt 1 ] && printf ',' >> "$TMP.ro"
                printf '{"type":"remote_end","why":"The shell ended"}' >> "$TMP.ro"; done_=1
            fi
        elif [ $fr -le 0 ]; then
            fr=1
            if launchctl asuser "$(rc_uid)" screencapture -x -C -t png "$d/$sid.png" 2>/dev/null && [ -s "$d/$sid.png" ]; then
                wh=$(sips -g pixelWidth -g pixelHeight "$d/$sid.png" 2>/dev/null | awk '/pixelWidth/{w=$2} /pixelHeight/{h=$2} END{print w" "h}')
                set -- $(rc_level "$ql")   # max width, JPEG quality
                if [ "$1" -lt "${wh% *}" ] 2>/dev/null; then
                    sips -Z "$1" -s format jpeg -s formatOptions "$2" "$d/$sid.png" --out "$d/$sid.jpg" >/dev/null 2>&1
                else
                    sips -s format jpeg -s formatOptions "$2" "$d/$sid.png" --out "$d/$sid.jpg" >/dev/null 2>&1
                fi
                rm -f "$d/$sid.png"
                c="$(cksum < "$d/$sid.jpg") $ql"
                if [ -s "$d/$sid.jpg" ] && { [ "$c" != "$last" ] || [ -f "$d/$sid.full" ]; }; then
                    last=$c; rm -f "${d:?}/${sid:?}.full"; sent_pic=1
                    [ "$(wc -c < "$TMP.ro")" -gt 1 ] && printf ',' >> "$TMP.ro"
                    printf '{"type":"remote_frame","w":%s,"h":%s,"jpg":"' "${wh% *}" "${wh#* }" >> "$TMP.ro"
                    rc_b64 < "$d/$sid.jpg" >> "$TMP.ro"; printf '"}' >> "$TMP.ro"
                fi
            fi
        else
            fr=$((fr - 1))
        fi
        printf ']' >> "$TMP.ro"
        printf '{"sid":"%s","out":' "$sid" > "$TMP.rq"; cat "$TMP.ro" >> "$TMP.rq"; printf '}' >> "$TMP.rq"
        printf '[' > "$TMP.ro"
        t0=$(rc_ms)
        live_send "$TMP.rq" 20 /agent/remote
        if [ "$kind" = desktop ] && [ -n "$sent_pic" ]; then sent_pic=""; rc_judge $(( $(rc_ms) - t0 )); fi
        [ -n "$done_" ] && exit 0
        [ "$code" = 200 ] || { sleep 2; continue; }
        grep -q '"open": *false' "$TMP.reply" && exit 0
        if grep -q '"type": *"remote' "$TMP.reply"; then
            if [ "$kind" = shell ]; then
                osascript -l JavaScript -e 'function run(a){var r=JSON.parse(a[0]),o=[];(r["in"]||[]).forEach(function(m){if(m.type==="remote_close")o.push("X");else if(m.ctrl==="c")o.push("C");else if(typeof m.text==="string")o.push("T "+$.NSString.alloc.initWithUTF8String(m.text).dataUsingEncoding($.NSUTF8StringEncoding).base64EncodedStringWithOptions(0).js)});return o.join("\n")}' "$(cat "$TMP.reply")" 2>/dev/null > "$TMP.rin"
                while read -r op data; do
                    case "$op" in
                        X) exit 0 ;;
                        C) pkill -INT -P "$spid" 2>/dev/null ;;
                        T) printf '%s' "$data" | openssl base64 -d -A >&3 2>/dev/null ;;
                    esac
                done < "$TMP.rin"
            else
                grep -q '"remote_close"' "$TMP.reply" && exit 0
                grep -q '"t": *"full"' "$TMP.reply" && : > "$d/$sid.full"
                qv=$(grep -o '"t": *"q", *"v": *-\{0,1\}[0-9]' "$TMP.reply" | tail -n 1 | sed 's/.*: *//')
                if [ -n "$qv" ] && [ "$qv" -ge -1 ] && [ "$qv" -le 4 ]; then
                    qm=$qv; [ "$qm" -ge 0 ] && ql=$qm; qeasy=0; rc_quality
                fi
                if [ -n "$rcd" ] && [ -d "$rcd" ]; then   # through Rollcall Remote (1.2.6): a file for it to pick up
                    rcn=$((rcn + 1)); rc_put "in.$rcn" "$TMP.reply"
                    rc_file err > "$TMP.rerr"; rm -f "$rcd/err"
                    if [ -z "$ax_said" ] && [ "$(rc_file ax)" = yes ] && [ -n "$ax_was_no" ]; then
                        ax_said=1; [ "$(wc -c < "$TMP.ro")" -gt 1 ] && printf ',' >> "$TMP.ro"
                        printf '{"type":"remote_note","note":""}' >> "$TMP.ro"   # allowed now: the note goes
                    fi
                    [ "$(rc_file ax)" = yes ] || ax_was_no=1
                else
                # The mouse and keys, as the signed-in user: one script for all that came in this time
                    launchctl asuser "$(rc_uid)" osascript -l JavaScript -e "$remote_keys"'
'"$remote_post"'
function run(a){var r=JSON.parse(a[0]),se=null;if(!RCB)return "this Mac cannot send mouse or key events from a script";var sz=rcSize(),W=sz[0],H=sz[1];
(r["in"]||[]).forEach(function(m){var e=m.ev||{};try{
 if(rcEvent(e,W,H)){}
 else if(e.t==="text"){se=se||Application("System Events");se.keystroke(String(e.s));}
}catch(x){if(!r.err)r.err=String(x);}});return r.err||"";}' "$(cat "$TMP.reply")" > "$TMP.rerr" 2>&1
                fi
                if grep -q . "$TMP.rerr" 2>/dev/null && [ -z "$said_err" ]; then   # said once a session (1.2.5)
                    said_err=1; [ "$(wc -c < "$TMP.ro")" -gt 1 ] && printf ',' >> "$TMP.ro"
                    printf '{"type":"remote_note","note":"The mouse or keyboard didn'"'"'t work: ' >> "$TMP.ro"; head -c 200 "$TMP.rerr" | tr -d '\000-\037"\\' >> "$TMP.ro"; printf '"}' >> "$TMP.ro"
                fi
            fi
        fi
        if [ -n "$rcd" ] && [ $(( $(date +%s) - alive_at )) -ge 5 ]; then alive_at=$(date +%s); rc_put alive "$TMP.alive"; fi   # still looked after
        if [ "$kind" = desktop ] && [ $(( $(date +%s) - told )) -ge 300 ]; then
            told=$(date +%s); rc_tell "$by (IT) is still connected to this Mac's $( [ "$kind" = shell ] && echo command line || echo screen ) through Rollcall."
        fi
        sleep 0.5
    done
}

live() {
    [ -s "$STATE" ] || { log "Agent service: not enrolled yet"; sleep 60; exit 0; }
    token=$(cat "$STATE")
    trap live_bye TERM INT HUP
    started=$(cksum < "$DIR/agent.sh" 2>/dev/null); last_run=0; told=""
    log "Agent service $AGENT_VERSION started"
    while :; do
        live_status > "$TMP.st"
        live_send "$TMP.st"
        if [ "$code" = 200 ]; then
            [ -n "$told" ] && log "Agent service: connected to $SRV again"; told=""
            lg=""; grep -q '"logs": *true' "$TMP.reply" 2>/dev/null && { lg=1; echo 1 > "$DIR/send_logs"; }
            grep -q '"remote": *\[' "$TMP.reply" 2>/dev/null && remote_spawn   # a remote session to open (1.2.3)
            if { grep -q '"run": *true' "$TMP.reply" 2>/dev/null && [ $(( $(date +%s) - last_run )) -ge 60 ]; } || { [ -n "$lg" ] && [ $(( $(date +%s) - last_run )) -ge 15 ]; } \
                    || { [ $(( $(date +%s) - last_run )) -ge 20 ] && act_soon; }; then   # a restart or shut down due (1.3.0)
                last_run=$(date +%s); log "Agent service: Rollcall asked for the checks now"
                sh "$DIR/agent.sh" </dev/null >/dev/null 2>&1 &
            fi
        elif [ -z "$told" ]; then
            told=1; log "WARN Agent service: Rollcall didn't take its status (HTTP $code$(why))"
        fi
        # A new agent (it updated itself): exit, and launchd starts the new one
        [ "$(cksum < "$DIR/agent.sh" 2>/dev/null)" = "$started" ] || { log "Agent service: the agent was updated; starting again"; exit 0; }
        sleep "${RC_LIVE_SLEEP:-30}" & wait $!
    done
}

install() {
    [ "$(id -u)" = 0 ] || { echo "Run it with sudo: sudo sh $0 --install"; exit 1; }
    mkdir -p "$DIR" && chmod 700 "$DIR" && cat "$0" > "$DIR/agent.sh.new" && chmod 700 "$DIR/agent.sh.new" \
        && mv "$DIR/agent.sh.new" "$DIR/agent.sh" || { echo "Couldn't copy to $DIR"; exit 1; }
    # launchd runs it every 5 minutes, as root, and at start-up
    cat > "$PLIST" <<PL || { echo "Couldn't write $PLIST"; exit 1; }
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.rollcall.agent</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>$DIR/agent.sh</string></array>
  <key>StartInterval</key><integer>300</integer>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
PL
    chmod 644 "$PLIST"; chown root:wheel "$PLIST" 2>/dev/null
    rm -f "$DIR/tls_used" "$TLSPORT" "$DIR/tls_seeded"   # installed again by hand: what it learnt about HTTPS starts again
    n=$(wc -c < "$LOG" 2>/dev/null || echo 0); n=$((n + 0))
    launchctl unload "$PLIST" 2>/dev/null; launchctl load -w "$PLIST" 2>/dev/null || echo "Note: launchctl couldn't load $PLIST"
    echo "Installed in $DIR: it reports every 5 minutes. Sending the first report now..."
    # (1.2.1, issue 30) launchd runs the job as soon as it's loaded: wait for that run and show what it logged,
    # rather than starting a second run that is skipped and hides the first one's result
    i=0; started=""
    while [ $i -lt 180 ]; do   # up to 15 s for it to start, then up to 3 minutes for it to finish
        sleep 1; i=$((i + 1))
        now=$(wc -c < "$LOG" 2>/dev/null || echo 0); [ "$now" -lt "$n" ] && n=0   # the log was trimmed
        { [ -d "$LOCK" ] || [ "$now" -gt "$n" ]; } && started=1
        [ -n "$started" ] && [ ! -d "$LOCK" ] && break
        [ -z "$started" ] && [ $i -ge 15 ] && break
    done
    if [ -z "$started" ]; then
        sh "$DIR/agent.sh" > /dev/null   # launchd didn't run it: run it here (its lines are shown below)
    elif [ -d "$LOCK" ]; then
        echo "The first report is still being put together; its result will be in $LOG"
    fi
    tail -c +$((n + 1)) "$LOG" 2>/dev/null | grep -v 'Another run is still going' | tail -5 | sed 's/^[0-9-]* [0-9:]* //'
}

uninstall() {
    [ -f "$LIVE_PLIST" ] && live_stop
    launchctl unload -w "$PLIST" 2>/dev/null; rm -f "$PLIST"
    rm -rf "$DIR"; echo "Removed. Remove the device in the Rollcall dashboard too if it's gone for good."
}

take_lock() {
    if mkdir "$LOCK" 2>/dev/null; then echo $$ > "$LOCK/pid"; return 0; fi
    pid=$(cat "$LOCK/pid" 2>/dev/null)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        age=$(( $(date +%s) - $(stat -f %m "$LOCK/pid" 2>/dev/null || date -r "$LOCK/pid" +%s 2>/dev/null || date +%s) ))
        [ "$age" -lt 600 ] && { log "Another run is still going; skipped this one"; return 1; }
        log "WARN stopped a run stuck for $((age / 60)) min"; kill -9 "$pid" 2>/dev/null
    fi
    echo $$ > "$LOCK/pid"; return 0
}

trap 'rm -rf "$TMPD"; [ "$(cat "$LOCK/pid" 2>/dev/null)" = "$$" ] && rm -rf "$LOCK"' EXIT
trap 'exit 1' INT TERM HUP   # stopped by a signal: exit, so the line above still tidies up
case "$1" in
    --install) install ;;
    --uninstall) uninstall ;;
    --report) build_report; echo ;;
    --live) live ;;
    --remote) [ "$(id -u)" = 0 ] && [ -e "$DIR/remote/$2" ] && RC_TLS_ONLY=1 remote_session "$2" "$3" "$4" ;;   # started by the service, for a session it checked
    "") take_lock && send ;;
    *) sed -n '2,/^$/p' "$0"; exit 1 ;;
esac
