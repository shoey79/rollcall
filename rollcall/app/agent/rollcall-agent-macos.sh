#!/bin/sh
# Rollcall agent for macOS: a shell script, so nothing needs installing (macOS has curl and openssl).
#
# Reports to the Rollcall add-on every 5 minutes (launchd): uptime, CPU, memory, load, disks, network interfaces
# with their traffic and errors, macOS updates waiting (checked once a day) and when one was last installed, and
# the security basics: FileVault, the firewall, Gatekeeper and System Integrity Protection. Read only: it never
# changes the Mac's settings. Works on macOS 10.15 and later (a 2015 iMac's Monterey included).
#
#   sudo sh rollcall-agent-macos.sh --install     copy to /usr/local/rollcall and run every 5 minutes
#   sudo sh rollcall-agent-macos.sh --uninstall   remove it again
#   sh rollcall-agent-macos.sh --report           print the report instead of sending it
#   sudo sh rollcall-agent-macos.sh               send one report now
#
# The first report asks to join; approve it in the Rollcall dashboard (Manage > Agents).
# Downloaded from the dashboard, the add-on's address and enrolment key are already filled in.

AGENT_VERSION="1.0.0"
SERVER="__PM_SERVER__"
ENROL_KEY="__PM_ENROL_KEY__"
IGNORE_CERT=0
# Rollcall's own HTTPS certificate authority, built in when the script is downloaded with HTTPS on. Only this is
# trusted; a certificate in a reply never replaces it.
TLS_CA='__PM_TLS_CA__'
TLS_CA_ID=''   # which authorities those are, as Rollcall named them: sent back in reports
# Rollcall's public key, the one the other agents check updates with. Checked with macOS's openssl (LibreSSL): an
# update, or word that Rollcall's HTTPS is off or has moved, is taken only when Rollcall signed it.
RC_KEY='__PM_RC_KEY__'
umask 077   # everything this agent writes (its token, the report it sends) is root's only

R="${RC_ROOT:-}"   # tests only: a folder standing in for / (the system's files under it)
DIR="${RC_DIR:-/usr/local/rollcall}"   # /usr/local isn't protected by SIP, and survives macOS updates
STATE="$DIR/token"
PEM="$DIR/rollcall.pem"; TLSPORT="$DIR/tls_port"
UPDCHECK="$DIR/update_check"     # the daily update check's answer (softwareupdate -l takes a while)
LOG="${RC_LOG:-/var/log/rollcall-agent.log}"
[ -L "$LOG" ] && rm -f "$LOG"
RUN="${RC_RUN:-/var/run}"
LOCK="$RUN/rollcall.lock"
PLIST="${RC_PLIST:-/Library/LaunchDaemons/com.rollcall.agent.plist}"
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
js() {
    printf '%s' "$1" | head -c "${2:-240}" | tr -d '\000-\010\013\014\016-\037' |
        sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\r//g' | awk 'BEGIN{ORS=""} {if (NR>1) print "\\n"; print}' |
        { printf '"'; cat; printf '"'; }
}
join() { awk 'BEGIN{ORS=""} NR>1{print ","} {print}'; }
jl() { js "$@"; echo; }
num() { case "$1" in ''|*[!0-9.-]*) echo null ;; *) echo "$1" ;; esac; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sc() { sysctl -n "$1" 2>/dev/null; }


# --- the Mac itself ------------------------------------------------------------------------------------------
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
    ips=$(ifconfig -a inet 2>/dev/null | awk '$1=="inet" && $2!~/^127\./ && $2!~/^169\.254\./ {print $2}')
    ipj=$(for i in $ips; do jl "$i"; done | head -8 | join)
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
        ipj=$(echo "$i" | awk '$1=="inet"{print $2}' | while read -r a; do jl "$a"; done | head -8 | join)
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
        | grep '"processName" *: *"softwareupdated"' | sed -n 's/.*"date" *: *"\([^"]*\)".*/\1/p' | sort | tail -1)
    [ -n "$lp" ] && printf '"last_patch":%s,' "$(js "$lp" 30)"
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
    rm -f "$TMP".*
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
    launchctl unload "$PLIST" 2>/dev/null; launchctl load -w "$PLIST" 2>/dev/null || echo "Note: launchctl couldn't load $PLIST"
    rm -f "$DIR/tls_used" "$TLSPORT"   # installed again by hand: what it learnt about HTTPS starts again
    echo "Installed in $DIR: it reports every 5 minutes. Sending the first report now..."
    sleep 2; sh "$DIR/agent.sh"; tail -1 "$LOG"
}

uninstall() {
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
    "") take_lock && send ;;
    *) sed -n '2,15p' "$0"; exit 1 ;;
esac
