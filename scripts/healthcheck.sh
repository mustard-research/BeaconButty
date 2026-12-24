#!/usr/bin/env bash
# healthcheck.sh — BeaconButty system health check
#
# Checks every component and prints a colour-coded summary.
# Exit code: 0 = all OK, 1 = one or more failures.
#
# Usage:
#   sudo /usr/local/bin/beaconbutty-health.sh
#   sudo ./scripts/healthcheck.sh

# ── Site-local overrides ──────────────────────────────────────────────────────
if [[ -f /etc/beaconbutty/local.env ]]; then
    set -a; . /etc/beaconbutty/local.env; set +a
fi
BB_HOST="${BB_HOST:-beaconbutty.local}"
BB_TLS_CERT_DIR="${BB_TLS_CERT_DIR:-/etc/letsencrypt/live}"

# ── Flags ─────────────────────────────────────────────────────────────────────
JSON_MODE=0
if [[ "${1:-}" == "--json" ]]; then
    JSON_MODE=1
    shift
fi

# ── Colours ───────────────────────────────────────────────────────────────────
if [[ -t 1 && "$JSON_MODE" == "0" ]]; then
    GREEN='\033[0;32m'; YELLOW='\033[0;33m'
    RED='\033[0;31m';   RESET='\033[0m'; BOLD='\033[1m'
else
    GREEN=''; YELLOW=''; RED=''; RESET=''; BOLD=''
fi

# Current section name — set by section(); referenced by OK/WARN/FAIL in JSON mode.
CURRENT_SECTION=""
JSON_TMP=""
if [[ "$JSON_MODE" == "1" ]]; then
    JSON_TMP=$(mktemp)
    trap 'rm -f "$JSON_TMP"' EXIT
fi

section() {
    CURRENT_SECTION="$1"
    if [[ "$JSON_MODE" == "0" ]]; then
        echo ""
        echo -e "${BOLD}${1}${RESET}"
    fi
}

# Emit a check result. TAB-separated tuple to JSON_TMP in JSON mode; coloured line otherwise.
OK() {
    if [[ "$JSON_MODE" == "1" ]]; then
        printf '%s\t%s\t%s\n' "$CURRENT_SECTION" "ok" "$*" >> "$JSON_TMP"
    else
        echo -e "  ${GREEN}✓${RESET}  $*"
    fi
}
WARN() {
    if [[ "$JSON_MODE" == "1" ]]; then
        printf '%s\t%s\t%s\n' "$CURRENT_SECTION" "warn" "$*" >> "$JSON_TMP"
    else
        echo -e "  ${YELLOW}!${RESET}  $*"
    fi
    WARNINGS=$(( WARNINGS + 1 ))
}
FAIL() {
    if [[ "$JSON_MODE" == "1" ]]; then
        printf '%s\t%s\t%s\n' "$CURRENT_SECTION" "fail" "$*" >> "$JSON_TMP"
    else
        echo -e "  ${RED}✗${RESET}  $*"
    fi
    FAILURES=$(( FAILURES + 1 ))
}

FAILURES=0
WARNINGS=0
SEND_ALERTS="${SEND_ALERTS:-0}"

ALERT_BIN="${ALERT_BIN:-beaconbutty-alert.sh}"

# Fire a non-blocking alert if the alert script is available.
send_alert() {
    if command -v "$ALERT_BIN" &>/dev/null; then
        "$ALERT_BIN" "$@" 2>/dev/null || true
    fi
}

ZEEK_PREFIX="${ZEEK_PREFIX:-/opt/zeek}"
LOG_DIR="${LOG_DIR:-/var/log/zeek}"

# ── Header ────────────────────────────────────────────────────────────────────
if [[ "$JSON_MODE" == "0" ]]; then
    echo ""
    echo -e "${BOLD}BeaconButty Health Check — $(date '+%Y-%m-%d %H:%M %Z')${RESET}"
    echo "────────────────────────────────────────────────────"
fi

# ── 1. System ─────────────────────────────────────────────────────────────────
section "System"

# Uptime
UPTIME=$(uptime -p 2>/dev/null || uptime)
OK "Uptime: $UPTIME"

# Memory
MEM_TOTAL=$(awk '/MemTotal/ {printf "%.0f", $2/1024}' /proc/meminfo)
MEM_AVAIL=$(awk '/MemAvailable/ {printf "%.0f", $2/1024}' /proc/meminfo)
MEM_PCT=$(( (MEM_TOTAL - MEM_AVAIL) * 100 / MEM_TOTAL ))
if [[ "$MEM_PCT" -lt 80 ]]; then
    OK "Memory: ${MEM_PCT}% used  (${MEM_AVAIL} MB free of ${MEM_TOTAL} MB)"
elif [[ "$MEM_PCT" -lt 90 ]]; then
    WARN "Memory: ${MEM_PCT}% used  (${MEM_AVAIL} MB free of ${MEM_TOTAL} MB)"
else
    FAIL "Memory: ${MEM_PCT}% used  (${MEM_AVAIL} MB free of ${MEM_TOTAL} MB) — critically low"
fi

# Disk
DISK_PCT=$(df / | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
DISK_AVAIL=$(df -h / | awk 'NR==2 {print $4}')
if [[ "$DISK_PCT" -lt 80 ]]; then
    OK "Disk (/): ${DISK_PCT}% used  (${DISK_AVAIL} free)"
elif [[ "$DISK_PCT" -lt 90 ]]; then
    WARN "Disk (/): ${DISK_PCT}% used  (${DISK_AVAIL} free)"
else
    FAIL "Disk (/): ${DISK_PCT}% used  (${DISK_AVAIL} free) — critically full"
    # Stable detail (no live numbers) so Lambda dedup holds while disk fills
    send_alert disk_critical high bb0 "Disk over 90% used on / — critically full"
fi

# Load average
LOAD=$(cut -d' ' -f1-3 /proc/loadavg)
NCPU=$(nproc)
LOAD1=$(cut -d' ' -f1 /proc/loadavg | cut -d. -f1)
if [[ "$LOAD1" -le "$NCPU" ]]; then
    OK "Load average: $LOAD  (${NCPU} CPUs)"
else
    WARN "Load average: $LOAD  (${NCPU} CPUs) — elevated"
fi

# CPU temperature
if command -v vcgencmd &>/dev/null; then
    TEMP=$(vcgencmd measure_temp 2>/dev/null | grep -oP '\d+\.\d+')
    TEMP_INT=${TEMP%.*}
    if [[ -n "$TEMP_INT" ]]; then
        if [[ "$TEMP_INT" -lt 70 ]]; then
            OK "CPU temperature: ${TEMP}°C"
        elif [[ "$TEMP_INT" -lt 80 ]]; then
            WARN "CPU temperature: ${TEMP}°C — elevated"
        else
            FAIL "CPU temperature: ${TEMP}°C — critical"
        fi
    fi

    # Throttling — bits 0-3 = currently throttled, bits 16-19 = occurred since boot.
    # Distinguish "active now" (WARN) from "stale historical flag" (OK with note).
    THROTTLED=$(vcgencmd get_throttled 2>/dev/null | cut -d= -f2)
    if [[ "$THROTTLED" == "0x0" ]]; then
        OK "Throttling: none since boot"
    elif [[ -n "$THROTTLED" ]]; then
        CURRENT_BITS=$(( THROTTLED & 0xF ))
        if [[ "$CURRENT_BITS" -ne 0 ]]; then
            WARN "Throttling active now: ${THROTTLED} — see 'vcgencmd get_throttled' bits 0-3"
        else
            OK "Throttling: clear now (${THROTTLED} — historical flag only)"
        fi
    fi
fi

# log2ram tmpfs — silently drops logs if it fills before the daily 23:55 sync.
# Read the paths from PATH_DISK rather than assuming /var/log: since 2026-08-28
# log2ram is scoped to the bulk traffic logs only (/var/log/zeek;/var/log/suricata)
# and /var/log itself is ordinary NVMe. Hardcoding /var/log made this check a no-op.
LOG2RAM_PATHS=$(grep -oP '^PATH_DISK="\K[^"]+' /etc/log2ram.conf 2>/dev/null || true)
if [[ -z "$LOG2RAM_PATHS" ]]; then
    WARN "log2ram: PATH_DISK not readable from /etc/log2ram.conf — tmpfs fill unmonitored"
else
    LOG2RAM_SEEN=0
    # PATH_DISK is semicolon-separated
    while IFS= read -r L2R_PATH; do
        [[ -z "$L2R_PATH" ]] && continue
        # A path that is NOT mounted is the failure (2026-11-10: suricata's store grew past
        # SIZE, log2ram.service failed at boot, Suricata wrote to NVMe and nothing flagged it).
        mountpoint -q "$L2R_PATH" 2>/dev/null || { FAIL "log2ram (${L2R_PATH}): not mounted — log2ram.service is $(systemctl is-active log2ram 2>/dev/null); logs are on disk, not RAM"; continue; }
        LOG2RAM_SEEN=1
        LOG2RAM_PCT=$(df "$L2R_PATH" | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
        LOG2RAM_USED=$(df -h "$L2R_PATH" | awk 'NR==2 {print $3}')
        LOG2RAM_SIZE=$(df -h "$L2R_PATH" | awk 'NR==2 {print $2}')
        if [[ "$LOG2RAM_PCT" -lt 70 ]]; then
            OK "log2ram (${L2R_PATH}): ${LOG2RAM_PCT}% used  (${LOG2RAM_USED} of ${LOG2RAM_SIZE})"
        elif [[ "$LOG2RAM_PCT" -lt 85 ]]; then
            WARN "log2ram (${L2R_PATH}): ${LOG2RAM_PCT}% used  (${LOG2RAM_USED} of ${LOG2RAM_SIZE})"
        else
            FAIL "log2ram (${L2R_PATH}): ${LOG2RAM_PCT}% used  (${LOG2RAM_USED} of ${LOG2RAM_SIZE}) — may drop logs before 23:55 sync"
        fi
        # Self-heal: force the Suricata rotation (copytruncate → archives on NVMe) before the
        # tmpfs — which is RAM — fills. Root only (bb-watchdog runs us via sudo every 30 min).
        # shortcut: Suricata only — Zeek has no logrotate path, its dirs are zeekctl-managed;
        # revisit if a Zeek path ever trips 90%.
        if [[ "$LOG2RAM_PCT" -ge 90 && "$EUID" -eq 0 && "$L2R_PATH" == /var/log/suricata && -f /etc/logrotate.d/suricata ]]; then
            if logrotate -f /etc/logrotate.d/suricata 2>/dev/null; then
                WARN "log2ram (${L2R_PATH}): forced Suricata log rotation at ${LOG2RAM_PCT}% — now $(df "$L2R_PATH" | awk 'NR==2 {print $5}') used; find the flooding signature (see Troubleshooting)"
            else
                FAIL "log2ram (${L2R_PATH}): forced Suricata log rotation at ${LOG2RAM_PCT}% FAILED"
            fi
        fi
    done < <(printf '%s\n' "$LOG2RAM_PATHS" | tr ';' '\n')
    [[ "$LOG2RAM_SEEN" -eq 0 ]] && WARN "log2ram: no PATH_DISK entry is mounted (${LOG2RAM_PATHS}) — logs are on disk, not RAM"
fi

# Second-layer network controls. bb0's eth0 holds a PUBLIC IP and both sshd and the
# (unauthenticated) webapp bind 0.0.0.0, so if these silently vanish — a package
# upgrade dropping the drop-in, an edit removing the Flask guard — iptables becomes
# the single control again with nothing to say so.
if systemctl show ssh -p IPAddressDeny --value 2>/dev/null | grep -q '0.0.0.0/0'; then
    OK "SSH peer allowlist: active  (systemd IPAddressDeny=any + LAN/Tailscale allow)"
else
    WARN "SSH peer allowlist: NOT active — iptables is the only control keeping SSH off the WAN"
fi

WEBAPP_SRC="/home/dm/BeaconButty/webapp/app.py"
if grep -q '_restrict_to_local_networks' "$WEBAPP_SRC" 2>/dev/null; then
    OK "Webapp ingress allowlist: present  (UI has no auth; this is its second control)"
else
    WARN "Webapp ingress allowlist: MISSING from app.py — unauthenticated UI protected only by iptables"
fi

# The state dir is written by BOTH root (timer scripts) and dm (webapp: the FP
# registry via fp.sh, alert-config, domain-watch). Every writer uses atomic
# tmp+rename, which needs DIRECTORY write permission — so if the group-write
# bit goes, root keeps working and only dm's writes fail. Test the actual
# capability as dm rather than comparing the mode string: that is the thing
# that broke, and it stays true however the dir is owned.
# (2026-09-20: `install -d -m 755` in 04_install_rita.sh reset this to 2755 and
# every FP add failed silently for three days.)
BB_STATE_DIR="/var/lib/beaconbutty"
if [[ "$(id -un)" == "dm" ]]; then
    test -w "$BB_STATE_DIR"; BB_STATE_WRITABLE=$?
elif [[ $EUID -eq 0 ]]; then
    sudo -n -u dm test -w "$BB_STATE_DIR" 2>/dev/null; BB_STATE_WRITABLE=$?
else
    # Neither root nor dm: can't test the capability, so read the bits that
    # grant it. Must not report a clean dir as broken just because of who ran us.
    BB_STATE_MODE=$(stat -c '%a' "$BB_STATE_DIR" 2>/dev/null)
    [[ "$(stat -c '%G' "$BB_STATE_DIR" 2>/dev/null)" == "dm" \
       && "${BB_STATE_MODE: -2:1}" =~ ^[2367]$ ]]; BB_STATE_WRITABLE=$?
fi
if [[ $BB_STATE_WRITABLE -eq 0 ]]; then
    OK "State dir writable by dm: yes  ($(stat -c '%A %U:%G' "$BB_STATE_DIR") $BB_STATE_DIR)"
else
    FAIL "State dir NOT writable by dm — FP adds and other webapp writes will fail: chmod 2775 $BB_STATE_DIR"
fi

# The journal must be persistent, or an unclean reboot leaves no forensic trail.
# Raspberry Pi OS ships a 40- drop-in with Storage=volatile; ours must sort after it.
JRNL_STORAGE=$(systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep '^Storage=' | tail -1 | cut -d= -f2)
if [[ "$JRNL_STORAGE" == "persistent" ]] && [[ -d /var/log/journal ]]; then
    OK "Journal: persistent  ($(du -sh /var/log/journal 2>/dev/null | cut -f1) on disk)"
else
    FAIL "Journal: Storage=${JRNL_STORAGE:-unset} — logs will not survive an unclean reboot (check 99-beaconbutty-persistent.conf ordering)"
fi

# Sustained-high-CPU state — reflects bb-watchdog's rolling 60-min CPU detector.
# WARN here if the detector is currently in elevated state; latest event file
# has the diagnostic snapshot.
HIGH_CPU_STATE="/var/lib/beaconbutty/watchdog/high-cpu-state.json"
if systemctl is-active --quiet bb-watchdog 2>/dev/null; then
    IN_ELEV="False"
    LAST_TS=""
    if [[ -f "$HIGH_CPU_STATE" ]]; then
        IN_ELEV=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('in_elevated_state', False))" "$HIGH_CPU_STATE" 2>/dev/null || echo "False")
        LAST_TS=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('last_alert_ts') or '')" "$HIGH_CPU_STATE" 2>/dev/null || echo "")
    fi
    if [[ "$IN_ELEV" == "True" ]]; then
        LATEST_EVENT=$(ls -t /var/lib/beaconbutty/watchdog/high-cpu-events/*.json 2>/dev/null | head -1 || true)
        if [[ -n "$LATEST_EVENT" ]]; then
            TOP_COMM=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); tp=d.get('top_processes') or [{}]; print(tp[0].get('comm','?'))" "$LATEST_EVENT" 2>/dev/null || echo "?")
            WARN "Sustained-high CPU: ELEVATED  (last alert ${LAST_TS}, top consumer: ${TOP_COMM}; diagnostic: ${LATEST_EVENT})"
        else
            WARN "Sustained-high CPU: ELEVATED  (last alert ${LAST_TS})"
        fi
    else
        OK "Sustained-high CPU: normal"
    fi
fi

# Time synchronisation — clock skew breaks TLS and log correlation
NTP_SYNCED=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
if [[ "$NTP_SYNCED" == "yes" ]]; then
    OK "Time sync: synchronised"
else
    WARN "Time sync: not synchronised (timedatectl)"
fi

# Pending reboot after unattended-upgrades
if [[ -f /var/run/reboot-required ]]; then
    PKGS=""
    [[ -f /var/run/reboot-required.pkgs ]] && \
        PKGS=" ($(wc -l < /var/run/reboot-required.pkgs) package(s))"
    WARN "Pending reboot: /var/run/reboot-required exists${PKGS}"
else
    OK "Pending reboot: none"
fi

# Services still mapping a library that apt has since replaced (e.g. the
# 2026-11-30 libssl3 fix sat unused in every TLS daemon until the 15 Dec reboot).
# Only the SVC lines are read: needrestart's kernel verdict is wrong on Pi 5
# (it expects the -v8 vmlinuz), and /var/run/reboot-required covers kernels.
if ! command -v needrestart &>/dev/null; then
    WARN "Stale libraries: needrestart not installed (scripts/harden.sh installs it)"
elif [[ $EUID -ne 0 ]]; then
    OK "Stale libraries: skipped (needs root)"
else
    STALE_SVCS=$(needrestart -b 2>/dev/null | awk '/^NEEDRESTART-SVC:/{print $2}' | paste -sd' ')
    if [[ -n "$STALE_SVCS" ]]; then
        WARN "Stale libraries: restart needed for ${STALE_SVCS}"
    else
        OK "Stale libraries: none"
    fi
fi

# ── 1b. Versions ──────────────────────────────────────────────────────────────
# One place for "what is this system actually running". These were previously
# scattered across Services and Suricata IDS, or not reported at all.
#
# Each apt-managed component also reports the repo candidate when it differs, so
# "there is a newer Zeek" shows up here rather than being discovered during an
# upgrade. A newer upstream release is information, not a fault, so these stay
# OK; the exceptions are ClickHouse, which WARNs off an LTS line or past its ~12-month support, and the
# kernel, where a newer image already on disk is genuinely actionable.
section "Versions"

# One call, not one per package.
HELD_PKGS=$(apt-mark showhold 2>/dev/null || true)

# "  (held)  — upgradable to X" for an apt package; empty for anything else.
apt_suffix() {
    local pkg="$1" installed candidate suffix=""
    installed=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || true)
    [[ -z "$installed" ]] && { printf ''; return 0; }
    candidate=$(LC_ALL=C apt-cache policy "$pkg" 2>/dev/null | awk '/Candidate:/ {print $2}')
    grep -qx "$pkg" <<< "$HELD_PKGS" && suffix="  (held)"
    if [[ -n "$candidate" && "$candidate" != "(none)" && "$candidate" != "$installed" ]]; then
        suffix="${suffix}  — upgradable to ${candidate}"
    fi
    printf '%s' "$suffix"
}

OK "OS: $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")"

# The rpt kernel packages install themselves; only the reboot is manual, so the
# actionable signal is a newer image already on disk, not the package version.
KERNEL_RUNNING=$(uname -r)
KERNEL_FLAVOUR="${KERNEL_RUNNING##*-}"
KERNEL_NEWEST=$(dpkg-query -W -f='${binary:Package}\n' "linux-image-*-${KERNEL_FLAVOUR}" 2>/dev/null \
    | sed 's/^linux-image-//' | grep -v '^rpi-' | sort -V | tail -1)
if [[ -n "$KERNEL_NEWEST" && "$KERNEL_NEWEST" != "$KERNEL_RUNNING" ]]; then
    WARN "Kernel: ${KERNEL_RUNNING} running — ${KERNEL_NEWEST} installed, reboot to activate"
else
    OK "Kernel: ${KERNEL_RUNNING}"
fi

ZEEK_VER=$("${ZEEK_PREFIX}/bin/zeek" --version 2>/dev/null | awk '{print $NF}')
[[ -n "$ZEEK_VER" ]] && OK "Zeek: ${ZEEK_VER}$(apt_suffix zeek)"

# `suricata -V`, not `--build-info`: the latter prints "This is Suricata version
# 7.0.10 RELEASE", which has no line starting "Version" for awk to match, so the
# old parse returned empty and the service label read "Suricata : running".
if command -v suricata &>/dev/null; then
    SURICATA_VER=$(suricata -V 2>/dev/null | grep -oP 'version \K[0-9][0-9.]*' | head -1)
    OK "Suricata: ${SURICATA_VER:-unknown}$(apt_suffix suricata)"
fi

# ClickHouse version — judged against its own release line, not apt's candidate.
# Policy (2026-10-26): stay on an LTS line (YY.3 / YY.8) and take only the
# latest patch on it; apt's candidate is often a short-lived regular release,
# and comparing against it nudged toward exactly the upgrade we don't want.
# Versions encode YY.M.patch.build, so the line is the first two components.
# LTS lines get ~12 months of support, hence the age WARN. Packages are
# apt-mark hold'd — see Upgrade Log 2026-06-16 and 2026-10-26.
CH_INSTALLED=$(dpkg-query -W -f='${Version}' clickhouse-server 2>/dev/null || true)
if [[ "$CH_INSTALLED" =~ ^([0-9]+)\.([0-9]+)\. ]]; then
    ch_y=${BASH_REMATCH[1]}; ch_m=${BASH_REMATCH[2]}
    CH_LINE="${ch_y}.${ch_m}"
    CH_ALL=$(apt-cache madison clickhouse-server 2>/dev/null | awk '{print $3}')
    CH_LINE_LATEST=$(grep -E "^${ch_y}\.${ch_m}\." <<<"$CH_ALL" | sort -V | tail -1)
    CH_NEWEST_LTS=$(grep -E '^[0-9]+\.(3|8)\.' <<<"$CH_ALL" | sort -V | tail -1)
    CH_HELD=""
    apt-mark showhold 2>/dev/null | grep -qx "clickhouse-server" && CH_HELD="; held"
    CH_LTS="LTS"
    [[ "$ch_m" == "3" || "$ch_m" == "8" ]] || CH_LTS="non-LTS"
    CH_AGE=$(( (10#$(date +%y) - ch_y) * 12 + 10#$(date +%m) - ch_m ))
    CH_DESC="${CH_INSTALLED}  (${CH_LINE} ${CH_LTS}${CH_HELD}"
    CH_HINT=""
    if [[ -n "$CH_LINE_LATEST" && "$CH_LINE_LATEST" != "$CH_INSTALLED" ]]; then
        CH_DESC+="; patch ${CH_LINE_LATEST} available)"
        CH_HINT=" — run: sudo beaconbutty-clickhouse-upgrade.sh --version=${CH_LINE_LATEST}"
    else
        CH_DESC+="; latest patch on its line)"
    fi
    if [[ "$CH_LTS" == "non-LTS" ]]; then
        # An older LTS is a downgrade, which CH storage doesn't support — wait for the next one.
        if [[ -n "$CH_NEWEST_LTS" && "$(printf '%s\n' "$CH_NEWEST_LTS" "$CH_INSTALLED" | sort -V | tail -1)" == "$CH_NEWEST_LTS" ]]; then
            WARN "ClickHouse: ${CH_DESC} — not an LTS line; move to ${CH_NEWEST_LTS}"
        else
            WARN "ClickHouse: ${CH_DESC} — not an LTS line; move to the next LTS (YY.3 / YY.8) when it ships"
        fi
    elif (( CH_AGE >= 12 )) && [[ -n "$CH_NEWEST_LTS" && "$CH_NEWEST_LTS" != "${CH_LINE}."* ]]; then
        WARN "ClickHouse: ${CH_DESC} — ${CH_LINE} LTS is ${CH_AGE} months old (support ≈12); plan a move to ${CH_NEWEST_LTS}"
    else
        OK "ClickHouse: ${CH_DESC}${CH_HINT}"
    fi
fi

# RITA v5 has no --version flag and `go version -m` reports the module as
# "(devel)", so the tag it was built from is recorded at install time by
# 04_install_rita.sh and read back here.
RITA_VER=$(cat /var/lib/beaconbutty/rita-version 2>/dev/null || true)
if [[ -n "$RITA_VER" ]]; then
    # No apt candidate to compare against — RITA is built from source — so daily
    # housekeeping caches the newest upstream tag and we read it here. Compared
    # with sort -V and only reported when it is genuinely NEWER: a merely
    # different string (a stale cache, a parse glitch) must not read as an
    # available upgrade. A missing cache says nothing at all.
    RITA_LATEST=$(cat /var/lib/beaconbutty/rita-latest 2>/dev/null || true)
    RITA_SUFFIX="  (built from source at this tag)"
    if [[ -n "$RITA_LATEST" && "$RITA_LATEST" != "$RITA_VER" ]]; then
        RITA_NEWER=$(printf '%s\n%s\n' "${RITA_VER#v}" "${RITA_LATEST#v}" | sort -V | tail -1)
        if [[ "$RITA_NEWER" == "${RITA_LATEST#v}" ]]; then
            RITA_SUFFIX="  (built from source)  — upgradable to ${RITA_LATEST}"
        fi
    fi
    OK "RITA: ${RITA_VER}${RITA_SUFFIX}"
elif command -v rita &>/dev/null; then
    OK "RITA: installed  (tag unrecorded — predates /var/lib/beaconbutty/rita-version)"
fi

DNSMASQ_VER=$(dnsmasq --version 2>/dev/null | head -1 | awk '{print $3}')
[[ -n "$DNSMASQ_VER" ]] && OK "dnsmasq: ${DNSMASQ_VER}$(apt_suffix dnsmasq)"

TS_VER=$(tailscale version 2>/dev/null | head -1)
[[ -n "$TS_VER" ]] && OK "Tailscale: ${TS_VER}$(apt_suffix tailscale)"

# Apt repo signing keys. The Zeek OBS key expired 2026-12-02 and apt silently
# kept the stale index for three weeks. Every keyring apt trusts is checked:
# trusted.gpg.d plus anything a source names via signed-by.
APT_KEY_SOON=$(( $(date +%s) + 30*86400 ))
APT_KEY_NEXT=""; APT_KEY_WARN=""
while IFS= read -r kr; do
    [[ -f "$kr" ]] || continue
    while IFS= read -r exp; do
        [[ -z "$exp" ]] && continue          # no expiry
        [[ -z "$APT_KEY_NEXT" || "$exp" -lt "$APT_KEY_NEXT" ]] && APT_KEY_NEXT="$exp"
        [[ "$exp" -lt "$APT_KEY_SOON" ]] && \
            APT_KEY_WARN+="$(basename "$kr") $(date -u -d "@$exp" +%F); "
    done < <(gpg --show-keys --with-colons "$kr" 2>/dev/null | awk -F: '$1=="pub"{print $7}')
done < <({ ls /etc/apt/trusted.gpg.d/* 2>/dev/null
           grep -rhoE '(signed-by=|Signed-By: *)[^] ]+' /etc/apt/sources.list* 2>/dev/null \
               | sed -E 's/^(signed-by=|Signed-By: *)//'; } | sort -u)
if [[ -n "$APT_KEY_WARN" ]]; then
    WARN "Apt signing keys: expiring/expired — ${APT_KEY_WARN%; }"
elif [[ -n "$APT_KEY_NEXT" ]]; then
    OK "Apt signing keys: all live; next expiry $(date -u -d "@$APT_KEY_NEXT" +%F)"
fi

PY_VER=$(python3 --version 2>&1 | awk '{print $2}')
[[ -n "$PY_VER" ]] && OK "Python: ${PY_VER}"

# ── 2. Network interfaces ─────────────────────────────────────────────────────
section "Network Interfaces"

# Logical WAN interface = the device carrying the default route that is not
# wlan0 (bb0 is multi-homed; wlan0 also holds a default route on the LAN). This
# is eth0 on a DHCP ISP, and ppp0 once PPPoE owns the line (2026-10-13 cutover).
# The physical NIC stays eth0 either way — the RX-ring checks below key on it.
WAN_IFACE=$(ip -4 route show default 2>/dev/null \
    | awk '$0 !~ /wlan0/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
WAN_IFACE="${WAN_IFACE:-eth0}"
PPPOE=0; [[ "$WAN_IFACE" == ppp* ]] && PPPOE=1

# eth0 + eth1 always; ppp0 too when PPPoE is the WAN (so a dropped session shows).
IFACES="eth0 eth1"; [[ "$PPPOE" == 1 ]] && IFACES="eth0 eth1 $WAN_IFACE"
for iface in $IFACES; do
    if ip link show "$iface" &>/dev/null; then
        STATE=$(ip link show "$iface" | grep -oP '(?<=state )\w+')
        IP=$(ip -4 addr show "$iface" 2>/dev/null | awk '/inet / {print $2}' | head -1)
        if [[ "$STATE" == "UP" || "$STATE" == "UNKNOWN" ]]; then   # ppp links report UNKNOWN
            if [[ -n "$IP" ]]; then
                OK "${iface}: UP  ($IP)"
            elif [[ "$iface" == "eth1" ]]; then
                OK "${iface}: UP  (no IP — correct for capture interface)"
            elif [[ "$iface" == "eth0" && "$PPPOE" == 1 ]]; then
                OK "${iface}: UP  (no IP — correct; carries PPPoE $WAN_IFACE)"
            else
                WARN "${iface}: UP but no IP address"
            fi
        else
            FAIL "${iface}: $STATE"
        fi
    elif [[ "$iface" == "$WAN_IFACE" && "$PPPOE" == 1 ]]; then
        FAIL "${iface}: PPPoE WAN interface not present — session is down"
    else
        FAIL "${iface}: interface not found"
    fi
done

# WAN RX ring depth. The macb default of 512 descriptors holds only ~6 ms of
# line-rate traffic; bb0 routes the whole LAN through eth0, so short scheduling
# delays on CPU0 (single IRQ, single RX queue) overrun it and the NIC drops
# frames as rx_resource_errors. Those are host-side starvation, NOT wire errors,
# so they are invisible to every other check here — assert the ring explicitly,
# because a dropped dispatcher hook would otherwise regress silently.
WAN_RING_IFACE="${BB_WAN_IFACE:-eth0}"
WAN_RING_WANT="${BB_WAN_RX_RING:-4096}"
WAN_RING_NOW=$(ethtool -g "$WAN_RING_IFACE" 2>/dev/null | \
    awk '/^Current hardware settings:/{f=1} f&&/^RX:/{print $2; exit}')
if [[ -z "$WAN_RING_NOW" ]]; then
    : # driver doesn't report ring params — nothing to assert
elif [[ "$WAN_RING_NOW" -ge "$WAN_RING_WANT" ]]; then
    OK "${WAN_RING_IFACE} RX ring: $WAN_RING_NOW descriptors"
else
    WARN "${WAN_RING_IFACE} RX ring: $WAN_RING_NOW (expected $WAN_RING_WANT) — NIC will drop inbound frames under load; check dispatcher hook 99-bb-wan-ring"
fi

# Report the symptom the ring guards against. Deliberately a DELTA, not the
# since-boot total: the cumulative figure can never fall, so warning on it would
# leave a warning that stays red for the rest of the uptime even once the ring
# fix has taken hold — an alert that cannot go green is an alert people learn to
# ignore. What matters is whether frames are STILL being starved.
RX_STARVED_STATE="/var/lib/beaconbutty/wan-rx-starved.last"
RX_STARVED=$(ethtool -S "$WAN_RING_IFACE" 2>/dev/null | \
    awk '/rx_resource_errors:|rx_overruns:/{s+=$2} END{print s+0}')
if [[ -n "$RX_STARVED" ]]; then
    RX_STARVED_PREV=$(cat "$RX_STARVED_STATE" 2>/dev/null || echo "")
    if [[ -z "$RX_STARVED_PREV" ]]; then
        OK "${WAN_RING_IFACE} starved frames: ${RX_STARVED} since boot (first check — baseline recorded)"
    elif [[ "$RX_STARVED" -lt "$RX_STARVED_PREV" ]]; then
        # Counter went backwards: reboot or driver reload reset it.
        OK "${WAN_RING_IFACE} starved frames: counter reset (now ${RX_STARVED}) — baseline re-recorded"
    elif [[ "$RX_STARVED" -gt "$RX_STARVED_PREV" ]]; then
        WARN "${WAN_RING_IFACE} starved frames: +$(( RX_STARVED - RX_STARVED_PREV )) since last check (${RX_STARVED} since boot) — RX ring $WAN_RING_NOW may still be too small"
    else
        OK "${WAN_RING_IFACE} starved frames: none since last check (${RX_STARVED} since boot)"
    fi
    # Best-effort: a non-root run just skips the update rather than failing.
    echo "$RX_STARVED" > "$RX_STARVED_STATE" 2>/dev/null || true
fi

# ISP outage history. Deliberately OK, never WARN: an ISP outage is not a bb0
# fault and nothing here can action it, so a warning would sit amber for the
# rest of the day and train the eye to skip this section. An outage happening
# RIGHT NOW already shows up as the WAN connectivity FAIL below.
if [[ -x /usr/local/lib/beaconbutty/bb_outages.py ]]; then
    OUTAGE_LINE=$(/usr/local/lib/beaconbutty/bb_outages.py --line 2>/dev/null || true)
    [[ -n "$OUTAGE_LINE" ]] && OK "$OUTAGE_LINE"
fi

# The watchdog's diagnostic helper. Without it wan-watchdog.sh still detects
# outages but classifies every one as "cause not established" — a silent
# downgrade with no other symptom, which is exactly the failure mode that made
# the log2ram tmpfs check disappear. Assert it explicitly.
if [[ -x /usr/local/lib/beaconbutty/bb_wan_diag.py ]]; then
    OK "WAN outage diagnostics: bb_wan_diag.py installed"
else
    WARN "WAN outage diagnostics: /usr/local/lib/beaconbutty/bb_wan_diag.py missing — outages will be logged but not classified"
fi

# WAN connectivity
if ping -c 1 -W 3 -q 1.1.1.1 &>/dev/null; then
    WAN_IP=$(ip -4 addr show "$WAN_IFACE" 2>/dev/null | awk '/inet / {print $2}' | head -1)
    OK "WAN reachable  (${WAN_IFACE}: $WAN_IP)"
else
    FAIL "WAN unreachable — cannot ping 1.1.1.1"
    send_alert service_down high bb0 "WAN unreachable (cannot ping 1.1.1.1)"
fi

# ── 3. Routing & Firewall ─────────────────────────────────────────────────────
section "Routing & Firewall"

# IP forwarding
if [[ "$(cat /proc/sys/net/ipv4/ip_forward)" == "1" ]]; then
    OK "IP forwarding: enabled"
else
    FAIL "IP forwarding: disabled — LAN clients cannot reach WAN"
fi

# NAT MASQUERADE on the WAN interface (eth0 on DHCP, ppp0 on PPPoE)
if iptables -t nat -C POSTROUTING -o "$WAN_IFACE" -j MASQUERADE &>/dev/null 2>&1; then
    OK "NAT MASQUERADE: present on $WAN_IFACE"
else
    WARN "NAT MASQUERADE: no rule for -o $WAN_IFACE — LAN clients may lack internet"
fi

# FORWARD rule LAN→WAN
if iptables -C FORWARD -i eth1 -o "$WAN_IFACE" -m conntrack --ctstate NEW,RELATED,ESTABLISHED \
        -j ACCEPT &>/dev/null 2>&1; then
    OK "FORWARD rule: eth1 → $WAN_IFACE present"
else
    WARN "FORWARD rule: eth1 → $WAN_IFACE missing — check iptables"
fi

# PPPoE MTU is 1492, so WAN-bound TCP needs an MSS clamp or large segments
# blackhole for PMTUD-broken peers. Only assert it when PPPoE is the WAN.
if [[ "$PPPOE" == 1 ]]; then
    if iptables -t mangle -C FORWARD -o "$WAN_IFACE" -p tcp --tcp-flags SYN,RST SYN \
            -j TCPMSS --clamp-mss-to-pmtu &>/dev/null 2>&1; then
        OK "MSS clamp: present on $WAN_IFACE (PPPoE MTU 1492)"
    else
        WARN "MSS clamp: missing on $WAN_IFACE — large TCP over the 1492 PPPoE link may stall"
    fi
fi

# IPv4 INPUT default policy — must be DROP
IPV4_INPUT_POLICY=$(iptables -L INPUT --line-numbers -n 2>/dev/null | head -1 | grep -oP 'policy \K\w+' || echo "UNKNOWN")
if [[ "$IPV4_INPUT_POLICY" == "DROP" ]]; then
    OK "IPv4 INPUT policy: DROP"
elif [[ "$IPV4_INPUT_POLICY" == "UNKNOWN" && $EUID -ne 0 ]]; then
    # Non-root can't read iptables at all — that's a permissions artefact,
    # not a missing firewall; don't page on it.
    WARN "IPv4 INPUT policy: unreadable without root — re-run with sudo"
else
    FAIL "IPv4 INPUT policy: ${IPV4_INPUT_POLICY} — should be DROP (run beaconbutty-harden.sh)"
    send_alert service_down high bb0 "IPv4 INPUT policy is ${IPV4_INPUT_POLICY} — firewall not in place"
fi

# IPv6 INPUT and FORWARD default policies — must be DROP
if command -v ip6tables &>/dev/null; then
    IPV6_INPUT_POLICY=$(ip6tables -L INPUT --line-numbers -n 2>/dev/null | head -1 | grep -oP 'policy \K\w+' || echo "UNKNOWN")
    IPV6_FWD_POLICY=$(ip6tables -L FORWARD --line-numbers -n 2>/dev/null | head -1 | grep -oP 'policy \K\w+' || echo "UNKNOWN")
    if [[ "$IPV6_INPUT_POLICY" == "DROP" && "$IPV6_FWD_POLICY" == "DROP" ]]; then
        OK "IPv6 INPUT/FORWARD policy: DROP"
    else
        FAIL "IPv6 policies: INPUT=${IPV6_INPUT_POLICY} FORWARD=${IPV6_FWD_POLICY} — should both be DROP (run beaconbutty-harden.sh)"
        send_alert service_down high bb0 "IPv6 firewall not in place: INPUT=${IPV6_INPUT_POLICY} FORWARD=${IPV6_FWD_POLICY}"
    fi
else
    WARN "ip6tables not found — IPv6 firewall cannot be verified"
fi

# External DNS — also flag if resolv.conf is pointing at Tailscale's resolver
if grep -q "100\.100\.100\.100" /etc/resolv.conf 2>/dev/null; then
    WARN "DNS: resolv.conf uses 100.100.100.100 (Tailscale) — system services may fail external lookups"
elif python3 -c "import socket; socket.setdefaulttimeout(3); socket.getaddrinfo('cloudflare.com', 80)" &>/dev/null 2>&1; then
    RESOLVERS=$(grep "^nameserver" /etc/resolv.conf 2>/dev/null | awk '{print $2}' | tr '\n' ' ' | sed 's/ $//')
    OK "External DNS: resolving OK  (resolvers: ${RESOLVERS:-system default})"
else
    WARN "External DNS: failed to resolve cloudflare.com"
fi

# ── 4. Services ───────────────────────────────────────────────────────────────
section "Services"

check_service() {
    local name="$1" label="$2" do_alert="${3:-}"
    if systemctl is-active --quiet "$name" 2>/dev/null; then
        local since
        since=$(systemctl show "$name" --property=ActiveEnterTimestamp \
            | cut -d= -f2 | sed 's/ [A-Z]*$//')
        OK "${label}: running  (since ${since:-unknown})"
    else
        local status
        status=$(systemctl is-active "$name" 2>/dev/null || true)
        FAIL "${label}: ${status:-not found}"
        [[ -n "$do_alert" ]] && send_alert service_down high bb0 "${label} is not running (${status:-not found})"
    fi
}

# The weekly full archive (beaconbutty-archive.timer, Sun 03:00) stops
# ClickHouse deliberately for a consistent snapshot — a stopped server during
# that window is maintenance, not an outage. The unit is a oneshot, so its
# running state is "activating", not "active".
ARCHIVE_STATE=$(systemctl show beaconbutty-archive.service --property=ActiveState --value 2>/dev/null || true)
CH_IN_MAINTENANCE=0
if [[ "$ARCHIVE_STATE" == "activating" || "$ARCHIVE_STATE" == "active" ]] \
        && ! systemctl is-active --quiet clickhouse-server 2>/dev/null; then
    CH_IN_MAINTENANCE=1
fi

if [[ "$CH_IN_MAINTENANCE" == "1" ]]; then
    WARN "ClickHouse: stopped for weekly archive snapshot (expected — restarts when archive completes)"
else
    check_service clickhouse-server  "ClickHouse"  alert
fi

check_service dnsmasq             "dnsmasq (DHCP/DNS)"  alert
check_service bb-graphs           "Webapp (bb-graphs)"  alert

# Tailscale
if systemctl is-active --quiet tailscaled 2>/dev/null; then
    TS_IP=$(ip -4 addr show tailscale0 2>/dev/null | awk '/inet / {print $2}' | head -1)
    TS_PEERS=$(tailscale status 2>/dev/null | grep -c "^100\.") || TS_PEERS=0
    if [[ -n "$TS_IP" ]]; then
        OK "Tailscale: connected  ($TS_IP, ${TS_PEERS} node(s) visible)"
    else
        WARN "Tailscale: daemon running but not connected"
    fi
else
    FAIL "Tailscale: tailscaled not running"
fi

# TLS certificate expiry — thresholds must match the cert card in
# webapp/templates/health.html. Certbot renews at <30 days remaining, so the
# 21–30 band is the renewal window doing its job; warning there fired on every
# renewal cycle for no reason. Amber only once certbot has had ~9 days of
# twice-daily attempts and still not renewed.
CERT_FILE="${BB_TLS_CERT_DIR}/${BB_HOST}/fullchain.pem"
if [[ -f "$CERT_FILE" ]]; then
    CERT_END=$(openssl x509 -in "$CERT_FILE" -noout -enddate 2>/dev/null | cut -d= -f2)
    CERT_END_EPOCH=""
    [[ -n "$CERT_END" ]] && CERT_END_EPOCH=$(date -d "$CERT_END" +%s 2>/dev/null)
    if [[ -n "$CERT_END_EPOCH" ]]; then
        DAYS_LEFT=$(( (CERT_END_EPOCH - $(date +%s)) / 86400 ))
        if [[ "$DAYS_LEFT" -gt 21 ]]; then
            OK "TLS cert: ${DAYS_LEFT} days remaining"
        elif [[ "$DAYS_LEFT" -gt 7 ]]; then
            WARN "TLS cert: ${DAYS_LEFT} days remaining — renewal overdue (certbot should have renewed at 30d)"
        else
            FAIL "TLS cert: ${DAYS_LEFT} days remaining — expires imminently (check certbot)"
        fi
    else
        WARN "TLS cert: could not parse expiry date from ${CERT_FILE}"
    fi
else
    WARN "TLS cert: ${CERT_FILE} not found"
fi

# Zeek via zeekctl
if [[ -x "${ZEEK_PREFIX}/bin/zeekctl" ]]; then
    ZEEK_OUT=$(${ZEEK_PREFIX}/bin/zeekctl status 2>/dev/null)
    if echo "$ZEEK_OUT" | grep -q '\brunning\b'; then
        ZEEK_PID=$(echo "$ZEEK_OUT" | awk '/running/ {print $5}' | head -1)
        OK "Zeek: running  (pid ${ZEEK_PID:-?})"
    else
        # Skip header lines — match the 'zeek' worker row directly
        ZEEK_STATUS=$(echo "$ZEEK_OUT" | awk '/^zeek[[:space:]]/ {print $4}' | head -1)
        FAIL "Zeek: ${ZEEK_STATUS:-not running}"
        send_alert service_down high bb0 "Zeek is not running (${ZEEK_STATUS:-not running})"
    fi
else
    FAIL "Zeek: zeekctl not found at ${ZEEK_PREFIX}/bin/zeekctl"
    send_alert service_down high bb0 "Zeek not installed — zeekctl not found"
fi

# ── 4. Zeek logs ──────────────────────────────────────────────────────────────
section "Zeek Logging"

CURRENT="${LOG_DIR}/current"
if [[ -d "$CURRENT" ]]; then
    for logfile in conn.log dns.log; do
        if [[ -f "${CURRENT}/${logfile}" ]]; then
            SIZE=$(du -sh "${CURRENT}/${logfile}" 2>/dev/null | cut -f1)
            AGE=$(( $(date +%s) - $(stat -c %Y "${CURRENT}/${logfile}") ))
            if [[ "$AGE" -lt 120 ]]; then
                OK "${logfile}: present  (${SIZE}, modified ${AGE}s ago)"
            else
                WARN "${logfile}: present but not modified in ${AGE}s — Zeek may be idle"
            fi
        else
            FAIL "${logfile}: missing from ${CURRENT}"
        fi
    done

    # Count completed daily directories
    DAILY_COUNT=$(find "$LOG_DIR" -maxdepth 1 -type d \
        -name '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]' | wc -l)
    OK "Completed daily log directories: ${DAILY_COUNT}"

    # conn.log capture rate — rows with ts newer than 5 min ago
    # Catches "Zeek process up but not capturing" (mtime alone can lie).
    # Zeek rotates conn.log hourly, so if the health check runs in the first
    # few minutes of an hour, the live file only covers a few seconds. Also
    # scan the most recent archived conn.*.log.gz so the window is faithful
    # across rotation boundaries.
    if [[ -f "${CURRENT}/conn.log" ]]; then
        FIVE_MIN_AGO=$(( $(date +%s) - 300 ))
        LIVE_CONNS=$(awk -v t="$FIVE_MIN_AGO" '!/^#/ && ($1+0) > t' \
            "${CURRENT}/conn.log" 2>/dev/null | wc -l)
        # Pull archive rows only when the live file was rotated inside the
        # window. Otherwise the live file already covers it.
        LIVE_FIRST_TS=$(awk '!/^#/{print int($1); exit}' \
            "${CURRENT}/conn.log" 2>/dev/null)
        ARCH_CONNS=0
        if [[ -n "$LIVE_FIRST_TS" && "$LIVE_FIRST_TS" -gt "$FIVE_MIN_AGO" ]]; then
            LATEST_ARCHIVE=$(ls -t "$LOG_DIR"/[0-9]*/conn.*.log.gz 2>/dev/null | head -1)
            if [[ -n "$LATEST_ARCHIVE" ]]; then
                ARCH_CONNS=$(zcat "$LATEST_ARCHIVE" 2>/dev/null \
                    | awk -v t="$FIVE_MIN_AGO" '!/^#/ && ($1+0) > t' | wc -l)
            fi
        fi
        RECENT_CONNS=$(( LIVE_CONNS + ARCH_CONNS ))
        if [[ "$RECENT_CONNS" -gt 10 ]]; then
            OK "Capture rate: ${RECENT_CONNS} conn rows in last 5 min"
        elif [[ "$RECENT_CONNS" -gt 0 ]]; then
            WARN "Capture rate: only ${RECENT_CONNS} conn rows in last 5 min — light traffic or partial capture"
        else
            FAIL "Capture rate: 0 conn rows in last 5 min — Zeek may be up but not capturing"
        fi
    fi
else
    FAIL "Zeek current log directory not found: $CURRENT"
fi

# ── 5. RITA / ClickHouse data ─────────────────────────────────────────────────
section "RITA / ClickHouse"

if [[ -x /usr/local/bin/rita ]]; then
    OK "RITA binary: present  (/usr/local/bin/rita)"

    # Load env for ClickHouse connection
    [[ -f /etc/rita/env ]] && source /etc/rita/env
    export DB_ADDRESS="${DB_ADDRESS:-localhost:9000}"
    export CLICKHOUSE_USERNAME="${CLICKHOUSE_USERNAME:-default}"
    export CLICKHOUSE_PASSWORD="${CLICKHOUSE_PASSWORD:-}"

    # rita needs to run from /etc/rita so it finds its .env file
    # rita list outputs a box-drawing table; extract dataset names from column 2
    if [[ "$CH_IN_MAINTENANCE" == "1" ]]; then
        RITA_LIST=""
        WARN "RITA datasets: check skipped (weekly archive in progress)"
        DB_COUNT=-1
    else
        RITA_LIST=$(cd /etc/rita && rita list 2>/dev/null | awk -F'│' '/beaconbutty_/ {gsub(/ /,"",$2); print $2}')
        DB_COUNT=$(echo "$RITA_LIST" | grep -c "beaconbutty_" || true)
    fi
    if [[ "$DB_COUNT" -gt 0 ]]; then
        LATEST_DB=$(echo "$RITA_LIST" | sort | tail -1)
        OK "RITA datasets: ${DB_COUNT}  (latest: ${LATEST_DB})"
    elif [[ "$DB_COUNT" -eq 0 ]]; then
        WARN "RITA datasets: none yet — run rita-analyze.sh after Zeek logs accumulate"
    fi
else
    FAIL "RITA binary not found at /usr/local/bin/rita"
fi

# ClickHouse query probe — "service up" is not the same as "actually responsive"
if [[ "$CH_IN_MAINTENANCE" == "1" ]]; then
    WARN "ClickHouse query probe: skipped (weekly archive in progress)"
elif command -v clickhouse-client &>/dev/null; then
    CH_ARGS=(--user="${CLICKHOUSE_USERNAME:-default}")
    [[ -n "${CLICKHOUSE_PASSWORD:-}" ]] && CH_ARGS+=(--password="$CLICKHOUSE_PASSWORD")
    CH_PROBE=$(timeout 5 clickhouse-client "${CH_ARGS[@]}" -q "SELECT 1" 2>/dev/null)
    if [[ "$CH_PROBE" == "1" ]]; then
        OK "ClickHouse query probe: responsive  (SELECT 1 OK)"
    else
        FAIL "ClickHouse query probe: unresponsive — server may be wedged"
        send_alert service_down high bb0 "ClickHouse not responding to SELECT 1"
    fi
fi

# ClickHouse data size
CH_SIZE=$(du -sh /var/lib/clickhouse 2>/dev/null | cut -f1 || echo "unknown")
OK "ClickHouse data: ${CH_SIZE}"

# ── 6. Suricata IDS ───────────────────────────────────────────────────────────
section "Suricata IDS"

SURICATA_LOG_DIR="/var/log/suricata"

if ! command -v suricata &>/dev/null; then
    MEM_TOTAL_MB=$(awk '/MemTotal/ {printf "%.0f", $2/1024}' /proc/meminfo)
    if [[ "$MEM_TOTAL_MB" -lt 6000 ]]; then
        OK "Suricata: not installed  (4 GB Pi — requires 8 GB)"
    else
        WARN "Suricata: not installed  (run: sudo ./scripts/08_install_suricata.sh)"
    fi
else
    check_service suricata "Suricata" alert

    # stats.log is rewritten every 60s regardless of traffic — the reliable capture-liveness
    # signal. eve.json now carries only alert/anomaly events (trimmed 2026-05-15), so a stale
    # eve.json just means a quiet network, not a Suricata failure.
    STATS_LOG="${SURICATA_LOG_DIR}/stats.log"
    if [[ -f "$STATS_LOG" ]]; then
        STATS_AGE=$(( $(date +%s) - $(stat -c %Y "$STATS_LOG") ))
        if [[ "$STATS_AGE" -lt 180 ]]; then
            OK "Capture: active  (stats.log updated ${STATS_AGE}s ago)"
        else
            WARN "Capture: stats.log not updated in ${STATS_AGE}s — Suricata may not be capturing"
        fi
    else
        WARN "stats.log not found — Suricata may still be starting"
    fi

    EVE_JSON="${SURICATA_LOG_DIR}/eve.json"
    if [[ -f "$EVE_JSON" ]]; then
        EVE_SIZE=$(du -sh "$EVE_JSON" 2>/dev/null | cut -f1)
        EVE_AGE=$(( $(date +%s) - $(stat -c %Y "$EVE_JSON") ))
        OK "eve.json: ${EVE_SIZE}  (last alert/anomaly ${EVE_AGE}s ago)"
        TODAY_DATE=$(date +%m/%d/%Y)
        FAST_LOG="${SURICATA_LOG_DIR}/fast.log"
        TODAY_ALERTS=$(grep -c "^${TODAY_DATE}" "$FAST_LOG" 2>/dev/null) || TODAY_ALERTS=0
        HIGH_PRI=$(grep "^${TODAY_DATE}" "$FAST_LOG" 2>/dev/null | grep -c '\[Priority: [12]\]') || HIGH_PRI=0
        if [[ "$HIGH_PRI" -gt 0 ]]; then
            WARN "Today's alerts: ${TODAY_ALERTS}  (${HIGH_PRI} high-priority P1/P2 — review: sudo tail -f ${FAST_LOG})"
        else
            OK "Today's alerts: ${TODAY_ALERTS}  (no high-priority alerts)"
        fi
    else
        WARN "eve.json not found — Suricata may still be starting"
    fi

    if [[ -f /var/lib/suricata/rules/suricata.rules ]]; then
        RULE_COUNT=$(grep -c '^alert' /var/lib/suricata/rules/suricata.rules 2>/dev/null) || RULE_COUNT=0
        RULE_AGE_DAYS=$(( ( $(date +%s) - $(stat -c %Y /var/lib/suricata/rules/suricata.rules) ) / 86400 ))
        OK "Rules: ${RULE_COUNT} active  (updated ${RULE_AGE_DAYS}d ago)"
    else
        WARN "Rule file not found — run: sudo suricata-update"
    fi
fi

# ── 7. Systemd timers ─────────────────────────────────────────────────────────
section "Systemd Timers"

check_timer() {
    local name="$1" label="$2"
    if systemctl is-enabled --quiet "${name}.timer" 2>/dev/null; then
        local next
        next=$(systemctl list-timers "${name}.timer" --no-legend 2>/dev/null \
            | awk '{print $1, $2}' | head -1)
        OK "${label}: enabled  (next: ${next:-unknown})"
    else
        WARN "${label}: timer not enabled"
    fi
}

check_timer rita-analyze              "RITA analyse (hourly)"
check_timer beacon-report             "Beacon report (07:00)"
check_timer beaconbutty-housekeeping  "Housekeeping (08:00)"
check_timer beaconbutty-health        "Health check (09:30)"
check_timer wan-watchdog              "WAN watchdog (1 min)"

if command -v suricata &>/dev/null; then
    check_timer suricata-update "Suricata rule update (06:00)"
fi

# ── 7.5 Reboot readiness ──────────────────────────────────────────────────────
# Catch latent failures that wouldn't show up as a live-service problem but
# would block the next restart. The 2026-05-12 dnsmasq incident — a .bak file
# left in /etc/dnsmasq.d/ took the LAN offline at the next reboot — is the
# motivating case. See obsidian/.../Glob-Parsed Config Directories.md.
section "Reboot Readiness"

# Daemon pre-start validators: would the service come back on next boot?
if [[ -x /usr/share/dnsmasq/systemd-helper ]]; then
    if /usr/share/dnsmasq/systemd-helper checkconfig >/dev/null 2>&1; then
        OK "dnsmasq: config would start cleanly"
    else
        FAIL "dnsmasq: config would FAIL on next boot — run: sudo /usr/share/dnsmasq/systemd-helper checkconfig"
        send_alert config_invalid high bb0 "dnsmasq config invalid — would fail to start on reboot"
    fi
fi
if command -v logrotate &>/dev/null; then
    if logrotate -d /etc/logrotate.conf >/dev/null 2>&1; then
        OK "logrotate: config parses cleanly"
    else
        FAIL "logrotate: config has errors — run: sudo logrotate -d /etc/logrotate.conf"
    fi
fi
if command -v visudo &>/dev/null; then
    if visudo -cqf /etc/sudoers >/dev/null 2>&1; then
        OK "sudoers: config parses cleanly"
    else
        FAIL "sudoers: config has errors — run: sudo visudo -c"
    fi
fi

# Sweep glob-everything .d/ directories for stray backup-style files that
# daemons silently parse (filename suffix doesn't protect — see incident).
STRAY=()
for d in /etc/dnsmasq.d /etc/logrotate.d /etc/apt/apt.conf.d /etc/sudoers.d /etc/cron.d; do
    [[ -d "$d" ]] || continue
    while IFS= read -r f; do STRAY+=("$f"); done < <(
        find "$d" -maxdepth 1 -type f \
            \( -name '*.bak' -o -name '*.bak.*' -o -name '*.old' -o -name '*.orig' \
               -o -name '*.save' -o -name '*~' -o -name '*.disabled' \
               -o -name '*.dpkg-old' -o -name '*.dpkg-dist' -o -name '*.dpkg-new' \
               -o -name '*.ucf-old' -o -name '*.ucf-dist' -o -name '*.ucf-new' \) \
            2>/dev/null
    )
done
if (( ${#STRAY[@]} == 0 )); then
    OK "no stray .bak/.old/.dpkg-* files in glob-parsed config dirs"
else
    # Auto-quarantine: move each stray OUT of the parse path so daemons can't
    # reload it at restart (root-cause was an 18-day-dormant dnsmasq .bak that
    # broke DHCP/DNS at reboot — incident 2026-05-12).
    QUARANTINE_TS=$(date -u +%Y%m%dT%H%M%SZ)
    QUARANTINE_BASE="/var/lib/beaconbutty/config-quarantine/${QUARANTINE_TS}"
    install -d -m 0700 "$QUARANTINE_BASE" 2>/dev/null || true
    MOVED=()
    FAILED=()
    for f in "${STRAY[@]}"; do
        dest="${QUARANTINE_BASE}${f}"
        if install -d -m 0700 "$(dirname "$dest")" 2>/dev/null && mv -- "$f" "$dest" 2>/dev/null; then
            FAIL "stray config artefact: $f — quarantined to $dest"
            MOVED+=("${f}→${dest}")
        else
            FAIL "stray config artefact: $f — quarantine move FAILED, manual cleanup required"
            FAILED+=("$f")
        fi
    done
    if (( ${#MOVED[@]} > 0 )); then
        # Join with "; " for human-readable detail (IFS joins on first byte only).
        MOVED_LIST=""
        for m in "${MOVED[@]}"; do
            MOVED_LIST+="${MOVED_LIST:+; }${m}"
        done
        send_alert config_stray_files high bb0 "${#MOVED[@]} stray file(s) quarantined: ${MOVED_LIST}"
    fi
    if (( ${#FAILED[@]} > 0 )); then
        send_alert config_stray_files high bb0 "${#FAILED[@]} stray file(s) — quarantine FAILED, manual cleanup: ${FAILED[*]}"
    fi
fi

# ── 8. Recent log activity ────────────────────────────────────────────────────
section "Recent Activity"

ANALYZE_LOG="/var/log/beaconbutty/analyze.log"
if [[ -f "$ANALYZE_LOG" ]]; then
    LAST_RUN=$(grep "rita-analyze started" "$ANALYZE_LOG" 2>/dev/null | tail -1 \
        | grep -oP '\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}' || echo "never")
    OK "Last RITA analyse: $LAST_RUN"

    # Age of the last *successful* import. rita-analyze.sh only prints
    # "=== done:" if it ran end-to-end without dying — a mid-flight
    # ClickHouse memory error (or any other fatal exit) suppresses it.
    # The hourly timer means a healthy system has a done-marker every hour;
    # gaps point at silent breakage that "last attempt" timestamps miss.
    LAST_DONE=$(grep "^=== done:" "$ANALYZE_LOG" 2>/dev/null | tail -1 \
        | grep -oP '\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}' || true)
    if [[ -n "$LAST_DONE" ]]; then
        LAST_DONE_SEC=$(date -d "$LAST_DONE" +%s 2>/dev/null || echo 0)
        if [[ "$LAST_DONE_SEC" -gt 0 ]]; then
            AGE_SEC=$(( $(date +%s) - LAST_DONE_SEC ))
            AGE_MIN=$(( AGE_SEC / 60 ))
            if (( AGE_SEC >= 21600 )); then
                FAIL "RITA last successful import: ${AGE_MIN} min ago — hourly timer broken for ≥6h"
            elif (( AGE_SEC >= 5400 )); then
                WARN "RITA last successful import: ${AGE_MIN} min ago — at least one hourly run failed"
            else
                OK "RITA last successful import: ${AGE_MIN} min ago"
            fi
        fi
    else
        WARN "No '=== done:' marker found in $ANALYZE_LOG — rita-analyze.sh has not completed a run"
    fi

    # Check if the service is sitting in a failed state and why.
    #
    # Scope the diagnosis to the LAST RUN only, and let a real error outrank the
    # benign "already imported" message. One run walks every retained Zeek day,
    # so a benign line for an early dataset sits in the same tail as a hard
    # failure on a later one. A flat `tail -30 | grep benign` therefore reported
    # "cause is benign" while new-day database creation was hard-failing
    # (2026-07-24: ClickHouse 26.7's AggregatingMergeTree dimension guard).
    if systemctl is-failed --quiet rita-analyze.service 2>/dev/null; then
        LAST_RUN=$(tac "$ANALYZE_LOG" 2>/dev/null | sed '/^=== rita-analyze started:/q' | tac)
        if echo "$LAST_RUN" | grep -q 'ERR'; then
            # Surface RITA's own "[!] ..." summary line; strip ANSI/CR and cap length
            RITA_ERR=$(echo "$LAST_RUN" | grep '\[!\]' \
                | grep -v 'all files were previously imported' | head -1 \
                | tr -d '\r' | sed 's/\x1b\[[0-9;]*m//g; s/^[[:space:]]*//')
            if [[ -n "$RITA_ERR" ]]; then
                FAIL "rita-analyze.service: last run failed — ${RITA_ERR:0:160}"
            else
                FAIL "rita-analyze.service: last run failed — check $ANALYZE_LOG"
            fi
        elif echo "$LAST_RUN" | grep -q "all files were previously imported"; then
            WARN "rita-analyze.service: failed state — cause is benign (all files already imported); rita-analyze.sh has been fixed to exit 0 in this case"
        else
            FAIL "rita-analyze.service: last run failed — check $ANALYZE_LOG"
        fi
    fi
else
    WARN "RITA analyse log not found — has rita-analyze.sh run yet?"
fi

for _svc in beacon-report beaconbutty-housekeeping beaconbutty-backup; do
    if systemctl is-failed --quiet "${_svc}.service" 2>/dev/null; then
        FAIL "${_svc}.service: last run failed — check: journalctl -u ${_svc}.service -n 50"
    fi
done

REPORT_COUNT=$(find /var/lib/beaconbutty/reports -name "beacon-report-*.txt" 2>/dev/null | wc -l)
if [[ "$REPORT_COUNT" -gt 0 ]]; then
    LATEST_REPORT=$(find /var/lib/beaconbutty/reports -name "beacon-report-*.txt" \
        | sort | tail -1)
    OK "Beacon reports: ${REPORT_COUNT}  (latest: $(basename "$LATEST_REPORT"))"
else
    WARN "No beacon reports yet — generated daily at 07:00"
fi

# Backup freshness — daily config snapshot (02:00)
BACKUP_DIR="/var/lib/beaconbutty/backups"
LATEST_BACKUP=$(find "$BACKUP_DIR" -maxdepth 1 -name "config-*.tar.gz" 2>/dev/null \
    | sort | tail -1)
if [[ -n "$LATEST_BACKUP" ]]; then
    BACKUP_AGE_SEC=$(( $(date +%s) - $(stat -c %Y "$LATEST_BACKUP") ))
    BACKUP_AGE_DAYS=$(( BACKUP_AGE_SEC / 86400 ))
    BACKUP_NAME=$(basename "$LATEST_BACKUP")
    if [[ "$BACKUP_AGE_DAYS" -lt 1 ]]; then
        AGE_STR="$(( BACKUP_AGE_SEC / 3600 ))h"
    else
        AGE_STR="${BACKUP_AGE_DAYS}d"
    fi
    if [[ "$BACKUP_AGE_DAYS" -le 1 ]]; then
        OK "Latest backup: ${BACKUP_NAME}  (${AGE_STR} old)"
    elif [[ "$BACKUP_AGE_DAYS" -le 3 ]]; then
        WARN "Latest backup: ${BACKUP_NAME}  (${AGE_STR} old — timer may be stuck)"
    else
        FAIL "Latest backup: ${BACKUP_NAME}  (${AGE_STR} old — backups not running)"
    fi
else
    WARN "No backups found in ${BACKUP_DIR}"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
if [[ "$JSON_MODE" == "0" ]]; then
    echo ""
    echo "────────────────────────────────────────────────────"
    if [[ "$FAILURES" -eq 0 && "$WARNINGS" -eq 0 ]]; then
        echo -e "${GREEN}${BOLD}All checks passed.${RESET}"
    elif [[ "$FAILURES" -eq 0 ]]; then
        echo -e "${YELLOW}${BOLD}${WARNINGS} warning(s), no failures.${RESET}"
    else
        echo -e "${RED}${BOLD}${FAILURES} failure(s), ${WARNINGS} warning(s).${RESET}"
    fi
    echo ""
fi

# ── Catch-all alert (only from scheduled timer, not interactive/webapp runs) ──
if [[ "$SEND_ALERTS" == "1" && "$FAILURES" -gt 0 ]]; then
    send_alert health_check_fail high bb0 \
        "Health check: ${FAILURES} failure(s), ${WARNINGS} warning(s) — review the Health page"
fi

# ── JSON output ───────────────────────────────────────────────────────────────
if [[ "$JSON_MODE" == "1" ]]; then
    python3 - "$JSON_TMP" "$FAILURES" "$WARNINGS" <<'PY'
import json, sys
from datetime import datetime
tmp, failures, warnings = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
sections_map = {}
order = []
with open(tmp) as f:
    for line in f:
        parts = line.rstrip("\n").split("\t", 2)
        if len(parts) != 3:
            continue
        sec, status, msg = parts
        if sec not in sections_map:
            sections_map[sec] = []
            order.append(sec)
        sections_map[sec].append({"status": status, "message": msg})
out = {
    "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
    "failures": failures,
    "warnings": warnings,
    "sections": [{"name": s, "checks": sections_map[s]} for s in order],
}
print(json.dumps(out, indent=2))
PY
fi

exit $(( FAILURES > 0 ? 1 : 0 ))
