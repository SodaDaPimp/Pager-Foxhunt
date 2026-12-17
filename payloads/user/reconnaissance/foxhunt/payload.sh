#!/bin/bash
# Title: Foxhunt
# Description: Hot-or-cold finder for a Wi-Fi AP or client, a Bluetooth device, or Bluetooth trackers (AirTag / Find My, Tile, SmartTag, Google Find Hub)
# Author: SodaDaPimp
# Version: 1.0
# Category: reconnaissance
#
# Launch it three ways:
#   Payloads > reconnaissance > Foxhunt      menu: Wi-Fi (Recon list or typed MAC) or Bluetooth
#   Recon > an access point > Foxhunt        hunts that AP straight away
#   Recon > a client > Foxhunt               hunts that client straight away
#
# While hunting: A or B stops. In tracker mode any other button jumps to the next tracker.
# Run "Foxhunt Setup" once first: it installs the Bluetooth tools and adds a USB radio to PineAP.

# ---------------- settings you can change ----------------
WIFI_STEPS=(-45 -55 -67 -78)   # Wi-Fi dBm for BURNING / HOT / WARM / COOL (weaker than the last = COLD)
BLE_STEPS=(-58 -67 -76 -86)    # the same for Bluetooth, which transmits much weaker
RENDER_MS=400                  # how often the reading line updates
WIFI_LOST_MS=4000              # no packets for this long = "searching"
BLE_LOST_MS=9000               # an AirTag away from its owner only advertises every ~2 s
TREND_DB=2                     # change in dB needed to call it WARMER or COLDER
BLE_SCAN_SECS="${FOXHUNT_SCAN_SECS:-12}"   # how long "BLE: scan & pick" listens
BT_IFACE="${FOXHUNT_BT_IFACE:-hci0}"
RUN="${FOXHUNT_RUN:-/tmp/foxhunt}"
INPUT_DEV="${FOXHUNT_INPUT:-/dev/input/event0}"
CFG="foxhunt"
HAK5_LIB="${FOXHUNT_HAK5_LIB:-/lib/hak5/commands.sh}"   # gives HAK5_API_POST for the LED bar graph
# ----------------------------------------------------------

LEVEL_NAME=("SEARCHING" "COLD" "COOL" "WARM" "HOT" "BURNING HOT")
LEVEL_COLOR=("" "blue" "cyan" "yellow" "orange" "red")
CLICK=("" "c1:d=32,o=4,b=200:c" "c2:d=32,o=5,b=200:c" "c3:d=32,o=5,b=200:g" "c4:d=32,o=6,b=200:c" "c5:d=32,o=7,b=200:c")
CLICK_GAP=(0 1600 1000 600 330 170)

# ================= awk programs (busybox awk safe) =================

# tcpdump -e line -> signal in dBm. The first "-NNdBm signal" is the combined value.
# A busy target can send hundreds of frames a second; pass up to 8 a second and average
# the rest, so the hunt loop never falls behind. (srand() returns the previous seed,
# so calling it twice gives the current second without a clock function.)
WIFI_AWK='
function emit(v,   t) {
    t = srand(); t = srand()
    if (t != sec) { if (acc_n) { print int(acc / acc_n); fflush() } sec = t; shown = 0; acc = 0; acc_n = 0 }
    if (shown < 8) { print v; fflush(); shown++ } else { acc += v; acc_n++ }
}
{ for (i = 1; i < NF; i++) if ($i ~ /^-[0-9]+dBm$/ && $(i + 1) == "signal") { v = $i; sub(/dBm/, "", v); emit(v + 0); break } }'

# btmon text -> "ADDR RSSI KIND LABEL" per advertising report.
# Handles legacy reports (signal printed after the data) and extended reports
# (signal printed before the data), and both btmon hex styles ("Data: 10ab.." and "Data[25]:").
# Apple data is decoded by btmon, so Find My shows up as "Company: Apple, Inc. (76)" then
# "Type: Unknown (18)"; the raw bytes 4c 00 12 never appear in its output.
BLE_AWK='
function reset() { addr = ""; rssi = ""; apple = 0; fm = 0; fmlen = -1; want = ""; tile = 0; stag = 0; gfh = ""; name = ""; comp = "" }
function after(s, label,   p) { p = index(s, label); return (p ? substr(s, p + length(label)) : "") }
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function kind(   k) {
    k = ""
    if (fm) k = (fmlen >= 20 ? "findmy_lost" : "findmy_near")
    else if (gfh == "41") k = "findhub_lost"
    else if (gfh == "40") k = "findhub"
    else if (tile) k = "tile"
    else if (stag) k = "smarttag"
    return k
}
function out(k, lab) { printf "%s %s %s %s\n", addr, rssi, k, lab; fflush() }
function flush(   k, lab) {
    if (addr != "" && rssi != "") {
        k = kind()
        if (mode == "mac") { if (addr == target) out(k == "" ? "mac" : k, "") }
        else if (mode == "lost") { if (k == "findmy_lost" || k == "findhub_lost" || k == "tile" || k == "smarttag") out(k, "") }
        else if (mode == "trackers") { if (k != "") out(k, "") }
        else { lab = name; if (lab == "") lab = comp; out(k == "" ? "-" : k, lab) }
    }
    reset()
}
BEGIN { ESC = sprintf("%c", 27); target = toupper(target); H = "[0-9A-Fa-f][0-9A-Fa-f]"; MACRE = H ":" H ":" H ":" H ":" H ":" H; ext = 0; reset() }
END { flush() }
{ gsub(ESC "\\[[0-9;]*m", ""); gsub(/\r/, "") }
/^[<>@=]/ { flush(); ext = 0; next }
/LE Extended Advertising Report/ { ext = 1; next }
/^[ \t]*Entry [0-9]+[ \t]*$/ { flush(); next }
/Address: / && match($0, MACRE) { if (addr != "") flush(); addr = toupper(substr($0, RSTART, RLENGTH)); next }
addr == "" { next }
/RSSI: -?[0-9]+ dBm/ {
    s = after($0, "RSSI: "); split(s, f, " "); rssi = f[1] + 0
    if (!ext) flush()    # legacy report: the signal is its last line, so send it now
    next
}
/Name \(/ && /\): / { if (name == "") name = trim(after($0, "): ")); next }
/Company: / { comp = trim(after($0, "Company: ")); sub(/ \([0-9]+\)$/, "", comp); apple = ($0 ~ /\(76\)[ \t]*$/); next }
apple && /Type: .*\(18\)[ \t]*$/ { fm = 1; want = "fm"; next }
/Service Data: .*\(0xfeaa\)/ { want = "gf"; next }
/\(0xfeed\)|\(0xfeec\)/ { tile = 1 }
/\(0xfd5a\)/ { stag = 1 }
want == "gf_next" { gfh = tolower($1); want = ""; next }
want != "" && /Data\[[0-9]+]:/ {
    if (want == "fm") { s = after($0, "Data["); sub(/].*/, "", s); fmlen = s + 0; want = "" }
    else want = want "_next"
    next
}
want != "" && /Data: [0-9a-fA-F]/ {
    s = trim(after($0, "Data: "))
    if (want == "fm") { sub(/[^0-9a-fA-F].*/, "", s); fmlen = length(s) / 2 }
    else gfh = tolower(substr(s, 1, 2))
    want = ""; next
}
'

# "_pineap RECON ... format=json" -> value of KEY inside the object whose "mac" is TARGET.
JSON_GET_AWK='
BEGIN { RS = "\001"; target = toupper(target) }
{
    n = split($0, parts, "\"mac\":\"")
    for (i = 2; i <= n; i++) {
        if (toupper(substr(parts[i], 1, 17)) != target) continue
        c = parts[i]
        if (match(c, "\"" key "\": *\"[^\"]*\"")) { s = substr(c, RSTART, RLENGTH); sub(/^"[^"]*": *"/, "", s); sub(/"$/, "", s); print s; exit }
        if (match(c, "\"" key "\": *-?[0-9]+")) { s = substr(c, RSTART, RLENGTH); sub(/^"[^"]*": */, "", s); print s; exit }
        exit
    }
}'

# "_pineap RECON APS format=json" -> "signal|channel|mac|ssid" per access point.
AP_LIST_AWK='
BEGIN { RS = "\001"; H = "[0-9A-Fa-f][0-9A-Fa-f]"; MACRE = "^" H ":" H ":" H ":" H ":" H ":" H "$" }
{
    n = split($0, parts, "\"mac\":\"")
    for (i = 2; i <= n; i++) {
        c = parts[i]; mac = substr(c, 1, 17)
        if (mac !~ MACRE) continue
        ssid = ""; ch = 0; sig = -100
        if (match(c, /"ssid": *"[^"]*"/)) { s = substr(c, RSTART, RLENGTH); sub(/^"ssid": *"/, "", s); sub(/"$/, "", s); ssid = s }
        if (match(c, /"channel": *[0-9]+/)) { s = substr(c, RSTART, RLENGTH); sub(/[^0-9]*/, "", s); ch = s + 0 }
        if (match(c, /"signal": *-?[0-9]+/)) { s = substr(c, RSTART, RLENGTH); sub(/^"signal": */, "", s); sig = s + 0 }
        print sig "|" ch "|" toupper(mac) "|" ssid
    }
}'

# ================= small helpers =================

have() { command -v "$1" >/dev/null 2>&1; }

say() {  # say [color] text
    if [ $# -ge 2 ]; then
        if have LOG; then LOG "$1" "$2"; else echo "$2"; fi
    else
        if have LOG; then LOG "$1"; else echo "$1"; fi
    fi
}

fail() {
    have ERROR_DIALOG && ERROR_DIALOG "$1" >/dev/null 2>&1
    say red "$1"
}

now_ms() {
    local up s f
    read -r up _ < /proc/uptime
    s=${up%%.*}; f=${up#*.}
    [ "$f" = "$up" ] && f=0
    f="${f}000"; f=${f:0:3}
    NOW=$(( 10#$s * 1000 + 10#$f ))
}

cfg_get() { have PAYLOAD_GET_CONFIG && PAYLOAD_GET_CONFIG "$CFG" "$1" 2>/dev/null; }
cfg_set() { have PAYLOAD_SET_CONFIG && PAYLOAD_SET_CONFIG "$CFG" "$1" "$2" >/dev/null 2>&1; }

valid_mac() { [[ "$1" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]; }

# pick "Title" item... -> sets PICKED; returns 1 when cancelled
pick() {
    local title="$1" choice n i
    shift
    local items=("$@")
    PICKED=""
    if have LIST_PICKER; then
        choice=$(LIST_PICKER "$title" "${items[@]}" "${items[0]}") || return 1
        for i in "${items[@]}"; do
            if [ "$i" = "$choice" ]; then PICKED=$choice; return 0; fi
        done
        return 1
    fi
    # older firmware without LIST_PICKER: numbered list + NUMBER_PICKER
    say "$title"
    for i in "${!items[@]}"; do say "$((i + 1)). ${items[$i]}"; done
    n=$(NUMBER_PICKER "$title (1-${#items[@]})" 1) || return 1
    [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -ge 1 ] && [ "$n" -le "${#items[@]}" ] || return 1
    PICKED=${items[$((n - 1))]}
}

ask_mac() {  # ask_mac "Prompt" default -> sets PICKED (upper case)
    local m
    PICKED=""
    m=$(MAC_PICKER "$1" "${2:-DE:AD:BE:EF:CA:FE}") || return 1
    m=$(printf '%s' "$m" | tr 'a-f' 'A-F' | tr -d ' \r\n')
    valid_mac "$m" || { fail "Not a MAC address: $m"; return 1; }
    PICKED=$m
}

kill_tree() {
    local pid=$1 kid
    [ -n "$pid" ] || return 0
    if have pgrep; then
        for kid in $(pgrep -P "$pid" 2>/dev/null); do kill_tree "$kid"; done
    fi
    kill "$pid" 2>/dev/null
}

# stock OpenWrt busybox has pgrep but not pkill
kill_matching() {
    if have pkill; then
        pkill -f "$1" 2>/dev/null
    elif have pgrep; then
        local p
        for p in $(pgrep -f "$1" 2>/dev/null); do [ "$p" != $$ ] && kill "$p" 2>/dev/null; done
    fi
    return 0
}

# stock OpenWrt busybox has no timeout either (and its sleep may take whole seconds only):
# run "$@" for at most $1 seconds
run_for() {
    local secs=$1 p n=0 step=0.1 steps
    shift
    if have timeout; then timeout "$secs" "$@"; return; fi
    sleep 0.01 2>/dev/null || step=1
    steps=$secs; [ "$step" = 1 ] || steps=$((secs * 10))
    "$@" &
    p=$!
    while kill -0 "$p" 2>/dev/null && [ "$n" -lt "$steps" ]; do sleep "$step"; n=$((n + 1)); done
    if kill -0 "$p" 2>/dev/null; then kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; return 124; fi
    wait "$p"
}

saved_mac() { local m; m=$(cfg_get "$1"); valid_mac "$m" && echo "$m"; }

kind_name() {
    case "$1" in
        findmy_lost)  KN="AirTag/FindMy (away from owner)" ;;
        findmy_near)  KN="FindMy (owner nearby)" ;;
        findhub_lost) KN="Google FindHub (away from owner)" ;;
        findhub)      KN="Google FindHub" ;;
        tile)         KN="Tile" ;;
        smarttag)     KN="Samsung SmartTag" ;;
        *)            KN="$1" ;;
    esac
}

# ================= LEDs and sound =================

LED_NOW=""; LED_AT=0; LED_MODE=""
led_raw() {  # led_raw <how many lit> <"r,g,b"> <on ms> <off ms>
    local n=$1 rgb=$2 i leds=""
    for i in 1 2 3 4; do
        if [ "$i" -le "$n" ]; then leds="$leds\"$i\":[$rgb]"; else leds="$leds\"$i\":[false,false,false]"; fi
        [ "$i" -lt 4 ] && leds="$leds,"
    done
    HAK5_API_POST "system/led" "{\"color\":\"custom\",\"raw_pattern\":[{\"onms\":$3,\"offms\":$4,\"next\":false,\"rgb\":{$leds}}]}" >/dev/null 2>&1
}

led_level() {  # off | 0 searching | 1 cold .. 5 burning
    [ "$LED_NOW" = "$1" ] && return 0
    LED_NOW=$1; LED_AT=$NOW
    if [ -z "$LED_MODE" ]; then
        LED_MODE=simple
        if [ -f "$HAK5_LIB" ]; then
            . "$HAK5_LIB" >/dev/null 2>&1
            # in case the library changed shell options or traps, put ours back
            set +e +u
            trap cleanup EXIT
            trap 'exit 0' INT TERM
            have HAK5_API_POST && LED_MODE=api
        fi
    fi
    if [ "$LED_MODE" = api ]; then
        # the D-pad LEDs work as a bar graph: more lit = closer
        case "$1" in
            off) led_raw 0 false,false,false 100 0 ;;
            0) led_raw 1 true,false,true 300 700 ;;
            1) led_raw 1 false,false,true 5000 0 ;;
            2) led_raw 2 false,true,true 5000 0 ;;
            3) led_raw 3 true,true,false 5000 0 ;;
            4) led_raw 4 true,false,false 5000 0 ;;
            5) led_raw 4 true,false,false 120 120 ;;
        esac
    elif have LED; then
        case "$1" in
            off) LED OFF ;; 0) LED MAGENTA SLOW ;; 1) LED BLUE ;; 2) LED CYAN ;;
            3) LED YELLOW ;; 4) LED RED ;; 5) LED RED VERYFAST ;;
        esac >/dev/null 2>&1
    fi
}

RT_PID=""
beep() {
    [ "$SOUND" = 1 ] && have RINGTONE || return 0
    if [ -n "$RT_PID" ] && kill -0 "$RT_PID" 2>/dev/null; then return 0; fi
    RINGTONE "$1" >/dev/null 2>&1 &
    RT_PID=$!
}

buzz() { have VIBRATE && { VIBRATE "$1" >/dev/null 2>&1 & } ; }

# ================= hot / cold meter =================

reset_meter() {
    EMA10=""; HIST=(); WIN_SUM=0; WIN_N=0; LEVEL=0; BEST=-999; HAVE_SIGNAL=0; LAST_RENDER=0; NEXT_CLICK=0
}

add_sample() {
    [[ "$1" =~ ^-?[0-9]+$ ]] || return 0
    [ "$1" -ge 0 ] && return 0      # 0 or above is not a real reading
    [ "$1" -lt -105 ] && return 0   # below any radio's sensitivity: a "no signal" filler value
    WIN_SUM=$((WIN_SUM + $1)); WIN_N=$((WIN_N + 1))
    LAST_SAMPLE=$NOW; SAMPLES=$((SAMPLES + 1))
    if [ "$HAVE_SIGNAL" = 0 ]; then
        HAVE_SIGNAL=1
        if [ "$EVER_HEARD" = 1 ]; then say green "Signal back"; else say green "Got it! $1 dBm"; beep xp; fi
        EVER_HEARD=1
    fi
}

render() {
    local avg=$((WIN_SUM / WIN_N)) v lvl old trend="" n bar line
    WIN_SUM=0; WIN_N=0; LAST_RENDER=$NOW
    if [ -z "$EMA10" ]; then EMA10=$((avg * 10)); else EMA10=$(( (EMA10 * 6 + avg * 10 * 4) / 10 )); fi
    v=$(( (EMA10 - 5) / 10 ))

    lvl=1
    if   [ "$v" -ge "${STEPS[0]}" ]; then lvl=5
    elif [ "$v" -ge "${STEPS[1]}" ]; then lvl=4
    elif [ "$v" -ge "${STEPS[2]}" ]; then lvl=3
    elif [ "$v" -ge "${STEPS[3]}" ]; then lvl=2
    fi

    # trend: compare with the reading about 1.6 s ago
    if [ "${#HIST[@]}" -ge 4 ]; then
        old=${HIST[0]}
        if   [ $((v - old)) -ge "$TREND_DB" ]; then trend="WARMER"
        elif [ $((old - v)) -ge "$TREND_DB" ]; then trend="colder"
        else trend="-"
        fi
        HIST=("${HIST[@]:1}")
    fi
    HIST+=("$v")

    [ "$v" -gt "$BEST" ] && BEST=$v

    if [ "$lvl" != "$LEVEL" ]; then
        LEVEL=$lvl
        led_level "$lvl"
        say "${LEVEL_COLOR[$lvl]}" ">> ${LEVEL_NAME[$lvl]} <<  best $BEST"
        NEXT_CLICK=0
        [ "$lvl" = 5 ] && buzz 120
    fi

    n=$(( (v + 95) / 5 )); [ "$n" -lt 0 ] && n=0; [ "$n" -gt 12 ] && n=12
    printf -v bar '%*s' "$n" ''; bar=${bar// /#}
    printf -v line '%s%*s' "$bar" $((12 - n)) ''; bar=${line// /-}
    printf -v line '%4d [%s] %s' "$v" "$bar" "$trend"
    say "${LEVEL_COLOR[$lvl]}" "$line"
}

went_quiet() {
    HAVE_SIGNAL=0; LEVEL=0; EMA10=""; HIST=(); WIN_SUM=0; WIN_N=0
    led_level 0
    say "Lost it - searching... (best was $BEST)"
    LAST_WAIT_MSG=$NOW
}

# ================= Bluetooth tracker lock-on =================

declare -A TR_SEEN TR_RSSI TR_KIND
LOCK=""; TR_TICK=0; TR_NEAR=-1

handle_tracker() {  # addr rssi kind
    local a=$1
    if [ -z "${TR_SEEN[$a]}" ]; then
        kind_name "$3"; say "Heard: $KN $2 dBm"
    fi
    TR_SEEN[$a]=$NOW; TR_RSSI[$a]=$2; TR_KIND[$a]=$3
    [ "$a" = "$LOCK" ] && add_sample "$2"
}

lock_on() {  # addr why
    local old=$LOCK
    LOCK=$1
    reset_meter
    EVER_HEARD=0
    kind_name "${TR_KIND[$1]}"
    if [ "$2" = relock ] && [ -n "$old" ]; then
        say yellow "Lost $old"
        say green "Locked on strongest: $KN $1 (could be the same tag after an address change)"
    else
        say green "Locked: $KN $1"
    fi
    beep getkey
    add_sample "${TR_RSSI[$1]}"
}

tracker_tick() {
    [ $((NOW - TR_TICK)) -lt 1000 ] && return 0
    TR_TICK=$NOW
    local a best="" bestr=-999 near=0 ordered i
    for a in "${!TR_SEEN[@]}"; do
        if [ $((NOW - ${TR_SEEN[$a]})) -gt 120000 ]; then
            unset "TR_SEEN[$a]" "TR_RSSI[$a]" "TR_KIND[$a]"; continue
        fi
        [ $((NOW - ${TR_SEEN[$a]})) -le 15000 ] && near=$((near + 1))
        if [ $((NOW - ${TR_SEEN[$a]})) -le 6000 ] && [ "${TR_RSSI[$a]}" -gt "$bestr" ]; then
            best=$a; bestr=${TR_RSSI[$a]}
        fi
    done
    if [ "$near" != "$TR_NEAR" ]; then
        TR_NEAR=$near
        [ "$near" -gt 1 ] && say "Trackers heard now: $near (any arrow = next)"
    fi

    if [ -e "$RUN/next" ]; then
        rm -f "$RUN/next"
        ordered=()
        for a in "${!TR_SEEN[@]}"; do
            [ $((NOW - ${TR_SEEN[$a]})) -le 15000 ] && ordered+=("${TR_RSSI[$a]} $a")
        done
        if [ "${#ordered[@]}" -gt 1 ]; then
            mapfile -t ordered < <(printf '%s\n' "${ordered[@]}" | sort -nr | awk '{print $2}')
            for i in "${!ordered[@]}"; do
                if [ "${ordered[$i]}" = "$LOCK" ]; then
                    lock_on "${ordered[$(( (i + 1) % ${#ordered[@]} ))]}" next
                    return 0
                fi
            done
            lock_on "${ordered[0]}" next
        else
            say "No other tracker heard right now"
        fi
        return 0
    fi

    if [ -z "$LOCK" ]; then
        [ -n "$best" ] && lock_on "$best" first
    elif [ $((NOW - ${TR_SEEN[$LOCK]:-0})) -gt $((LOST_MS + 3000)) ] && [ -n "$best" ] && [ "$best" != "$LOCK" ]; then
        lock_on "$best" relock
    fi
}

# ================= signal readers (each prints to the feed) =================

wifi_usb_reader() {  # iface mac
    exec tcpdump -l -n -e -s 256 -i "$1" "wlan addr2 $2" 2>/dev/null | awk "$WIFI_AWK"
}

run_btmon() {
    # btmon block-buffers when piped; give it a line-buffered stdout when we can
    if have stdbuf && stdbuf -oL true >/dev/null 2>&1; then
        exec stdbuf -oL btmon -i "$BT_IFACE"
    elif have script && script -q -c true /dev/null >/dev/null 2>&1; then
        exec script -q -f -c "btmon -P -i $BT_IFACE" /dev/null
    else
        exec btmon -i "$BT_IFACE"
    fi
}

ble_reader() {  # awk-mode target passive(1/0)
    local opts="--duplicates"
    [ "$3" = 1 ] && opts="--passive --duplicates"
    hcitool -i "$BT_IFACE" lescan $opts >/dev/null 2>&1 &
    run_btmon 2>/dev/null | awk -v mode="$1" -v target="$2" "$BLE_AWK"
}

# ================= radio prep =================

USB_IFACE=""
SYS_NET="${FOXHUNT_SYS_NET:-/sys/class/net}"
find_usb_iface() {
    USB_IFACE=""
    if [ -d "$SYS_NET/wlan2mon" ]; then USB_IFACE=wlan2mon; return 0; fi
    local i n
    for i in "$SYS_NET"/*; do
        n=${i##*/}
        case "$n" in wlan0*|wlan1*|lo|eth*|br-*|usb*) continue ;; esac
        [ -e "$i/phy80211" ] || continue
        if iw dev "$n" info 2>/dev/null | grep -q 'type monitor'; then USB_IFACE=$n; return 0; fi
    done
    return 1
}

usb_pin() {  # channel
    if have _pineap && _pineap INTERFACE SET "$USB_IFACE" CHANNEL "$1" >/dev/null 2>&1; then USB_PINNED=1; fi
    iw dev "$USB_IFACE" set channel "$1" >/dev/null 2>&1
}

usb_restore() {
    [ "$USB_PINNED" = 1 ] || return 0
    local hop speed
    hop=$(uci -q get "pineapd.$USB_IFACE.hop" 2>/dev/null)
    speed=$(uci -q get "pineapd.$USB_IFACE.hopspeed" 2>/dev/null)
    [ "$hop" = 0 ] || _pineap INTERFACE SET "$USB_IFACE" HOP "${speed:-fast}" >/dev/null 2>&1
    USB_PINNED=0
}

usb_sweep() {  # mac -> sets SWEEP_CH
    local ch sp=""
    SWEEP_CH=""
    say "Channel unknown - listening on each channel for 1 s..."
    have START_SPINNER && sp=$(START_SPINNER "Finding channel" 2>/dev/null)
    usb_pin 1
    for ch in 1 6 11 2 3 4 5 7 8 9 10 12 13 36 40 44 48 149 153 157 161 165 52 56 60 64 100 104 108 112 116 120 124 128 132 136 140 144; do
        iw dev "$USB_IFACE" set channel "$ch" >/dev/null 2>&1 || continue
        if run_for 1 tcpdump -c 1 -i "$USB_IFACE" "wlan addr2 $1" >/dev/null 2>&1; then
            SWEEP_CH=$ch; break
        fi
    done
    [ -n "$sp" ] && have STOP_SPINNER && STOP_SPINNER "$sp" >/dev/null 2>&1
    [ -n "$SWEEP_CH" ]
}

recon_json() { _pineap RECON "$1" limit=200 format=json 2>/dev/null; }
json_get() { printf '%s' "$1" | awk -v target="$2" -v key="$3" "$JSON_GET_AWK"; }

lookup_target() {  # mac -> FOUND_CH FOUND_IS_AP FOUND_SSID
    local aps cls ap
    FOUND_CH=""; FOUND_IS_AP=0; FOUND_SSID=""
    have _pineap || return 0
    aps=$(recon_json APS)
    if printf '%s' "$aps" | grep -qi "\"mac\":\"$1\""; then
        FOUND_IS_AP=1
        FOUND_CH=$(json_get "$aps" "$1" channel)
        FOUND_SSID=$(json_get "$aps" "$1" ssid)
    else
        cls=$(recon_json CLIENTS)
        FOUND_CH=$(json_get "$cls" "$1" channel)
        if [ -z "$FOUND_CH" ]; then
            ap=$(json_get "$cls" "$1" ap_mac)
            [ -n "$ap" ] && FOUND_CH=$(json_get "$aps" "$ap" channel)
        fi
    fi
    [[ "$FOUND_CH" =~ ^[0-9]+$ ]] && [ "$FOUND_CH" -gt 0 ] || FOUND_CH=""
}

ble_ready() {
    local t
    for t in hciconfig hcitool btmon; do
        have "$t" || { fail "Bluetooth tools missing ($t). Run Foxhunt Setup, or: opkg update && opkg install bluez-utils bluez-utils-btmon"; return 1; }
    done
    if ! hciconfig "$BT_IFACE" >/dev/null 2>&1; then
        t=$(hciconfig 2>/dev/null | grep -o '^hci[0-9]*' | head -n 1)
        [ -n "$t" ] || { fail "No Bluetooth adapter found"; return 1; }
        BT_IFACE=$t
    fi
    BLE_USED=1
    if ! { have stdbuf || have script; }; then
        say yellow "Tip: install coreutils-stdbuf (Foxhunt Setup) - without it Bluetooth readings come in bursts."
    fi
    kill_matching "hcitool -i $BT_IFACE lescan"
    hciconfig "$BT_IFACE" down 2>/dev/null
    if ! hciconfig "$BT_IFACE" up 2>/dev/null; then
        hciconfig "$BT_IFACE" reset 2>/dev/null; sleep 1
        hciconfig "$BT_IFACE" up 2>/dev/null || { fail "Could not start $BT_IFACE"; return 1; }
    fi
}

# ================= the hunt loop =================

input_watcher() {
    # A or B (BTN_A 0x130 / BTN_B 0x131) = stop; any other key press = next tracker.
    # The device stays open, so a press made while dd restarts waits in the kernel's queue
    # instead of being lost.
    local d
    exec 4<"$INPUT_DEV" || return 0
    set -f
    while :; do
        d=$(dd bs=16 count=1 <&4 2>/dev/null | hexdump -v -e '16/1 "%02x "' 2>/dev/null)
        [ -n "$d" ] || { sleep 1; continue; }
        set -- $d
        # 16-byte input_event on the Pager's 32-bit CPU: bytes 9-10 type, 11-12 code, 13 value
        [ "$9${10}" = "0100" ] && [ "${13}" = "01" ] || continue
        case "${11}${12}" in
            3001|3101) : > "$RUN/stop"; return 0 ;;
            *) : > "$RUN/next" ;;
        esac
    done
}

# helpers that outlived their reader (only by name, in case the process tree is gone)
stop_reader_leftovers() {
    [ "$BLE_USED" = 1 ] && { kill_matching "hcitool -i $BT_IFACE lescan"; kill_matching "btmon .*-i $BT_IFACE"; }
    [ "$SOURCE" = wifi ] && [ "$ANTENNA" = usb ] && [ -n "$TARGET" ] && kill_matching "wlan addr2 $TARGET"
    [ "$SOURCE" = wifi ] && [ "$ANTENNA" = internal ] && kill_matching "_pineap MONITOR"
    return 0
}

start_reader() {
    now_ms
    "${READER[@]}" > "$FEED" 2>/dev/null &
    READER_PID=$!
    READER_STARTED=$NOW
    echo "$READER_PID" >> "$RUN/kids"
}

handle_line() {
    local -a f
    case "$SOURCE" in
        wifi)
            [[ "$1" =~ ^(-[0-9]+)(\ ?dBm)?$ ]] && add_sample "${BASH_REMATCH[1]}" ;;
        ble_mac)
            read -r -a f <<< "$1"
            add_sample "${f[1]}" ;;
        ble_trk)
            read -r -a f <<< "$1"
            [[ "${f[1]}" =~ ^-[0-9]+$ ]] && handle_tracker "${f[0]}" "${f[1]}" "${f[2]}" ;;
    esac
}

tick() {
    now_ms
    [ -e "$RUN/stop" ] && return 1

    if [ $((NOW - ALIVE_AT)) -ge 1000 ]; then
        ALIVE_AT=$NOW
        if ! kill -0 "$READER_PID" 2>/dev/null; then
            wait "$READER_PID" 2>/dev/null
            if [ $((NOW - READER_STARTED)) -gt 20000 ] && [ "$RESTARTS" -lt 5 ]; then
                RESTARTS=$((RESTARTS + 1))
                say yellow "Signal reader stopped - restarting it"
                stop_reader_leftovers
                start_reader
            else
                fail "Signal reader stopped. $READER_HINT"
                return 1
            fi
        fi
    fi

    [ "$SOURCE" = ble_trk ] && tracker_tick

    if [ "$WIN_N" -gt 0 ] && [ $((NOW - LAST_RENDER)) -ge "$RENDER_MS" ]; then
        render
    fi

    if [ "$HAVE_SIGNAL" = 1 ] && [ $((NOW - LAST_SAMPLE)) -gt "$LOST_MS" ]; then
        went_quiet
    elif [ "$HAVE_SIGNAL" = 0 ] && [ $((NOW - LAST_WAIT_MSG)) -ge 5000 ]; then
        LAST_WAIT_MSG=$NOW
        if [ "$EVER_HEARD" = 1 ]; then
            say "Searching... ($(( (NOW - LAST_SAMPLE) / 1000 )) s quiet, best $BEST)"
        else
            say "Listening... $(( (NOW - HUNT_START) / 1000 )) s"
            if [ "$HINT_SHOWN" = 0 ] && [ $((NOW - HUNT_START)) -ge 20000 ]; then
                HINT_SHOWN=1; say yellow "$WAIT_HINT"
            fi
        fi
    fi

    if [ "$HAVE_SIGNAL" = 1 ] && [ "$LEVEL" -gt 0 ] && [ "$NOW" -ge "$NEXT_CLICK" ]; then
        beep "${CLICK[$LEVEL]}"
        [ "$LEVEL" = 5 ] && buzz 40
        NEXT_CLICK=$((NOW + ${CLICK_GAP[$LEVEL]}))
    fi

    # the LED API pattern times out, so refresh it now and then
    if [ $((NOW - LED_AT)) -ge 4000 ]; then
        local keep=$LED_NOW; LED_NOW=""; led_level "${keep:-0}"
    fi
    return 0
}

run_hunt() {  # needs SOURCE STEPS LOST_MS READER LABEL HOW
    local chunk partial=""
    FEED="$RUN/feed"
    rm -f "$FEED" "$RUN/stop" "$RUN/next"
    mkfifo "$FEED" 2>/dev/null || { fail "Could not create $FEED"; return 1; }
    exec 3<>"$FEED"
    reset_meter
    SAMPLES=0; EVER_HEARD=0; RESTARTS=0; HINT_SHOWN=0; LAST_SAMPLE=0; ALIVE_AT=0
    now_ms; HUNT_START=$NOW; LAST_WAIT_MSG=$NOW

    say ""
    say green "FOXHUNT by SodaDaPimp"
    say "Target: $LABEL"
    say "$HOW"
    if [ -r "$INPUT_DEV" ] && have hexdump; then
        input_watcher &
        WATCH_PID=$!; echo "$WATCH_PID" >> "$RUN/kids"
        if [ "$SOURCE" = ble_trk ]; then say "A/B = stop, arrows = next tracker"; else say "A or B = stop"; fi
    else
        say "Exit the payload to stop"
    fi
    say ""
    beep getkey
    led_level 0
    start_reader

    while :; do
        if IFS= read -r -t 0.15 -u 3 chunk; then
            handle_line "$partial$chunk"; partial=""
        elif [ -n "$chunk" ]; then
            partial="$partial$chunk"
        fi
        tick || break
    done

    now_ms
    say ""
    say green "Hunt over: best $BEST dBm, $SAMPLES readings, $(( (NOW - HUNT_START) / 1000 )) s"
}

# ================= menus =================

wifi_choose_antenna() {
    ANTENNA=internal
    if find_usb_iface; then
        pick "Which antenna?" "USB directional ($USB_IFACE)" "Built-in (all around)" || return 1
        case "$PICKED" in USB*) ANTENNA=usb ;; esac
    fi
    return 0
}

start_wifi() {  # uses TARGET CHANNEL IS_AP LABEL
    SOURCE=wifi; STEPS=("${WIFI_STEPS[@]}"); LOST_MS=$WIFI_LOST_MS
    wifi_choose_antenna || return 1
    if [ "$LOOKED_UP" != 1 ] && { [ -z "$CHANNEL" ] || [ -z "$IS_AP" ]; }; then
        lookup_target "$TARGET"
        [ -n "$CHANNEL" ] || CHANNEL=$FOUND_CH
        [ -n "$IS_AP" ] || IS_AP=$FOUND_IS_AP
    fi

    if [ "$ANTENNA" = usb ]; then
        have tcpdump || { fail "tcpdump is missing. Run Foxhunt Setup."; return 1; }
        if [ -z "$CHANNEL" ]; then
            usb_sweep "$TARGET" || { fail "Did not hear $TARGET on any channel. Is it on and in range?"; usb_restore; return 1; }
            CHANNEL=$SWEEP_CH
        fi
        usb_pin "$CHANNEL"
        HOW="USB directional $USB_IFACE, channel $CHANNEL. Sweep slowly; strongest = pointing at it."
        READER=(wifi_usb_reader "$USB_IFACE" "$TARGET")
        READER_HINT="Check that $USB_IFACE is still plugged in."
    else
        have _pineap || { fail "_pineap not found - this needs a WiFi Pineapple Pager"; return 1; }
        if [ "$IS_AP" = 1 ] && have PINEAPPLE_EXAMINE_BSSID; then
            PINEAPPLE_EXAMINE_BSSID "$TARGET" >/dev/null 2>&1 && EXAMINED=1
        elif [ -n "$CHANNEL" ] && have PINEAPPLE_EXAMINE_CHANNEL; then
            PINEAPPLE_EXAMINE_CHANNEL "$CHANNEL" >/dev/null 2>&1 && EXAMINED=1
        fi
        if [ "$EXAMINED" = 1 ]; then
            HOW="Built-in radio locked to channel ${CHANNEL:-of target}. Hold it to your chest and turn slowly: weakest = it is behind you."
        else
            HOW="Channel unknown, radio keeps hopping (slower updates). Run Recon first for a faster lock."
        fi
        kill_matching "_pineap MONITOR"
        READER=(_pineap MONITOR "$TARGET" any rate=200 timeout=3600)
        READER_HINT="_pineap MONITOR exited."
    fi
    WAIT_HINT="Nothing yet. The target may be asleep, off, or out of range - walk around."
    cfg_set last_wifi "$TARGET"
    run_hunt
}

start_ble_mac() {
    ble_ready || return 1
    SOURCE=ble_mac; STEPS=("${BLE_STEPS[@]}"); LOST_MS=$BLE_LOST_MS
    READER=(ble_reader mac "$TARGET" 1)
    READER_HINT="btmon or hcitool quit - check bluez-utils."
    HOW="Bluetooth $BT_IFACE. Phones and tags change address every ~15 min; if it goes quiet, scan again."
    WAIT_HINT="Nothing yet. It may have changed its address - use BLE scan & pick again."
    cfg_set last_ble "$TARGET"
    run_hunt
}

start_ble_trackers() {  # lost|trackers
    ble_ready || return 1
    SOURCE=ble_trk; STEPS=("${BLE_STEPS[@]}"); LOST_MS=$BLE_LOST_MS
    READER=(ble_reader "$1" "" 1)
    READER_HINT="btmon or hcitool quit - check bluez-utils."
    if [ "$1" = lost ]; then
        LABEL="trackers away from their owner"
    else
        LABEL="any tracker"
    fi
    HOW="Locks onto the strongest tracker it hears and follows it, even after an address change."
    WAIT_HINT="No trackers heard. Good news, or move to where you park / sit / keep bags."
    run_hunt
}

menu_wifi_recon() {
    local -a items=() macs=() chans=() ssids=()
    local sig ch mac ssid lines aps
    have _pineap || { fail "_pineap not found - this needs a WiFi Pineapple Pager"; return 1; }
    aps=$(recon_json APS)
    lines=""
    if have jq; then
        lines=$(printf '%s' "$aps" | jq -r '.[]? | [ (((.beacon // [])[0].signal) // ((.response // [])[0].signal) // .signal // -100), (((.beacon // [])[0].channel) // ((.response // [])[0].channel) // .channel // 0), .mac, (((.beacon // [])[0].ssid) // ((.response // [])[0].ssid) // .ssid // "") ] | map(tostring) | join("|")' 2>/dev/null)
    fi
    [ -n "$lines" ] || lines=$(printf '%s' "$aps" | awk "$AP_LIST_AWK")
    while IFS='|' read -r sig ch mac ssid; do
        valid_mac "$mac" || continue
        [ -n "$ssid" ] || ssid="[hidden]"
        items+=("$(printf '%s %.12s ch%s %s' "$sig" "$ssid" "$ch" "${mac:9}")")
        macs+=("${mac^^}"); chans+=("$ch"); ssids+=("$ssid")
    done < <(printf '%s\n' "$lines" | sort -nr | head -n 15)   # signal leads each line; busybox sort may lack -t/-k
    if [ "${#items[@]}" -eq 0 ]; then
        fail "Recon has no access points yet. Start Recon, wait a minute, try again."
        return 1
    fi
    pick "Hunt which AP?" "${items[@]}" || return 1
    local i
    for i in "${!items[@]}"; do
        if [ "${items[$i]}" = "$PICKED" ]; then
            TARGET=${macs[$i]}; IS_AP=1; LABEL="${ssids[$i]} ($TARGET)"
            CHANNEL=${chans[$i]}; [ "$CHANNEL" = 0 ] && CHANNEL=""
            return 0
        fi
    done
    return 1
}

menu_wifi_mac() {
    ask_mac "Wi-Fi MAC to hunt" "$(cfg_get last_wifi)" || return 1
    TARGET=$PICKED; LABEL=$TARGET; IS_AP=""; CHANNEL=""
    local ch
    ch=$(NUMBER_PICKER "Channel (0 = find it)" 0 2>/dev/null)
    [[ "$ch" =~ ^[0-9]+$ ]] && [ "$ch" -gt 0 ] && CHANNEL=$ch
    lookup_target "$TARGET"
    LOOKED_UP=1
    [ -n "$CHANNEL" ] || CHANNEL=$FOUND_CH
    IS_AP=$FOUND_IS_AP
    [ -n "$FOUND_SSID" ] && LABEL="$FOUND_SSID ($TARGET)"
    return 0
}

menu_ble_scan() {
    ble_ready || return 1
    local f="$RUN/scan.txt" sp="" pid r a lab i
    local -a items=() addrs=() labs=()
    : > "$f"
    say "Scanning Bluetooth for $BLE_SCAN_SECS s..."
    have START_SPINNER && sp=$(START_SPINNER "Scanning Bluetooth" 2>/dev/null)
    ble_reader all "" 0 > "$f" 2>/dev/null &
    pid=$!; echo "$pid" >> "$RUN/kids"
    sleep "$BLE_SCAN_SECS"
    kill_tree "$pid"; wait "$pid" 2>/dev/null
    kill_matching "hcitool -i $BT_IFACE lescan"
    [ -n "$sp" ] && have STOP_SPINNER && STOP_SPINNER "$sp" >/dev/null 2>&1
    # a tracker shows as its kind (an AirTag would otherwise just say "Apple, Inc."),
    # anything else by its name, or its maker
    while IFS='|' read -r r a lab; do
        items+=("$(printf '%s %.12s %s' "$r" "$lab" "${a:9}")")
        addrs+=("$a"); labs+=("$lab")
    done < <(awk '
        BEGIN { short["findmy_lost"] = "AirTag away"; short["findmy_near"] = "FindMy"; short["findhub_lost"] = "FindHub away"
                short["findhub"] = "FindHub"; short["tile"] = "Tile"; short["smarttag"] = "SmartTag" }
        { a = $1; r = $2 + 0; k = $3; lab = ""
          for (i = 4; i <= NF; i++) lab = lab (i > 4 ? " " : "") $i
          if (!(a in best) || r > best[a]) best[a] = r
          if (k in short) kind[a] = short[k]
          if (lab != "") name[a] = lab }
        END { for (a in best) print best[a] "|" a "|" ((a in kind) ? kind[a] : ((a in name) ? name[a] : "?")) }' "$f" | sort -nr | head -n 12)
    if [ "${#items[@]}" -eq 0 ]; then
        fail "Heard no Bluetooth devices"
        return 1
    fi
    pick "Hunt which device?" "${items[@]}" || return 1
    for i in "${!items[@]}"; do
        if [ "${items[$i]}" = "$PICKED" ]; then TARGET=${addrs[$i]}; LABEL="${labs[$i]} ($TARGET)"; return 0; fi
    done
    return 1
}

main_menu() {
    local snd
    SOUND=$(cfg_get sound); [ "$SOUND" = 0 ] || SOUND=1
    while :; do
        snd="Sound: ON"; [ "$SOUND" = 1 ] || snd="Sound: OFF"
        pick "Foxhunt" "Wi-Fi: pick from Recon" "Wi-Fi: type a MAC" "BLE: find trackers" "BLE: scan & pick" "BLE: type a MAC" "$snd" "Exit" || return 0
        case "$PICKED" in
            "Wi-Fi: pick from Recon") menu_wifi_recon && { start_wifi; return 0; } ;;
            "Wi-Fi: type a MAC")      menu_wifi_mac && { start_wifi; return 0; } ;;
            "BLE: find trackers")
                pick "Which trackers?" "Away from owner (following you?)" "All trackers" || continue
                case "$PICKED" in Away*) start_ble_trackers lost ;; *) start_ble_trackers trackers ;; esac
                return 0 ;;
            "BLE: scan & pick")       menu_ble_scan && { start_ble_mac; return 0; } ;;
            "BLE: type a MAC")
                ask_mac "Bluetooth address" "$(cfg_get last_ble)" || continue
                TARGET=$PICKED; LABEL=$TARGET
                start_ble_mac; return 0 ;;
            Sound*) SOUND=$((1 - SOUND)); cfg_set sound "$SOUND" ;;
            *) return 0 ;;
        esac
    done
}

# ================= start / stop =================

cleanup() {
    [ "$CLEANED" = 1 ] && return
    CLEANED=1
    local p
    if [ -f "$RUN/kids" ]; then
        while read -r p; do kill_tree "$p"; done < "$RUN/kids"
    fi
    [ -n "$RT_PID" ] && kill "$RT_PID" 2>/dev/null
    stop_reader_leftovers
    [ "$EXAMINED" = 1 ] && have PINEAPPLE_EXAMINE_RESET && PINEAPPLE_EXAMINE_RESET >/dev/null 2>&1
    usb_restore
    { exec 3>&-; } 2>/dev/null
    led_level off
    [ "$OWN_RUN" = 1 ] && rm -rf "$RUN"
}

take_lock() {
    local old p
    mkdir -p "${RUN%/*}" 2>/dev/null
    if ! mkdir "$RUN" 2>/dev/null; then
        old=$(cat "$RUN/pid" 2>/dev/null)
        if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
            fail "Foxhunt is already running"; exit 1
        fi
        # a crashed run left helpers behind: stop them first
        if [ -f "$RUN/kids" ]; then while read -r p; do kill_tree "$p"; done < "$RUN/kids"; fi
        rm -rf "$RUN"; mkdir "$RUN" || { fail "Cannot create $RUN"; exit 1; }
    fi
    OWN_RUN=1
    echo $$ > "$RUN/pid"
    : > "$RUN/kids"
}

main() {
    take_lock
    trap cleanup EXIT
    trap 'exit 0' INT TERM
    now_ms
    [ -n "$SOUND" ] || { SOUND=$(cfg_get sound); [ "$SOUND" = 0 ] || SOUND=1; }

    if [ -n "$_RECON_SELECTED_CLIENT_MAC_ADDRESS" ]; then
        # launched from Recon on a client (these also carry the AP's details)
        TARGET=$(printf '%s' "$_RECON_SELECTED_CLIENT_MAC_ADDRESS" | tr 'a-f' 'A-F')
        CHANNEL=${_RECON_SELECTED_CLIENT_CHANNEL:-$_RECON_SELECTED_AP_CHANNEL}
        IS_AP=0
        LABEL="client $TARGET${_RECON_SELECTED_AP_SSID:+ on $_RECON_SELECTED_AP_SSID}"
        start_wifi
    elif [ -n "$_RECON_SELECTED_AP_BSSID$_RECON_SELECTED_AP_MAC_ADDRESS" ]; then
        TARGET=$(printf '%s' "${_RECON_SELECTED_AP_BSSID:-$_RECON_SELECTED_AP_MAC_ADDRESS}" | tr 'a-f' 'A-F')
        CHANNEL=$_RECON_SELECTED_AP_CHANNEL
        IS_AP=1
        LABEL="${_RECON_SELECTED_AP_SSID:-[hidden]} ($TARGET)"
        start_wifi
    else
        main_menu
    fi
}

[ "${FOXHUNT_SOURCE_ONLY:-0}" = 1 ] && return 0 2>/dev/null
main "$@"
