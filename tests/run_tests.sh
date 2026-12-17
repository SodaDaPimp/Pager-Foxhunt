#!/bin/bash
# Foxhunt test kit (Foxhunt by SodaDaPimp): runs the payloads on a normal PC (Git Bash / Linux) with fake Pager commands.
# Usage:  bash tests/run_tests.sh
#         FOXHUNT_BUSYBOX=/path/to/busybox bash tests/run_tests.sh
#   With BusyBox (found on PATH or given as above) the parsers and the "stock OpenWrt" runs use
#   BusyBox's awk, sort, grep, head, tr, sed and hexdump, the same code the Pager runs.
# The btmon text below follows bluez monitor/packet.c (legacy reports print the signal after the data,
# extended reports before it; old btmon prints "Data: hex", new btmon prints "Data[N]:" + a hex dump).

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
PAYLOAD="$ROOT/payloads/user/reconnaissance/foxhunt/payload.sh"
SETUP="$ROOT/payloads/user/reconnaissance/foxhunt_setup/payload.sh"
T="${FOXHUNT_TEST_DIR:-$(mktemp -d)}"
mkdir -p "$T"
T=$(cd "$T" && pwd)      # Unix-style path: a "C:/..." path would break PATH
FAKE="$T/bin"
mkdir -p "$FAKE"
export FAKE_DIR="$T"
PASS=0; FAILS=0

ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  FAIL $1"; }
expect_eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1"; printf '       expected: %s\n       got:      %s\n' "$3" "$2"; fi; }
expect_has() { if grep -qF -- "$3" "$2"; then ok "$1"; else bad "$1 (missing: $3)"; fi; }
expect_not() { if grep -qF -- "$3" "$2"; then bad "$1 (unexpected: $3)"; else ok "$1"; fi; }
ms() { local t=${EPOCHREALTIME/[.,]/}; echo $((10#$t / 1000)); }

# ------------------------------------------------------------------ btmon text builders
H25="10$(printf 'ab%.0s' $(seq 1 24))"        # 25 bytes: AirTag away from owner (Find My type 0x12, length 0x19)

airtag_lost_legacy() {  # rssi  (old btmon "Data: hex" style)
cat <<EOF
> HCI Event: LE Meta Event (0x3e) plen 43                            #1 [hci0] 0.512331
      LE Advertising Report (0x02)
        Num reports: 1
        Event type: Non connectable undirected - ADV_NONCONN_IND (0x03)
        Address type: Random (0x01)
        Address: 7C:5A:1B:2C:3D:4E (Static)
        Data length: 31
        Company: Apple, Inc. (76)
          Type: Unknown (18)
          Data: $H25
        RSSI: $1 dBm (0xb9)
EOF
}

airtag_near_ext() {  # rssi  (new btmon "Data[N]:" style, extended report)
cat <<EOF
> HCI Event: LE Meta Event (0x3e) plen 50                            #2 [hci0] 0.700000
      LE Extended Advertising Report (0x0d)
        Num reports: 1
        Entry 0
          Event type: 0x0010
            Props: 0x0010
              Use legacy advertising PDUs
            Data status: Complete
          Legacy PDU Type: ADV_NONCONN_IND (0x0010)
          Address type: Random (0x01)
          Address: D1:22:33:44:55:66 (Static)
          Primary PHY: LE 1M
          Secondary PHY: No packets
          SID: no ADI field (0xff)
          TX power: 127 dBm
          RSSI: $1 dBm (0xc0)
          Periodic advertising interval: 0.00 msec (0x0000)
          Direct address type: Public (0x00)
          Direct address: 00:00:00:00:00:00 (OUI 00-00-00)
          Data length: 0x07
          Company: Apple, Inc. (76)
            Type: Unknown (18)
            Data[2]:
            a4 01                                            ..
EOF
}

tile_ext() {  # rssi
cat <<EOF
> HCI Event: LE Meta Event (0x3e) plen 60                            #3 [hci0] 0.800000
      LE Extended Advertising Report (0x0d)
        Num reports: 1
        Entry 0
          Event type: 0x0013
          Address type: Random (0x01)
          Address: E4:11:22:33:44:55 (Static)
          RSSI: $1 dBm (0xb0)
          Data length: 0x13
          Flags: 0x06
            LE General Discoverable Mode
            BR/EDR Not Supported
          16-bit Service UUIDs (complete): 1 entry
            Tile, Inc. (0xfeed)
          Service Data: Tile, Inc. (0xfeed)
            Data[8]:
            02 00 0a 1b 2c 3d 4e 5f                          ......N_
EOF
}

phone_legacy() {  # rssi
cat <<EOF
> HCI Event: LE Meta Event (0x3e) plen 38                            #4 [hci0] 1.000000
      LE Advertising Report (0x02)
        Num reports: 1
        Event type: Connectable undirected - ADV_IND (0x00)
        Address type: Random (0x01)
        Address: 5A:6B:7C:8D:9E:AF (Resolvable)
        Data length: 26
        Flags: 0x1a
        Company: Apple, Inc. (76)
          Type: Unknown (16)
          Data: 0b1c2d3e4f
        Name (complete): Kim's iPhone
        RSSI: $1 dBm (0xc9)
EOF
}

findhub_legacy() {  # rssi  (Google Find Hub, frame 0x41 = away from owner)
cat <<EOF
> HCI Event: LE Meta Event (0x3e) plen 40                            #5 [hci0] 1.100000
      LE Advertising Report (0x02)
        Num reports: 1
        Event type: Non connectable undirected - ADV_NONCONN_IND (0x03)
        Address type: Random (0x01)
        Address: C0:FF:EE:12:34:56 (Static)
        Data length: 28
        Flags: 0x06
        16-bit Service UUIDs (complete): 1 entry
          Google LLC (0xfeaa)
        Service Data: Google LLC (0xfeaa)
          Data[21]:
          41 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18  A...............
          19 1a 1b 1c 1d                                   .....
        RSSI: $1 dBm (0xb3)
EOF
}

eddystone_legacy() {  # rssi  (beacon on the same UUID, frame 0x10 = URL: not a tracker)
cat <<EOF
> HCI Event: LE Meta Event (0x3e) plen 30                            #6 [hci0] 1.200000
      LE Advertising Report (0x02)
        Num reports: 1
        Event type: Non connectable undirected - ADV_NONCONN_IND (0x03)
        Address type: Random (0x01)
        Address: 0E:DD:57:00:00:01 (Non-Resolvable)
        Data length: 20
        Service Data: Google LLC (0xfeaa)
          Data: 10e803676f6f676c6507
        RSSI: $1 dBm (0xb5)
EOF
}

smarttag_legacy() {  # rssi
cat <<EOF
> HCI Event: LE Meta Event (0x3e) plen 30                            #7 [hci0] 1.300000
      LE Advertising Report (0x02)
        Num reports: 1
        Event type: Non connectable undirected - ADV_NONCONN_IND (0x03)
        Address type: Random (0x01)
        Address: 5E:A1:B2:C3:D4:E5 (Resolvable)
        Data length: 20
        Service Data: Samsung Electronics Co., Ltd. (0xfd5a)
          Data: 1234567890abcdef
        RSSI: $1 dBm (0xb7)
EOF
}

read_bdaddr() {  # not an advert: has an Address but no signal
cat <<EOF
> HCI Event: Command Complete (0x0e) plen 10                         #0 [hci0] 0.100000
      Read BD ADDR (0x04|0x0009) ncmd 1
        Status: Success (0x00)
        Address: 00:11:22:33:44:55 (OUI 00-11-22)
EOF
}

all_blocks() {
    read_bdaddr
    airtag_lost_legacy -71
    airtag_near_ext -64
    tile_ext -80
    phone_legacy -55
    findhub_legacy -77
    eddystone_legacy -75
    smarttag_legacy -73
    echo "< HCI Command: LE Set Scan Enable (0x08|0x000c) plen 2            #9 [hci0] 1.400000"
}

# ------------------------------------------------------------------ fake Pager commands
mk() { printf '#!/bin/bash\n%s\n' "$2" > "$FAKE/$1"; chmod +x "$FAKE/$1"; }
note='echo "$(basename "$0") $*" >> "$FAKE_LOG"'

mk LOG 'c=""; case "$1" in red|green|blue|yellow|cyan|orange|magenta|white) c="[$1] "; shift ;; esac; echo "${c}$*" >> "$FAKE_OUT"'
for c in LED RINGTONE VIBRATE STOP_SPINNER PINEAPPLE_EXAMINE_BSSID PINEAPPLE_EXAMINE_CHANNEL PINEAPPLE_EXAMINE_RESET PAYLOAD_SET_CONFIG iw pkill wifi service opkg; do mk "$c" "$note"; done
mk ERROR_DIALOG "$note"'; echo "[ERROR_DIALOG] $*" >> "$FAKE_OUT"'
mk START_SPINNER 'echo 1'
mk PAYLOAD_GET_CONFIG 'exit 1'
mk MAC_PICKER "$note"'; echo "$FAKE_MAC"'
mk NUMBER_PICKER "$note"'; echo "${FAKE_NUMBER:-0}"'
mk CONFIRMATION_DIALOG 'echo "${DUCKYSCRIPT_USER_CONFIRMED:-1}"'
mk LIST_PICKER '
title=$1; shift
echo "LIST_PICKER $title :: $*" >> "$FAKE_LOG"
n=$(cat "$FAKE_PICKS.n" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$FAKE_PICKS.n"
ans=$(sed -n "${n}p" "$FAKE_PICKS" 2>/dev/null)
case "$ans" in
    "#"*) i=${ans#\#}; eval "echo \"\${$i}\"" ;;
    "") exit 1 ;;
    *) echo "$ans" ;;
esac'
# _pineap MONITOR plays FAKE_MONITOR_SEQ: a number = one reading, P = 5 s of silence, X = crash
mk _pineap '
echo "_pineap $*" >> "$FAKE_LOG"
case "$1 $2" in
    "RECON APS") cat "${FAKE_APS:-$FAKE_DIR/aps.json}"; exit 0 ;;
    "RECON CLIENTS") cat "$FAKE_DIR/clients.json"; exit 0 ;;
    "INTERFACE SET") exit 0 ;;
esac
if [ "$1" = MONITOR ]; then
    for v in $FAKE_MONITOR_SEQ; do
        case "$v" in P) sleep 5 ;; X) exit 1 ;; *) echo "$v"; sleep 0.2 ;; esac
    done
    sleep 30
fi'
# "tcpdump -c 1" (the channel sweep) hears the target only on FAKE_SWEEP_CH, if that is set
mk tcpdump '
echo "tcpdump $*" >> "$FAKE_LOG"
case " $* " in *" -c 1 "*)
    [ -n "$FAKE_SWEEP_CH" ] || exit 0
    ch=$(grep -o "set channel [0-9]*" "$FAKE_LOG" | tail -n 1); ch=${ch##* }
    [ "$ch" = "$FAKE_SWEEP_CH" ] && exit 0
    sleep 5; exit 1 ;;
esac
for v in $FAKE_TCPDUMP_SEQ; do
    echo "12:00:00.000000 1.0 Mb/s 2437 MHz 11g ${v}dBm signal ${v}dBm signal antenna 0 -99dBm signal antenna 1 BSSID:aa:bb:cc:dd:ee:01 SA:11:22:33:44:55:66 Data IV"
    echo "12:00:00.100000 Acknowledgment RA:11:22:33:44:55:66"
    sleep 0.2
done
sleep 30'
mk hciconfig '
want=${FAKE_HCI:-hci0}
if [ -z "$1" ]; then printf "%s:\tType: Primary  Bus: USB\n" "$want"; exit 0; fi
[ "$1" = "$want" ]'
mk hcitool "$note"'; sleep 40'
mk btmon "$note"'
. "$FAKE_DIR/btmon_lib.sh"
case "$FAKE_BTMON" in
    trackers)
        for i in $(seq 0 80); do
            r=$(( -76 + i * 2 )); [ "$r" -gt -46 ] && r=-46
            airtag_lost_legacy "$r"; tile_ext -80; phone_legacy -55; sleep 0.25
        done ;;
    phone)
        for i in $(seq 0 80); do
            r=$(( -85 + i * 2 )); [ "$r" -gt -50 ] && r=-50
            phone_legacy "$r"; tile_ext -80; sleep 0.25
        done ;;
    once) all_blocks ;;
esac
sleep 30'
mk stdbuf 'shift; exec "$@"'
mk uci '
case "$*" in
    "-q get pineapd.wlan2mon.hop") echo 1 ;;
    "-q get pineapd.wlan2mon.hopspeed") echo fast ;;
    *) echo "uci $*" >> "$FAKE_LOG" ;;
esac'
# pgrep -P (children, via ps) and pgrep -f (whole command line, via /proc like the real one)
mk pgrep '
if [ "$1" = -P ]; then
    ps | awk -v p="$2" '"'"'{ if ($1 ~ /^[0-9]+$/) { pid = $1; pp = $2 } else { pid = $2; pp = $3 } if (pp == p) print pid }'"'"'
    exit 0
fi
if [ "$1" = -f ]; then
    for d in /proc/[0-9]*; do
        mapfile -d "" -t a < "$d/cmdline" 2>/dev/null || continue
        c="${a[*]}"
        case "$c" in ""|*pgrep*) continue ;; esac
        [[ $c =~ $2 ]] && echo "${d#/proc/}"
    done
    exit 0
fi
exit 1'

{ declare -f airtag_lost_legacy airtag_near_ext tile_ext phone_legacy findhub_legacy eddystone_legacy smarttag_legacy read_bdaddr all_blocks; echo "H25=$H25"; } > "$T/btmon_lib.sh"

cat > "$T/aps.json" <<'EOF'
[{"mac":"AA:BB:CC:DD:EE:01","packets":120,"beacon":[{"ssid":"HomeNet","channel":6,"hidden":false,"freq":2437,"signal":-48,"time":1,"count":3}],"response":[]},{"mac":"aa:bb:cc:dd:ee:02","packets":5,"beacon":[{"ssid":"","channel":36,"hidden":true,"freq":5180,"signal":-71,"time":2,"count":1}],"response":[]}]
EOF
cat > "$T/clients.json" <<'EOF'
[{"mac":"11:22:33:44:55:66","ap_mac":"AA:BB:CC:DD:EE:01","packets":3}]
EOF
echo "[]" > "$T/empty.json"
printf 'while :; do sleep 1; done\n' > "$T/sleeper.sh"

# ------------------------------------------------------------------ tool sets
# BusyBox applets (optional)
BB="${FOXHUNT_BUSYBOX:-$(command -v busybox 2>/dev/null)}"
BBIN="$T/bbin"; mkdir -p "$BBIN"
if [ -n "$BB" ] && "$BB" true >/dev/null 2>&1; then
    for a in awk sort grep head tr cut sed hexdump; do
        printf '#!/bin/bash\nexec "%s" %s "$@"\n' "$BB" "$a" > "$BBIN/$a"; chmod +x "$BBIN/$a"
    done
    BB_NAME=$("$BB" 2>&1 | head -n 1)
else
    BB=""; BB_NAME="not found (set FOXHUNT_BUSYBOX to use it)"
fi

# a hexdump for the button tests
HEXBIN="$T/hexbin"; mkdir -p "$HEXBIN"
if [ -n "$BB" ]; then
    cp "$BBIN/hexdump" "$HEXBIN/hexdump"
elif ! command -v hexdump >/dev/null 2>&1; then
    printf '#!/bin/bash\nod -An -v -tx1 | tr -s " \\n" "  "\n' > "$HEXBIN/hexdump"; chmod +x "$HEXBIN/hexdump"
fi

# "stock OpenWrt": only these programs, and no pkill, timeout, stdbuf, script or jq
SYS="$T/sys"; mkdir -p "$SYS"
for t in bash env cat rm mkdir mkfifo sleep ps seq dd sed awk sort grep head tail tr cut basename dirname readlink chmod touch ls wc mktemp od cp mv uname; do
    p=$(type -P "$t") || continue
    printf '#!/bin/sh\nexec "%s" "$@"\n' "$p" > "$SYS/$t"; chmod +x "$SYS/$t"
done
STOCK="$T/bin_stock"; mkdir -p "$STOCK"; cp -p "$FAKE"/* "$STOCK"/; rm -f "$STOCK/pkill" "$STOCK/stdbuf"
STOCK_PATH="$STOCK:$BBIN:$SYS"
NOLIST="$T/bin_nolist"; mkdir -p "$NOLIST"; cp -p "$FAKE"/* "$NOLIST"/; rm -f "$NOLIST/LIST_PICKER"
SETUPBIN="$T/bin_setup"; mkdir -p "$SETUPBIN"; cp -p "$STOCK"/* "$SETUPBIN"/; rm -f "$SETUPBIN/btmon"

echo "BusyBox: $BB_NAME"

# ------------------------------------------------------------------ 1. syntax
echo "1. Syntax"
for f in "$PAYLOAD" "$SETUP" "$ROOT"/payloads/recon/*/foxhunt/payload.sh; do
    if bash -n "$f" 2>"$T/syntax.err"; then ok "bash -n ${f#$ROOT/}"; else bad "bash -n ${f#$ROOT/}"; cat "$T/syntax.err"; fi
    if grep -q $'\r' "$f"; then bad "${f#$ROOT/} has Windows line endings"; else ok "${f#$ROOT/} has Unix line endings"; fi
done

# ------------------------------------------------------------------ 2. parsers
echo "2. Parsers"
FOXHUNT_SOURCE_ONLY=1 . "$PAYLOAD"
AWKS=("awk")
gawk --posix 'BEGIN{}' >/dev/null 2>&1 && AWKS+=("gawk --posix")
[ -n "$BB" ] && AWKS+=("$BBIN/awk")
ESC=$(printf '\033')
for A in "${AWKS[@]}"; do
    An=$A; [ "$A" = "$BBIN/awk" ] && An="busybox awk"
    got=$(all_blocks | $A -v mode=trackers -v target= "$BLE_AWK" | tr '\n' ';')
    expect_eq "[$An] trackers mode" "$got" "7C:5A:1B:2C:3D:4E -71 findmy_lost ;D1:22:33:44:55:66 -64 findmy_near ;E4:11:22:33:44:55 -80 tile ;C0:FF:EE:12:34:56 -77 findhub_lost ;5E:A1:B2:C3:D4:E5 -73 smarttag ;"
    got=$(all_blocks | $A -v mode=lost -v target= "$BLE_AWK" | awk '{print $3}' | tr '\n' ' ')
    expect_eq "[$An] away-from-owner mode" "$got" "findmy_lost tile findhub_lost smarttag "
    got=$(all_blocks | $A -v mode=mac -v target=5a:6b:7c:8d:9e:af "$BLE_AWK")
    expect_eq "[$An] MAC mode" "$got" "5A:6B:7C:8D:9E:AF -55 mac "
    got=$(all_blocks | $A -v mode=all -v target= "$BLE_AWK" | grep 5A:6B)
    expect_eq "[$An] scan mode keeps the name" "$got" "5A:6B:7C:8D:9E:AF -55 - Kim's iPhone"
    got=$(all_blocks | $A -v mode=all -v target= "$BLE_AWK" | grep -c '00:11:22:33:44:55')
    expect_eq "[$An] ignores non-advert addresses" "$got" "0"
    got=$(airtag_lost_legacy -60 | sed "s/^/${ESC}[0;33m/; s/\$/${ESC}[0m\r/" | $A -v mode=trackers -v target= "$BLE_AWK")
    expect_eq "[$An] survives colour codes and CR (script path)" "$got" "7C:5A:1B:2C:3D:4E -60 findmy_lost "
    got=$( { airtag_lost_legacy -61; sleep 3; } | timeout 1 $A -v mode=trackers -v target= "$BLE_AWK")
    expect_eq "[$An] legacy reading comes out at once (no wait for the next event)" "$got" "7C:5A:1B:2C:3D:4E -61 findmy_lost "
    got=$(printf '%s\n' \
        "12:00:00.0 1.0 Mb/s 2437 MHz 11g -45dBm signal -45dBm signal antenna 0 -47dBm signal antenna 1 BSSID:aa" \
        "12:00:00.1 6.0 Mb/s 5180 MHz 11a -67dBm signal antenna 0 SA:11:22" \
        "12:00:00.2 Acknowledgment RA:11:22:33:44:55:66" | $A "$WIFI_AWK" | tr '\n' ' ')
    expect_eq "[$An] tcpdump signal" "$got" "-45 -67 "
    got=$( { for i in $(seq 1 50); do echo "1.0 Mb/s -60dBm signal -60dBm signal antenna 0"; done; sleep 1.2; echo "1.0 Mb/s -50dBm signal"; } | $A "$WIFI_AWK" | tr '\n' ' ')
    n=$(wc -w <<< "$got"); last=${got% }; last=${last##* }
    if [ "$n" -ge 2 ] && [ "$n" -le 18 ] && [ "$last" = -50 ]; then ok "[$An] busy target: passes ~8 readings a second ($n of 51), averages the rest"
    else bad "[$An] busy target rate limit (got $n lines: $got)"; fi
    got=$($A "$AP_LIST_AWK" "$T/aps.json" | tr '\n' ';')
    expect_eq "[$An] Recon AP list" "$got" "-48|6|AA:BB:CC:DD:EE:01|HomeNet;-71|36|AA:BB:CC:DD:EE:02|;"
    got=$($A -v target=aa:bb:cc:dd:ee:02 -v key=channel "$JSON_GET_AWK" "$T/aps.json")
    expect_eq "[$An] Recon channel lookup" "$got" "36"
    got=$($A -v target=11:22:33:44:55:66 -v key=ap_mac "$JSON_GET_AWK" "$T/clients.json")
    expect_eq "[$An] Recon client -> AP" "$got" "AA:BB:CC:DD:EE:01"
done

# ------------------------------------------------------------------ 2b. helpers
echo "2b. Helpers with stock OpenWrt tools (no timeout, no pkill)"
(
    PATH="$STOCK:$SYS"
    a=$(ms); run_for 3 true; r=$?; b=$(ms); echo "fast $r $((b - a))"
    a=$(ms); run_for 1 sleep 5; r=$?; b=$(ms); echo "slow $r $((b - a))"
    sleep() { case "$1" in *.*) return 1 ;; esac; command sleep "$@"; }   # busybox without fractions
    a=$(ms); run_for 1 sleep 5; r=$?; b=$(ms); echo "whole $r $((b - a))"
) > "$T/unit_runfor.txt" 2>&1
read -r _ r t < <(grep '^fast' "$T/unit_runfor.txt")
[ "$r" = 0 ] && [ "$t" -lt 1500 ] && ok "time limit: a quick command finishes normally (${t} ms)" || bad "time limit, quick command: $(cat "$T/unit_runfor.txt")"
read -r _ r t < <(grep '^slow' "$T/unit_runfor.txt")
[ "$r" = 124 ] && [ "$t" -ge 800 ] && [ "$t" -lt 2500 ] && ok "time limit: a slow command is stopped after 1 s (${t} ms)" || bad "time limit, slow command: $(cat "$T/unit_runfor.txt")"
read -r _ r t < <(grep '^whole' "$T/unit_runfor.txt")
[ "$r" = 124 ] && [ "$t" -lt 2500 ] && ok "time limit works with a whole-seconds-only sleep (${t} ms)" || bad "time limit, whole-second sleep: $(cat "$T/unit_runfor.txt")"

bash "$T/sleeper.sh" km-marker-1 & KP=$!
bash "$T/sleeper.sh" km-marker-2 & KP2=$!
sleep 0.4
got=$( PATH="$STOCK:$SYS"; kill_matching "sleeper.sh km-marker-1"; echo survived )
sleep 0.3
if kill -0 "$KP" 2>/dev/null; then bad "kill by name without pkill"; kill "$KP"; else ok "kill by name works without pkill (pgrep + kill)"; fi
if kill -0 "$KP2" 2>/dev/null; then ok "kill by name leaves other programs alone"; kill "$KP2"; else bad "kill by name hit the wrong program"; fi
expect_eq "kill by name does not kill Foxhunt itself" "$got" "survived"
wait "$KP" "$KP2" 2>/dev/null

got=$( reset_meter; SAMPLES=0; EVER_HEARD=0; NOW=0; SOUND=0; add_sample -110; add_sample 0; add_sample abc; add_sample -60 >/dev/null; echo "$SAMPLES $WIN_N $WIN_SUM" )
expect_eq "ignores filler readings (-110, 0, text)" "$got" "1 1 -60"

# ------------------------------------------------------------------ 3. full hunts with fake hardware
leftovers() {  # fake helpers or Foxhunt subshells still running
    local d c a
    for d in /proc/[0-9]*; do
        mapfile -d '' -t a < "$d/cmdline" 2>/dev/null || continue
        c="${a[*]}"
        case "$c" in *pgrep*) continue ;; *"$T/bin"*|*"$PAYLOAD"*) echo "${d#/proc/} $c" ;; esac
    done
}

run_case() {  # name seconds [VAR=value ...]    (RUN_PATH=... and SELF_STOP=1 may be set in front)
    local name=$1 secs=$2 pid n=0 left p
    shift 2
    export FAKE_OUT="$T/$name.out" FAKE_LOG="$T/$name.log" FAKE_PICKS="$T/$name.picks"
    rm -f "$FAKE_PICKS.n"; : > "$FAKE_OUT"; : > "$FAKE_LOG"; touch "$FAKE_PICKS"
    env PATH="${RUN_PATH:-$FAKE:$PATH}" FOXHUNT_RUN="$T/run_$name" FOXHUNT_INPUT="$T/no_input" FOXHUNT_SYS_NET="$T/sysnet_$name" "$@" \
        bash "$PAYLOAD" > "$T/$name.stdout" 2> "$T/$name.stderr" &
    pid=$!
    sleep "$secs"
    if [ "$SELF_STOP" != 1 ] && [ -d "$T/run_$name" ]; then : > "$T/run_$name/stop"; fi
    while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 50 ]; do sleep 0.2; n=$((n + 1)); done
    if kill -0 "$pid" 2>/dev/null; then bad "$name: did not stop"; kill "$pid"
    elif [ "$SELF_STOP" = 1 ]; then ok "$name: ends by itself"
    else ok "$name: stops when asked"; fi
    if [ -d "$T/run_$name" ]; then bad "$name: left its run folder"; else ok "$name: cleaned up its run folder"; fi
    if [ -s "$T/$name.stderr" ]; then bad "$name: printed errors"; sed 's/^/       /' "$T/$name.stderr" | head -n 10; else ok "$name: no errors"; fi
    sleep 0.3
    left=$(leftovers)
    if [ -n "$left" ]; then
        bad "$name: helpers left running"; printf '%s\n' "$left" | head -n 5 | sed 's/^/       /'
        for p in $(printf '%s\n' "$left" | awk '{print $1}'); do kill "$p" 2>/dev/null; done
    else
        ok "$name: no helpers left running"
    fi
}

echo "3a. Recon > access point, built-in radio"
run_case recon_ap 13 _RECON_SELECTED_AP_BSSID=aa:bb:cc:dd:ee:01 _RECON_SELECTED_AP_CHANNEL=6 _RECON_SELECTED_AP_SSID=HomeNet \
    "FAKE_MONITOR_SEQ=-88 -88 -88 -86 -80 -76 -74 -70 -66 -64 -60 -58 -54 -52 -48 -46 -44 -43 -43 -42 -42 P -60 -60 -58 -58 -58 -58"
O="$T/recon_ap.out"; L="$T/recon_ap.log"
expect_has "label from Recon" "$O" "Target: HomeNet (AA:BB:CC:DD:EE:01)"
expect_has "locks the radio to the AP" "$L" "PINEAPPLE_EXAMINE_BSSID AA:BB:CC:DD:EE:01"
expect_has "reads with _pineap MONITOR" "$L" "_pineap MONITOR AA:BB:CC:DD:EE:01 any rate=200"
expect_has "first signal" "$O" "Got it!"
expect_has "starts cold" "$O" ">> COLD <<"
expect_has "gets warmer" "$O" "WARMER"
expect_has "reaches burning hot" "$O" ">> BURNING HOT <<"
expect_has "notices the gap" "$O" "Lost it - searching"
expect_has "picks it back up" "$O" "Signal back"
expect_has "summary" "$O" "Hunt over: best"
expect_has "unlocks the radio" "$L" "PINEAPPLE_EXAMINE_RESET"
expect_has "plays clicks" "$L" "RINGTONE c"
expect_not "no USB picker without a USB radio" "$L" "LIST_PICKER Which antenna"

echo "3b. Recon > client"
run_case recon_client 4 _RECON_SELECTED_CLIENT_MAC_ADDRESS=11:22:33:44:55:66 _RECON_SELECTED_CLIENT_CHANNEL=11 \
    _RECON_SELECTED_AP_BSSID=aa:bb:cc:dd:ee:01 _RECON_SELECTED_AP_SSID=HomeNet "FAKE_MONITOR_SEQ=-70 -70 -69 -69 -68"
expect_has "targets the client, not its AP" "$T/recon_client.log" "_pineap MONITOR 11:22:33:44:55:66 any"
expect_has "locks to the client's channel" "$T/recon_client.log" "PINEAPPLE_EXAMINE_CHANNEL 11"
expect_has "client label" "$T/recon_client.out" "Target: client 11:22:33:44:55:66 on HomeNet"

echo "3c. Menu > Wi-Fi: type a MAC, USB directional radio"
mkdir -p "$T/sysnet_usb_mac/wlan2mon"
printf '%s\n' "Wi-Fi: type a MAC" "#1" > "$T/usb_mac.picks"
run_case usb_mac 6 FAKE_MAC=11:22:33:44:55:66 FAKE_NUMBER=0 "FAKE_TCPDUMP_SEQ=-80 -78 -75 -70 -66 -62 -60 -58 -55 -52 -50 -48"
L="$T/usb_mac.log"; O="$T/usb_mac.out"
expect_has "offers the USB antenna" "$L" "LIST_PICKER Which antenna? :: USB directional (wlan2mon)"
expect_has "finds the channel through the client's AP" "$L" "_pineap INTERFACE SET wlan2mon CHANNEL 6"
expect_has "filters on frames the target sends" "$L" "wlan addr2 11:22:33:44:55:66"
expect_has "readings from tcpdump" "$O" "WARMER"
expect_has "hands the radio back to PineAP" "$L" "_pineap INTERFACE SET wlan2mon HOP fast"
expect_not "no channel sweep needed" "$L" "tcpdump -c 1"

echo "3d. Menu > Wi-Fi: pick from Recon"
printf '%s\n' "Wi-Fi: pick from Recon" "#1" > "$T/recon_list.picks"
run_case recon_list 4 "FAKE_MONITOR_SEQ=-60 -60 -60 -60"
expect_has "lists APs strongest first" "$T/recon_list.log" "LIST_PICKER Hunt which AP? :: -48 HomeNet ch6 DD:EE:01 -71 [hidden] ch36 DD:EE:02"
expect_has "hunts the chosen AP" "$T/recon_list.log" "PINEAPPLE_EXAMINE_BSSID AA:BB:CC:DD:EE:01"

echo "3e. Menu > BLE: find trackers (away from owner)"
printf '%s\n' "BLE: find trackers" "Away from owner (following you?)" > "$T/trackers.picks"
run_case trackers 9 FAKE_BTMON=trackers
O="$T/trackers.out"; L="$T/trackers.log"
expect_has "passive scan with repeats on" "$L" "hcitool -i hci0 lescan --passive --duplicates"
expect_has "hears the AirTag" "$O" "Heard: AirTag/FindMy (away from owner)"
expect_has "hears the Tile" "$O" "Heard: Tile -80 dBm"
expect_has "locks on" "$O" "Locked: "
expect_not "ignores the phone" "$O" "5A:6B:7C:8D:9E:AF"
expect_has "AirTag gets hot" "$O" ">> HOT <<"
expect_not "no stdbuf tip when stdbuf is there" "$O" "Tip: install coreutils-stdbuf"

echo "3f. Tracker mode: arrow = next tracker"
printf '%s\n' "BLE: find trackers" "All trackers" > "$T/next.picks"
(sleep 6; [ -d "$T/run_next" ] && : > "$T/run_next/next") &
run_case next 9 FAKE_BTMON=trackers
expect_has "switches tracker on a button press" "$T/next.out" "Locked: Tile E4:11:22:33:44:55"

echo "3g. Menu > BLE: type a MAC"
printf '%s\n' "BLE: type a MAC" > "$T/ble_mac.picks"
run_case ble_mac 7 FAKE_BTMON=phone FAKE_MAC=5a:6b:7c:8d:9e:af
expect_has "hunts the phone" "$T/ble_mac.out" "Got it!"
expect_has "phone gets warm" "$T/ble_mac.out" ">> WARM <<"
expect_has "hunts with a quiet (passive) scan" "$T/ble_mac.log" "hcitool -i hci0 lescan --passive --duplicates"

echo "3h. Menu > Sound off, then cancel"
printf '%s\n' "Sound: ON" > "$T/sound.picks"
run_case sound 2
expect_has "sound setting saved" "$T/sound.log" "PAYLOAD_SET_CONFIG foxhunt sound 0"

SCAN_LIST="LIST_PICKER Hunt which device? :: -55 Kim's iPhone 8D:9E:AF -64 FindMy 44:55:66 -71 AirTag away 2C:3D:4E -73 SmartTag C3:D4:E5 -75 ? 00:00:01 -77 FindHub away 12:34:56 -80 Tile 33:44:55"
echo "3i. Menu > BLE: scan & pick"
printf '%s\n' "BLE: scan & pick" "#1" > "$T/ble_scan.picks"
run_case ble_scan 6 FAKE_BTMON=once FOXHUNT_SCAN_SECS=3
expect_has "lists devices strongest first, names and tracker kinds" "$T/ble_scan.log" "$SCAN_LIST"
expect_has "active scan while listing" "$T/ble_scan.log" "hcitool -i hci0 lescan --duplicates"
expect_has "hunts the picked device" "$T/ble_scan.out" "Target: Kim's iPhone (5A:6B:7C:8D:9E:AF)"
expect_has "gets its signal" "$T/ble_scan.out" "Got it! -55 dBm"

# ------------------------------------------------------------------ 5. things going wrong
echo "5a. Signal reader dies right away"
SELF_STOP=1 run_case reader_dies 4 _RECON_SELECTED_AP_BSSID=aa:bb:cc:dd:ee:01 _RECON_SELECTED_AP_CHANNEL=6 "FAKE_MONITOR_SEQ=-70 X"
expect_has "says why it stopped" "$T/reader_dies.out" "[ERROR_DIALOG] Signal reader stopped. _pineap MONITOR exited."
expect_not "does not keep restarting it" "$T/reader_dies.out" "restarting it"

echo "5b. Signal reader dies after a long run (takes ~30 s)"
run_case reader_restart 29 _RECON_SELECTED_AP_BSSID=aa:bb:cc:dd:ee:01 _RECON_SELECTED_AP_CHANNEL=6 "FAKE_MONITOR_SEQ=-70 P P P P P -70 X"
expect_has "restarts it" "$T/reader_restart.out" "Signal reader stopped - restarting it"
got=$(grep -c "^_pineap MONITOR" "$T/reader_restart.log")
expect_eq "started the reader twice" "$got" "2"
expect_not "no error after a restart" "$T/reader_restart.out" "[ERROR_DIALOG]"

echo "5c. A crashed run left its folder and a helper behind"
bash "$T/sleeper.sh" stale-marker & STALE_KID=$!
( : ) & DEAD=$!; wait "$DEAD"
mkdir -p "$T/run_stale"; echo "$DEAD" > "$T/run_stale/pid"; echo "$STALE_KID" > "$T/run_stale/kids"
printf '%s\n' "Sound: ON" > "$T/stale.picks"
run_case stale 2
expect_not "does not think it is already running" "$T/stale.out" "already running"
if kill -0 "$STALE_KID" 2>/dev/null; then bad "stops the helper the crashed run left"; kill "$STALE_KID"; else ok "stops the helper the crashed run left"; fi
wait "$STALE_KID" 2>/dev/null

echo "5d. Started twice"
mkdir -p "$T/run_busy"; echo $$ > "$T/run_busy/pid"; : > "$T/run_busy/kids"
export FAKE_OUT="$T/busy.out" FAKE_LOG="$T/busy.log"; : > "$FAKE_OUT"; : > "$FAKE_LOG"
env PATH="$FAKE:$PATH" FOXHUNT_RUN="$T/run_busy" FOXHUNT_INPUT="$T/no_input" timeout 10 bash "$PAYLOAD" > "$T/busy.stdout" 2> "$T/busy.stderr"
expect_has "refuses a second copy" "$T/busy.out" "[ERROR_DIALOG] Foxhunt is already running"
if [ -f "$T/run_busy/pid" ]; then ok "leaves the first copy's folder alone"; else bad "removed the first copy's folder"; fi
if [ -s "$T/busy.stderr" ]; then bad "busy: printed errors"; head -n 5 "$T/busy.stderr"; else ok "busy: no errors"; fi

echo "5e. Older firmware without LIST_PICKER"
RUN_PATH="$NOLIST:$PATH" SELF_STOP=1 run_case nolist 3 FAKE_NUMBER=7
expect_has "shows a numbered menu" "$T/nolist.out" "1. Wi-Fi: pick from Recon"
expect_has "numbered menu has every item" "$T/nolist.out" "7. Exit"
expect_has "asks for a number instead" "$T/nolist.log" "NUMBER_PICKER Foxhunt (1-7) 1"

echo "5f. Bluetooth adapter is hci1"
printf '%s\n' "BLE: find trackers" "All trackers" > "$T/hci1.picks"
run_case hci1 5 FAKE_BTMON=trackers FAKE_HCI=hci1
expect_has "finds and uses hci1" "$T/hci1.log" "hcitool -i hci1 lescan"
expect_has "still hears trackers" "$T/hci1.out" "Locked: "

echo "5g. Recon has nothing yet"
printf '%s\n' "Wi-Fi: pick from Recon" > "$T/recon_empty.picks"
SELF_STOP=1 run_case recon_empty 3 FAKE_APS="$T/empty.json"
expect_has "explains what to do" "$T/recon_empty.out" "[ERROR_DIALOG] Recon has no access points yet"
got=$(grep -c "LIST_PICKER Foxhunt" "$T/recon_empty.log")
expect_eq "goes back to the menu" "$got" "2"

echo "5h. LED bar graph through Hak5's LED API (a library that changes shell settings)"
cat > "$T/hak5_commands.sh" <<'EOF'
set -u
trap - EXIT
HAK5_API_POST() { echo "HAK5_API_POST $*" >> "$FAKE_LOG"; }
EOF
run_case led_api 6 FOXHUNT_HAK5_LIB="$T/hak5_commands.sh" _RECON_SELECTED_AP_BSSID=aa:bb:cc:dd:ee:01 _RECON_SELECTED_AP_CHANNEL=6 \
    "FAKE_MONITOR_SEQ=-80 -70 -60 -50 -44 -42 -42 -42 -42 -42 -42 -42 -42"
expect_has "uses the LED API" "$T/led_api.log" 'HAK5_API_POST system/led {"color":"custom"'
expect_has "all four LEDs red when burning hot" "$T/led_api.log" '"1":[true,false,false],"2":[true,false,false],"3":[true,false,false],"4":[true,false,false]'
expect_not "plain LED command not needed" "$T/led_api.log" "LED RED"

# ------------------------------------------------------------------ 6. buttons
EV_SYN='\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00\x00\x00\x00\x00\x00\x00'
EV_MSC='\x01\x02\x03\x04\x05\x06\x07\x08\x04\x00\x04\x00\x05\x00\x09\x00'
EV_A_DOWN='\x01\x02\x03\x04\x05\x06\x07\x08\x01\x00\x30\x01\x01\x00\x00\x00'
EV_A_UP='\x01\x02\x03\x04\x05\x06\x07\x08\x01\x00\x30\x01\x00\x00\x00\x00'
EV_DOWN_ARROW='\x01\x02\x03\x04\x05\x06\x07\x08\x01\x00\x6c\x00\x01\x00\x00\x00'

echo "6a. Button A stops the hunt"
mkfifo "$T/buttons_a"; exec 7<>"$T/buttons_a"
(sleep 3; printf "$EV_MSC$EV_A_DOWN$EV_SYN" >&7) &
RUN_PATH="$FAKE:$HEXBIN:$PATH" SELF_STOP=1 run_case button_a 6 FOXHUNT_INPUT="$T/buttons_a" \
    _RECON_SELECTED_CLIENT_MAC_ADDRESS=11:22:33:44:55:66 _RECON_SELECTED_CLIENT_CHANNEL=11 "FAKE_MONITOR_SEQ=-70 -70 -69 -69 -68"
exec 7>&-
expect_has "tells you which button stops" "$T/button_a.out" "A or B = stop"
expect_has "hunt ends with a summary" "$T/button_a.out" "Hunt over: best"
expect_not "stopped by the button, not by a failure" "$T/button_a.out" "[ERROR_DIALOG]"

echo "6b. Arrow = next tracker; letting go of A does not stop"
mkfifo "$T/buttons_n"; exec 7<>"$T/buttons_n"
(sleep 5; printf "$EV_A_UP$EV_SYN" >&7; sleep 1; printf "$EV_DOWN_ARROW$EV_SYN" >&7) &
printf '%s\n' "BLE: find trackers" "All trackers" > "$T/button_next.picks"
RUN_PATH="$FAKE:$HEXBIN:$PATH" run_case button_next 9 FOXHUNT_INPUT="$T/buttons_n" FAKE_BTMON=trackers
exec 7>&-
expect_has "tells you about the arrows" "$T/button_next.out" "A/B = stop, arrows = next tracker"
expect_has "arrow switches tracker" "$T/button_next.out" "Locked: Tile E4:11:22:33:44:55"

# ------------------------------------------------------------------ 7. stock OpenWrt tools
echo "7. Stock OpenWrt tools: no pkill, timeout, stdbuf, script or jq${BB:+; BusyBox awk/sort/grep/sed/hexdump}"
echo "7a. Recon > access point"
RUN_PATH="$STOCK_PATH" run_case s_recon_ap 6 _RECON_SELECTED_AP_BSSID=aa:bb:cc:dd:ee:01 _RECON_SELECTED_AP_CHANNEL=6 \
    "FAKE_MONITOR_SEQ=-80 -76 -70 -64 -58 -52 -48 -46 -44 -43 -42 -42 -42"
expect_has "gets readings" "$T/s_recon_ap.out" "Got it!"
expect_has "reaches burning hot" "$T/s_recon_ap.out" ">> BURNING HOT <<"
expect_has "summary" "$T/s_recon_ap.out" "Hunt over: best"

echo "7b. Menu > Wi-Fi: pick from Recon (sort and parse without jq)"
printf '%s\n' "Wi-Fi: pick from Recon" "#1" > "$T/s_recon_list.picks"
RUN_PATH="$STOCK_PATH" run_case s_recon_list 4 "FAKE_MONITOR_SEQ=-60 -60 -60 -60"
expect_has "lists APs strongest first" "$T/s_recon_list.log" "LIST_PICKER Hunt which AP? :: -48 HomeNet ch6 DD:EE:01 -71 [hidden] ch36 DD:EE:02"

echo "7c. USB radio, channel unknown: sweep without timeout"
mkdir -p "$T/sysnet_s_sweep/wlan2mon"
printf '%s\n' "Wi-Fi: type a MAC" "#1" > "$T/s_sweep.picks"
RUN_PATH="$STOCK_PATH" run_case s_sweep 9 FAKE_MAC=99:88:77:66:55:44 FAKE_NUMBER=0 FAKE_SWEEP_CH=11 \
    "FAKE_TCPDUMP_SEQ=-80 -75 -70 -66 -62 -58 -55 -52 -50 -48"
L="$T/s_sweep.log"; O="$T/s_sweep.out"
expect_has "sweeps the channels" "$O" "Channel unknown - listening on each channel"
expect_has "finds channel 11" "$L" "_pineap INTERFACE SET wlan2mon CHANNEL 11"
expect_has "hunts on channel 11" "$O" "channel 11"
expect_has "readings come in" "$O" "WARMER"
expect_has "hands the radio back" "$L" "_pineap INTERFACE SET wlan2mon HOP fast"

echo "7d. Trackers without stdbuf"
printf '%s\n' "BLE: find trackers" "Away from owner (following you?)" > "$T/s_trackers.picks"
RUN_PATH="$STOCK_PATH" run_case s_trackers 9 FAKE_BTMON=trackers
expect_has "suggests installing stdbuf" "$T/s_trackers.out" "Tip: install coreutils-stdbuf"
expect_has "locks on" "$T/s_trackers.out" "Locked: "
expect_has "AirTag gets hot" "$T/s_trackers.out" ">> HOT <<"

echo "7e. BLE: scan & pick"
printf '%s\n' "BLE: scan & pick" "#1" > "$T/s_ble_scan.picks"
RUN_PATH="$STOCK_PATH" run_case s_ble_scan 6 FAKE_BTMON=once FOXHUNT_SCAN_SECS=3
expect_has "lists devices strongest first" "$T/s_ble_scan.log" "$SCAN_LIST"
expect_has "gets the picked device's signal" "$T/s_ble_scan.out" "Got it! -55 dBm"

# ------------------------------------------------------------------ 8. setup payload
echo "8a. Setup payload (no USB radio on this PC)"
export FAKE_OUT="$T/setup.out" FAKE_LOG="$T/setup.log"; : > "$FAKE_LOG"
env PATH="$FAKE:$PATH" bash "$SETUP" --yes > "$T/setup.stdout" 2> "$T/setup.stderr" < /dev/null
expect_has "offers missing jq" "$T/setup.stdout" "Missing: jq"
expect_has "runs opkg" "$T/setup.log" "opkg install jq"
expect_has "explains when no radio is plugged in" "$T/setup.stdout" "No USB Wi-Fi radio is running."
if [ -s "$T/setup.stderr" ]; then bad "setup printed errors"; head -n 10 "$T/setup.stderr"; else ok "setup: no errors"; fi

echo "8b. Setup payload on stock OpenWrt (btmon, stdbuf and jq missing)"
export FAKE_OUT="$T/setup2.out" FAKE_LOG="$T/setup2.log"; : > "$FAKE_LOG"
env PATH="$SETUPBIN:$BBIN:$SYS" bash "$SETUP" --yes > "$T/setup2.stdout" 2> "$T/setup2.stderr" < /dev/null
expect_has "lists what is missing" "$T/setup2.stdout" "Missing: bluez-utils-btmon coreutils-stdbuf jq"
expect_has "installs btmon's own package" "$T/setup2.log" "opkg install bluez-utils-btmon"
if [ -s "$T/setup2.stderr" ]; then bad "setup (stock) printed errors"; head -n 10 "$T/setup2.stderr"; else ok "setup (stock): no errors"; fi

echo
echo "Passed $PASS, failed $FAILS   (work files: $T)"
[ "$FAILS" = 0 ]
