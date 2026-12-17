#!/bin/bash
# Title: Foxhunt Setup
# Description: Installs the tools Foxhunt needs and adds a plugged-in USB Wi-Fi adapter to PineAP as wlan2mon
# Author: SodaDaPimp
# Version: 1.0
# Category: reconnaissance
#
# Run it from the Pager (Payloads > reconnaissance > Foxhunt Setup) or over SSH:
#   bash payload.sh            packages + USB radio, asks before changing anything
#   bash payload.sh --yes      same, no questions
#   bash payload.sh --tools    packages only
#   bash payload.sh --radio    USB radio only
#   bash payload.sh --remove   after unplugging: take the USB radio back out of PineAP
#
# Packages need internet (Pager in Wi-Fi client mode, or shared over USB-C).
# Note: "wifi reload" briefly drops the Pager's own Wi-Fi; SSH over USB-C is not affected.

YES=0; DO_TOOLS=1; DO_RADIO=1; REMOVE=0
for a in "$@"; do
    case "$a" in
        --yes|-y) YES=1 ;;
        --tools)  DO_RADIO=0 ;;
        --radio)  DO_TOOLS=0 ;;
        --remove) REMOVE=1; DO_TOOLS=0 ;;
    esac
done

have() { command -v "$1" >/dev/null 2>&1; }
TTY=0; [ -t 1 ] && TTY=1
out() {  # out <color or ""> <text>
    echo "$2"
    [ "$TTY" = 0 ] && have LOG || return 0
    if [ -n "$1" ]; then LOG "$1" "$2"; else LOG "$2"; fi
}
ask() {
    [ "$YES" = 1 ] && return 0
    local r
    if [ -t 0 ]; then
        read -r -p "$1 [Y/n] " r
        case "$r" in ""|[Yy]*) return 0 ;; *) return 1 ;; esac
    fi
    have CONFIRMATION_DIALOG || return 0
    r=$(CONFIRMATION_DIALOG "$1") || return 1
    [ "$r" = "$DUCKYSCRIPT_USER_CONFIRMED" ]
}

LOGF=/tmp/foxhunt_setup.log
: > "$LOGF"

# ---------------------------------------------------------------- packages
opkg_ready() {
    local n=0
    while [ -f /var/lock/opkg.lock ] && [ "$n" -lt 12 ]; do sleep 5; n=$((n + 1)); done
    [ "$OPKG_UPDATED" = 1 ] && return 0
    out cyan "opkg update..."
    if opkg update >>"$LOGF" 2>&1; then OPKG_UPDATED=1; return 0; fi
    out red "opkg update failed - is the Pager online? Details: $LOGF"
    return 1
}

tools_setup() {
    out cyan "== Packages =="
    local need=() p
    { have hcitool && have hciconfig; } || need+=(bluez-utils)
    have btmon   || need+=(bluez-utils-btmon)   # OpenWrt packs btmon on its own
    have tcpdump || need+=(tcpdump)
    have stdbuf  || need+=(coreutils-stdbuf)   # lets Foxhunt read btmon live instead of in bursts
    have jq      || need+=(jq)                 # optional: cleaner Recon list parsing
    if [ "${#need[@]}" -eq 0 ]; then
        out green "All tools already installed"
        return 0
    fi
    out "" "Missing: ${need[*]}"
    ask "Install ${need[*]}? (needs internet)" || { out yellow "Skipped packages"; return 0; }
    opkg_ready || return 1
    for p in "${need[@]}"; do
        if opkg install "$p" >>"$LOGF" 2>&1; then
            out green "Installed $p"
        elif [ "$p" = coreutils-stdbuf ] || [ "$p" = jq ]; then
            out yellow "Could not install $p (optional, Foxhunt still works)"
        else
            out red "Could not install $p - see $LOGF"
        fi
    done
}

# ---------------------------------------------------------------- USB radio
internal_phys() {
    local i p list=" "
    for i in /sys/class/net/wlan0* /sys/class/net/wlan1*; do
        [ -e "$i/phy80211" ] || continue
        p=$(basename "$(readlink -f "$i/phy80211")")
        case "$list" in *" $p "*) ;; *) list="$list$p " ;; esac
    done
    echo "$list"
}

external_phy() {
    local internal p n
    internal=$(internal_phys)
    for p in /sys/class/ieee80211/*; do
        [ -e "$p" ] || continue
        n=${p##*/}
        case "$internal" in *" $n "*) continue ;; esac
        echo "$n"; return 0
    done
    return 1
}

driver_hint() {  # vid:pid -> kmod package
    case "$1" in
        0e8d:7612|0e8d:7632|0846:9053|0b05:17eb) echo "kmod-mt76x2u (MT7612U)" ;;
        0e8d:7610|0e8d:7650)                     echo "kmod-mt76x0u (MT7610U)" ;;
        0e8d:7961)                               echo "kmod-mt7921u (MT7921AU)" ;;
        148f:7601)                               echo "kmod-mt7601u (MT7601U, 2.4 GHz only)" ;;
        148f:3070|148f:5370|148f:5372|148f:5572) echo "kmod-rt2800-usb (Ralink)" ;;
        0bda:*)                                  echo "none - Realtek has no driver on the Pager" ;;
        *)                                       echo "" ;;
    esac
}

list_usb() {
    local d vid pid prod cls
    for d in /sys/bus/usb/devices/*; do
        [ -f "$d/idVendor" ] || continue
        cls=$(cat "$d/bDeviceClass" 2>/dev/null)
        [ "$cls" = 09 ] && continue          # hubs
        vid=$(cat "$d/idVendor"); pid=$(cat "$d/idProduct")
        prod=$(cat "$d/product" 2>/dev/null)
        echo "$vid:$pid $prod"
    done
}

wait_iface() {
    local n=0
    while [ "$n" -lt 20 ]; do
        [ -d "/sys/class/net/$1" ] && return 0
        sleep 1; n=$((n + 1))
    done
    return 1
}

radio_remove() {
    out cyan "== Removing USB radio from PineAP =="
    if [ -d /sys/class/net/wlan2mon ]; then
        out yellow "wlan2mon is still there - unplug the adapter first"
        return 1
    fi
    uci -q get wireless.radio2 >/dev/null && uci set wireless.radio2.disabled='1'
    uci -q get wireless.default_radio2 >/dev/null && uci set wireless.default_radio2.disabled='1'
    if uci -q get pineapd.wlan2mon >/dev/null; then
        uci set pineapd.wlan2mon.disable='1'
        uci set pineapd.wlan2mon.hop='0'
        uci set pineapd.wlan2mon.inject='0'
    fi
    uci commit wireless; uci commit pineapd
    wifi reload >>"$LOGF" 2>&1
    service pineapd restart >>"$LOGF" 2>&1
    out green "Done. PineAP is back to the built-in radios."
}

radio_setup() {
    out cyan "== USB Wi-Fi radio =="
    local phy dev upath band bands hint line
    if [ -d /sys/class/net/wlan2mon ]; then
        out green "wlan2mon is already up - nothing to do"
        iw dev wlan2mon info 2>/dev/null | grep -E 'wiphy|type|channel' | while read -r line; do out "" "  $line"; done
        return 0
    fi

    phy=$(external_phy)
    if [ -z "$phy" ]; then
        out yellow "No USB Wi-Fi radio is running."
        local found=0 u usbs=()
        mapfile -t usbs < <(list_usb)
        for u in "${usbs[@]}"; do
            [ -n "$u" ] || continue
            hint=$(driver_hint "${u%% *}")
            [ -n "$hint" ] || continue
            found=1
            out "" "Found $u"
            out "" "  Driver: $hint"
            case "$hint" in none*) continue ;; esac
            if ask "Try: opkg install ${hint%% *}? It only works if it matches the Pager's kernel."; then
                opkg_ready && { opkg install "${hint%% *}" >>"$LOGF" 2>&1 && out green "Installed ${hint%% *} - unplug and replug the adapter, then run this again" || out red "opkg refused ${hint%% *} (not built for this firmware). Use a supported adapter."; }
            fi
        done
        [ "$found" = 1 ] || out "" "Plug the adapter into the USB-A port, wait 5 s, and run this again."
        out "" "Drivers on this firmware:"
        ls /lib/modules/"$(uname -r)"/ 2>/dev/null | grep -iE '^(mt76|mt79|rt2800|mt7601)' | sed 's/^/  /' | while read -r line; do out "" "$line"; done
        return 1
    fi

    dev=$(readlink -f "/sys/class/ieee80211/$phy/device")
    upath=${dev#/sys/devices/}
    band=2g; bands=2
    if iw phy "$phy" info 2>/dev/null | grep -qE ' 5[0-9]{3}(\.[0-9]+)? MHz'; then
        band=5g; bands="2,5"
        iw phy "$phy" info 2>/dev/null | grep -qE ' 24[0-9]{2}(\.[0-9]+)? MHz' || bands=5
    fi
    out "" "Found $phy on $upath (bands $bands)"
    ask "Add it to PineAP as wlan2mon? (wifi reload + PineAP restart)" || { out yellow "Skipped"; return 0; }

    # same layout Hak5's External MediaTek Loader uses: radio2 / default_radio2 / pineapd.wlan2mon
    uci -q delete wireless.radio2
    uci -q delete wireless.default_radio2
    uci set wireless.radio2=wifi-device
    uci set wireless.radio2.type='mac80211'
    uci set wireless.radio2.path="$upath"
    uci set wireless.radio2.band="$band"
    uci set wireless.radio2.channel='auto'
    uci set wireless.radio2.disabled='0'
    uci set wireless.default_radio2=wifi-iface
    uci set wireless.default_radio2.device='radio2'
    uci set wireless.default_radio2.ifname='wlan2mon'
    uci set wireless.default_radio2.mode='monitor'
    uci set wireless.default_radio2.disabled='0'

    uci -q delete pineapd.wlan2mon
    uci set pineapd.wlan2mon=interface
    uci set pineapd.wlan2mon.device='wlan2mon'
    uci set pineapd.wlan2mon.disable='0'
    uci set pineapd.wlan2mon.bands="$bands"
    uci set pineapd.wlan2mon.primary='0'
    uci set pineapd.wlan2mon.inject='0'
    uci set pineapd.wlan2mon.hop='1'
    uci set pineapd.wlan2mon.hopspeed='fast'
    uci set pineapd.wlan2mon.chantype='max'

    uci commit wireless
    uci commit pineapd
    out cyan "Reloading Wi-Fi..."
    wifi reload >>"$LOGF" 2>&1
    if wait_iface wlan2mon; then
        out cyan "Restarting PineAP..."
        service pineapd restart >>"$LOGF" 2>&1
        sleep 2
        out green "wlan2mon is ready. Foxhunt will offer 'USB directional' now."
    else
        out red "wlan2mon did not appear. Check: dmesg | tail -n 30"
        return 1
    fi
}

# ---------------------------------------------------------------- run
out green "FOXHUNT SETUP by SodaDaPimp"
if [ "$REMOVE" = 1 ]; then
    radio_remove
    exit $?
fi
[ "$DO_TOOLS" = 1 ] && tools_setup
[ "$DO_RADIO" = 1 ] && radio_setup
out green "Setup finished. Log: $LOGF"
exit 0
