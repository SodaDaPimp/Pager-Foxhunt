# Foxhunt for the WiFi Pineapple Pager

**Created by [SodaDaPimp](https://github.com/SodaDaPimp)**

A hot-or-cold finder. Pick a Wi-Fi access point or client, a Bluetooth device, or let it look for
Bluetooth trackers. As you walk, the Pager shows the signal, a bar, and WARMER / colder. The D-pad
LEDs work as a bar graph, and the clicks speed up like a Geiger counter as you get closer.

```
>> WARM <<  best -62
 -62 [######------] WARMER
 -56 [#######-----] WARMER
>> HOT <<  best -51
```

| Level       | Wi-Fi       | Bluetooth   | LEDs              |
|-------------|-------------|-------------|-------------------|
| COLD        | below -78   | below -86   | 1 blue            |
| COOL        | -78 to -68  | -86 to -77  | 2 cyan            |
| WARM        | -67 to -56  | -76 to -68  | 3 yellow          |
| HOT         | -55 to -46  | -67 to -59  | 4 red             |
| BURNING HOT | -45 and up  | -58 and up  | 4 red, flashing, plus a buzz |

The steps are at the top of `payload.sh` (`WIFI_STEPS`, `BLE_STEPS`) if you want to change them.

## Install

1. Plug the Pager into the PC with USB-C.
2. In this folder run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\deploy.ps1
   ```
   Type the Pager's root password when ssh asks. It installs four payloads:
   - `user/reconnaissance/foxhunt`, the main payload with a menu
   - `user/reconnaissance/foxhunt_setup`, a one-time setup
   - `recon/access_point/foxhunt` and `recon/client/foxhunt`, which start a hunt straight from Recon
3. Connect the Pager to the internet (Wi-Fi client mode), then run **Payloads > reconnaissance >
   Foxhunt Setup** once. It installs the Bluetooth tools and adds a USB radio if one is plugged in.

## Using it

**From Recon (no typing):** open an access point or a client in Recon and launch **Foxhunt**. It
locks the radio onto that channel and starts.

**From Payloads > reconnaissance > Foxhunt:**

| Menu item              | What it does |
|------------------------|--------------|
| Wi-Fi: pick from Recon | List of access points Recon has seen, strongest first |
| Wi-Fi: type a MAC      | Any AP or client. Enter 0 for the channel and it looks it up in Recon |
| BLE: find trackers     | AirTag / Find My, Tile, Samsung SmartTag, Google Find Hub. Choose "away from owner" or "all" |
| BLE: scan & pick       | 12-second scan, then pick a device by signal and name. Trackers show by type ("AirTag away", "Tile") |
| BLE: type a MAC        | A Bluetooth address you already know |
| Sound: ON/OFF          | Silent mode. The LEDs and buzz still work. The setting is remembered |

**Buttons while hunting:** A or B stops. In tracker mode any other button jumps to the next tracker.

**If you have a USB directional radio**, Foxhunt asks which antenna to use. With USB it reads only
that radio (tcpdump on `wlan2mon`), so the antenna's direction counts. With the built-in radio it uses
PineAP's own signal reader (`_pineap MONITOR`).

## Finding the direction

- **Built-in antennas pick up from every direction**, so walk and watch for WARMER. Turn back when it
  says colder.
- **Use your body as a shield:** hold the Pager flat against your chest and turn slowly in a full
  circle. Where the signal is weakest, the target is behind you.
- **With a Yagi or panel antenna:** stand still, sweep slowly, and stop where the number is highest.
  That's the direction. Walk that way and sweep again.
- **"best" is the strongest reading so far.** If you are well below it, you've passed the target.
- Up close everything reads BURNING HOT. Point the antenna away (or shield with your body) to narrow
  it down.

## Bluetooth trackers: what "away from owner" means

- **AirTag / Find My:** when a tag has been away from its owner's iPhone for a while, it sends a
  longer advert (Apple type 0x12, 25 bytes). Its address then stays the same for up to a day. Near
  its owner it sends a short version (2 bytes) and changes address about every 15 minutes.
- **Google Find Hub:** frame 0x41 means it is in anti-tracking mode (away from owner). 0x40 is normal.
- **Tile and SmartTag** don't say whether the owner is near, so they always show up.
- If the tag you are following goes quiet for about 12 seconds, Foxhunt locks onto the strongest
  tracker it still hears and says so. That's usually the same tag with a new address.

## USB directional radio (wlan2mon)

**Adapters that work.** The Pager can only use a USB adapter whose driver is already in its firmware.
Packages from the normal OpenWrt feeds usually won't load on the Pager's own kernel.

| Adapter | Chip | Notes |
|---|---|---|
| Hak5 MK7AC | MT7612U | Plug and play, per the notes on Hak5's External MediaTek Loader payload |
| ALFA AWUS036AXML and other MT7921AU adapters | MT7921AU | Same chip family as the Pager's built-in 5 GHz radio. Foxhunt Setup adds it |
| Other MT7612U / MT7610U adapters | mt76x2u / mt76x0u | Works if the Pager has the driver. Setup checks this |
| Realtek (RTL8812AU etc.) | - | No driver on the Pager |

Pick one with **removable RP-SMA antennas** and swap a whip for a directional antenna. A 2.4 GHz Yagi
(about 25-30 degree beam) works outdoors and through walls. A dual-band panel or patch (about
60 degrees) is better indoors and for 5 GHz. Strong adapters can pull more power than the USB-A port
gives. If the Pager reboots or the adapter drops out, use a powered hub or a Y-cable to a power bank.

**What Foxhunt Setup does.** These are the same steps as Hak5's own "External MediaTek Loader"
payload. To do them by hand over SSH:

```sh
opkg update
opkg install bluez-utils bluez-utils-btmon tcpdump coreutils-stdbuf jq   # btmon is its own package; stdbuf lets Foxhunt read Bluetooth live; jq is optional

# plug in the adapter and wait 5 s; find the new phy (not the one wlan0*/wlan1* use)
ls /sys/class/ieee80211/
readlink -f /sys/class/ieee80211/phy2/device   # use your phy; drop the leading /sys/devices/ for the path below

uci set wireless.radio2=wifi-device
uci set wireless.radio2.type='mac80211'
uci set wireless.radio2.path='platform/...your path.../1-1:1.0'
uci set wireless.radio2.band='5g'
uci set wireless.radio2.channel='auto'
uci set wireless.radio2.disabled='0'
uci set wireless.default_radio2=wifi-iface
uci set wireless.default_radio2.device='radio2'
uci set wireless.default_radio2.ifname='wlan2mon'
uci set wireless.default_radio2.mode='monitor'
uci set wireless.default_radio2.disabled='0'
uci set pineapd.wlan2mon=interface
uci set pineapd.wlan2mon.device='wlan2mon'
uci set pineapd.wlan2mon.disable='0'
uci set pineapd.wlan2mon.bands='2,5'
uci set pineapd.wlan2mon.primary='0'
uci set pineapd.wlan2mon.inject='0'
uci set pineapd.wlan2mon.hop='1'
uci set pineapd.wlan2mon.hopspeed='fast'
uci set pineapd.wlan2mon.chantype='max'
uci commit wireless
uci commit pineapd
wifi reload
service pineapd restart
iw dev wlan2mon info
```

After unplugging the adapter, run `bash /root/payloads/user/reconnaissance/foxhunt_setup/payload.sh --remove`.
That puts PineAP back on the built-in radios.

During a hunt Foxhunt fixes `wlan2mon` on the target's channel (`_pineap INTERFACE SET wlan2mon
CHANNEL n`). When you stop, it goes back to hopping.

## Fixes compared with the guide this started from

- The Recon client variable is `_RECON_SELECTED_CLIENT_MAC_ADDRESS`, not `_RECON_SELECTED_CLIENT_MAC`.
  This is checked against Hak5's own example payloads.
- btmon never prints Apple data as `4c 00 12`. It decodes it into `Company: Apple, Inc. (76)` and
  `Type: Unknown (18)`, so a raw-byte filter never matches. Foxhunt reads the decoded lines and
  handles both btmon versions.
- Extended Bluetooth reports print the signal *before* the data. A parser that waits for the data and
  then the signal misses them.
- `hcitool lescan` needs `--duplicates`. Without it you get one reading per device and then silence.
- Wi-Fi uses one long-running reader instead of starting tcpdump for every packet. It filters on
  `wlan addr2` (frames the target sends) rather than `ether host`, because `ether host` also counts
  the AP's frames *to* the target.
- The channel lock uses the Pager's own `PINEAPPLE_EXAMINE_BSSID` / `_CHANNEL` (or `_pineap
  INTERFACE SET` for the USB radio), so PineAP doesn't hop the radio back off the channel.
- On OpenWrt 24.10, `btmon` comes in its own package, `bluez-utils-btmon`, so installing `bluez-utils`
  alone doesn't give you btmon. btmon (bluez 5.72) also never flushes its output, so in a pipe the
  readings arrive in bursts unless `stdbuf` (package `coreutils-stdbuf`) is installed.
- Stock OpenWrt BusyBox has no `pkill`, `timeout` or `script`, no fractional `sleep`, and its `sort`
  has no `-t`/`-k`. Foxhunt works without all of them: it uses `pgrep` + `kill`, its own time limit,
  and plain `sort -nr`.
- Two things from that guide are left out. The `kmod-*` installs are not needed for adapters the
  Pager already supports, and the "disable_usb_sg" fix couldn't be confirmed as needed.

## Not yet checked on a real Pager

This was built from Hak5's payload repo, the bluez 5.72 source and OpenWrt 24.10's package and
BusyBox settings, then tested on a PC with fake Pager commands and BusyBox's own tools. Things to
watch on the first real run:

- The LED bar graph uses the same LED API as Hak5's Device Hunter. If the LEDs stay dark, the
  fallback `LED` command is used only when that API is missing.
- That `_pineap MONITOR` and `PINEAPPLE_EXAMINE_BSSID` act the same with your firmware.
- That the A/B buttons stop the hunt. The button events are the 16-byte kind Hak5's own payloads read.
- To see errors, run a payload over SSH instead of from the screen:
  `bash -x /root/payloads/user/reconnaissance/foxhunt/payload.sh`

## Tests

`bash tests/run_tests.sh` runs about 220 checks with fake Pager commands (takes about 4 minutes).
They cover:

- the parsers, with recorded btmon and tcpdump text, under GNU awk, POSIX awk and BusyBox awk
- every menu path, Recon launches, the USB radio and its channel sweep, and tracker switching
- the A button and arrow buttons, sent as real input events
- the hunt stopping cleanly with no helper programs left running
- things going wrong: the signal reader crashing, a crashed earlier run, starting twice,
  firmware without `LIST_PICKER`, Bluetooth on `hci1`, an empty Recon list, and Hak5's LED library
- a "stock OpenWrt" run with no `pkill`, `timeout`, `stdbuf`, `script` or `jq`
- the setup payload

To use BusyBox's awk, sort, grep, sed and hexdump (what the Pager runs), put `busybox` on the
PATH or run `FOXHUNT_BUSYBOX=/path/to/busybox bash tests/run_tests.sh`.

`powershell -ExecutionPolicy Bypass -File .\tests\deploy_check.ps1` checks `deploy.ps1` without a
Pager. It sends the install script through the same PowerShell pipe into Git Bash, installs into a
temp folder, and checks that every file arrives unchanged.

## Be legal

Only hunt devices you own or have permission to locate. Tracker mode is meant for finding trackers
hidden on you, your car or your bags.

## Author

Foxhunt (the payloads, the setup payload, the installer and the test kit) was created by
**[SodaDaPimp](https://github.com/SodaDaPimp)**. Copyright (c) 2026 SodaDaPimp.
