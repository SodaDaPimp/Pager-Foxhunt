#!/bin/bash
# Title: Foxhunt
# Description: Hot-or-cold hunt for this client device (runs the main Foxhunt payload)
# Author: SodaDaPimp
# Version: 1.0

for p in /root/payloads/user/reconnaissance/foxhunt/payload.sh /mmc/root/payloads/user/reconnaissance/foxhunt/payload.sh; do
    [ -f "$p" ] && exec /bin/bash "$p" "$@"
done
LOG red "Main Foxhunt payload not found."
LOG "Install it to payloads/user/reconnaissance/foxhunt/"
exit 1
