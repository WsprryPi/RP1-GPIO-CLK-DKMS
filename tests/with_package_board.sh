#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

# Populate only a new, private container tmpfs. Never write to host sysfs.
[ -f /.dockerenv ]
[ "$(stat -f -c %T /sys)" = tmpfs ]
[ ! -e /sys/firmware ]
case "$1" in
    pi5) model='Raspberry Pi 5 Model B Rev 1.0'; board=5-model-b; soc=bcm2712 ;;
    cm5) model='Raspberry Pi Compute Module 5 Rev 1.0'; board=5-compute-module; soc=bcm2712 ;;
    pi4) model='Raspberry Pi 4 Model B Rev 1.5'; board=4-model-b; soc=bcm2711 ;;
    *) exit 2 ;;
esac
shift
tree=/sys/firmware/devicetree/base
mkdir -p "$tree"
printf '%s\0' "$model" > "$tree/model"
printf 'raspberrypi,%s\0brcm,%s\0' "$board" "$soc" > "$tree/compatible"
chmod 0444 "$tree/model" "$tree/compatible"
exec "$@"
