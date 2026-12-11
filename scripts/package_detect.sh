#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
name=rp1-gpclk-dkms
pending=/var/lib/rp1-gpclk-dkms-detection-pending
target=$(python3 -I /usr/libexec/rp1-gpclk-dkms/package_preflight.py policy)
[ -d "$pending" ] || exit 0
[ "$target" != deferred ] || exit 1
case "$(dpkg-query -W -f='${db:Status-Status}' "$name")" in
    installed) dpkg-reconfigure --frontend=noninteractive "$name" ;;
    unpacked|half-configured) dpkg --configure "$name" ;;
    *) exit 1 ;;
esac
test ! -e "$pending"
