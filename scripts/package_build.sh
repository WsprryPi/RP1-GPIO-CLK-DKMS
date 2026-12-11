#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
kernel=$1
shift
python3 -I /usr/libexec/rp1-gpclk-dkms/package_preflight.py build --kernel "$kernel"
case "$1" in
    KERNEL_BUILD=*) requested=${1#KERNEL_BUILD=} ;;
    *) exit 1 ;;
esac
if [ "$(realpath -e "$requested")" != "$(realpath -e "/lib/modules/$kernel/build")" ]; then
    echo "DKMS build directory differs from installed headers for $kernel" >&2
    exit 1
fi
exec make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- "$@"
