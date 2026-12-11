#!/bin/sh
# SPDX-License-Identifier: MIT
# The unit checks the deferred marker after local filesystems become available.
set -eu
mkdir -p "$1/multi-user.target.wants"
ln -sf /usr/lib/systemd/system/rp1-gpclk-dkms-detect.service "$1/multi-user.target.wants/rp1-gpclk-dkms-detect.service"
