#!/bin/sh
# SPDX-License-Identifier: MIT
# Run only inside the disposable qualification container with synthetic sysfs.
set -eu
test -f /.dockerenv
# Allow only package filesystem and user-switch capabilities.
caps=$(awk '/^CapEff:/{print $2}' /proc/self/status)
[ -n "$caps" ] && [ "$((0x$caps & ~203))" = 0 ] || exit 2
if awk '$5 ~ /^\/(boot|usr|etc|lib\/modules|var\/lib\/dkms)$/ { found=1 } END { exit !found }' /proc/self/mountinfo; then
    exit 2
fi
candidate=$1
policy=$2
pending=/var/lib/rp1-gpclk-dkms-detection-pending
provider=rp1-gpclk-dkms
case "$policy" in
    inactive|eligible|disabled|unsupported) ;;
    *) exit 2 ;;
esac
if [ "$policy" = disabled ]; then
    mkdir -p /etc/rp1-gpclk-dkms
    touch /etc/rp1-gpclk-dkms/disable-dkms
fi
mkdir -p /tmp/provider-actions/real
trace=/tmp/provider-actions/trace
touch "$trace"
# DKMS shell and packaged hooks use both PATH and absolute paths.
for tool in dkms modprobe insmod rmmod dtoverlay; do
    path=$(command -v "$tool") || continue
    real=/tmp/provider-actions/real/$tool
    cp -L "$path" "$real"
    chmod 755 "$real"
    rm "$path"
    cat >"$path" <<EOF
#!/bin/sh
echo "$tool \$*" >>$trace
exec "$real" "\$@"
EOF
    chmod 755 "$path"
done
verify_inactive() {
    test ! -d "/var/lib/dkms/$provider"
    if [ -d /lib/modules ]; then
        test -z "$(find /lib/modules -type f \( -name 'rp1_gpclk_dkms.ko*' -o -name 'rp1_route_controller.ko*' \) -print -quit)"
    fi
    if grep -Eq '^(dkms (add|build|install)|modprobe .*rp1|dtoverlay .*rp1)' "$trace"; then
        cat "$trace" >&2
        exit 1
    fi
}
verify_active() {
    found=0
    for kernel in /lib/modules/*+rpt-rpi-2712 /lib/modules/*+rpt-rpi-v8; do
        test -d "$kernel" || continue
        found=1
        for module in rp1_gpclk_dkms rp1_route_controller; do
            file=$(find "$kernel/updates/dkms" -name "$module.ko*")
            test "$(modinfo -F name "$file")" = "$module"
            test "$(modinfo -F vermagic "$file" | cut -d' ' -f1)" = "${kernel##*/}"
            test "$(modinfo -F version "$file")" = "$(python3 -I /usr/libexec/$provider/version_identity.py version)"
        done
    done
    test "$found" = 1
}
verify_neutral() {
    sha256sum -c /tmp/provider-actions/boot.sha256
    test ! -e /sys/module/rp1_gpclk_dkms
    test ! -e /sys/module/rp1_route_controller
    if grep -Eq '^(insmod|rmmod|modprobe|dtoverlay) .*rp1[_-](gpclk|route)' "$trace"; then exit 1; fi
}
verify_target() {
    verify_neutral
    if [ "$policy" = eligible ]; then verify_active; else verify_inactive; fi
}
mkdir -p /boot/firmware/overlays
test ! -e /boot/firmware/overlays/phase2-foreign.dtbo
echo fixture >/boot/firmware/overlays/phase2-foreign.dtbo
touch /boot/firmware/config.txt
sha256sum /boot/firmware/config.txt /boot/firmware/overlays/phase2-foreign.dtbo >/tmp/provider-actions/boot.sha256
dpkg --print-architecture
dpkg-query -W dkms
if [ "$policy" = unsupported ]; then
    test "$(dpkg --print-architecture)" = armhf
    grep -qx VERSION_CODENAME=bookworm /usr/lib/os-release
    test ! -e /etc/rp1-gpclk-dkms/disable-dkms
    test ! -e /var/lib/wsprrypi-apt/enrollment.json
    apt-get install --no-install-recommends -y "$candidate"
    test "$(python3 -I /usr/libexec/$provider/package_preflight.py policy)" = inactive
    python3 -I /usr/libexec/$provider/package_preflight.py installed
    verify_target
    dpkg --purge "$provider"
    verify_target
fi
if [ -n "${PHASE2_PASSIVE_PREDECESSOR:-}" ]; then
    test "$policy" != eligible
    apt-get install --no-install-recommends -y "$PHASE2_PASSIVE_PREDECESSOR"
    verify_target
fi
SYSTEMD_OFFLINE=1 apt-get install --no-install-recommends -y "$candidate"
test -d "$pending"
verify_inactive
# Run the actual unit entry point; repeat to check convergence.
entry=/usr/libexec/$provider/detect
grep -Fx "ExecStart=$entry" /usr/lib/systemd/system/rp1-gpclk-dkms-detect.service
touch "$pending/foreign"
if "$entry"; then exit 1; fi
test -f "$pending/foreign"
verify_inactive
rm "$pending/foreign"
"$entry"
test ! -e "$pending"
verify_target
if [ "$policy" = eligible ]; then
    cache=$(find "/var/lib/dkms/$provider" -path '*/log/.config' -print -quit)
    if [ -n "$cache" ]; then
        cp "$cache" /tmp/provider-actions/header.config
        echo '# foreign' >> "$cache"
        digest=$(sha256sum "$cache")
        old_trace=$(wc -l < "$trace")
        if dpkg -i "$candidate"; then exit 1; fi
        test "$(sha256sum "$cache")" = "$digest"
        test "$(wc -l < "$trace")" = "$old_trace"
        cp /tmp/provider-actions/header.config "$cache"
    fi
fi
"$entry"
apt-get -y --reinstall --no-install-recommends install "$candidate"
verify_target
shift 2
if [ "$#" -gt 0 ]; then
    apt-get install -y --no-install-recommends "$@"
    verify_target
fi
dpkg --remove "$provider"
dpkg --purge "$provider"
test -z "$(find /lib/modules -type f \( -name 'rp1_gpclk_dkms.ko*' -o -name 'rp1_route_controller.ko*' \) -print -quit)"
test ! -d "/var/lib/dkms/$provider"
test ! -e "$pending"
test ! -d "/usr/src/$provider-$(dpkg-deb -f "$candidate" Version | cut -d- -f1)"
cat "$trace"
verify_neutral
printf "PASS %s %s\n" "$provider" "$policy"
