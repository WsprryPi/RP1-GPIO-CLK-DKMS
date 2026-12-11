#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify passive package payload and fail-before-DKMS administration guards."""
import sys as _identity_sys
from pathlib import Path as _IdentityPath
_identity_sys.path.insert(0, str(_IdentityPath(__file__).resolve().parents[1]/'scripts'))
from version_identity import VERSION, DEBIAN, COMPATIBILITY, expand
from pathlib import Path
import os
import hashlib
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import package_stage as stage
import package_preflight as guard

ROOT = Path(__file__).resolve().parents[1]


class Tests(unittest.TestCase):
    def test_positive_target_identity(self):
        pi5 = ['raspberrypi,5-model-b', 'brcm,bcm2712']
        pi4 = ['raspberrypi,4-model-b', 'brcm,bcm2711']
        self.assertEqual(guard.classify('Raspberry Pi 5 Model B Rev 1.0', pi5), 'eligible')
        self.assertEqual(guard.classify('Raspberry Pi Compute Module 5 Rev 1.1',
                         ['raspberrypi,5-compute-module', 'brcm,bcm2712']), 'eligible')
        self.assertEqual(guard.classify('Raspberry Pi 4 Model B Rev 1.5', pi4), 'inactive')
        for model, board, chip, expected in (
            ('5', '5-model-b', '2712', 'eligible'),
            ('Compute Module 5 Lite', '5-compute-module', '2712', 'eligible'),
            ('3 Model B+', '3-model-b-plus', '2837', 'inactive'),
            ('2 Model B rev 1.2', '2-model-b-rev2', '2837', 'inactive'),
            ('Compute Module 4 IO Board', '4-compute-module', '2711', 'inactive'),
            ('Model B rev2', 'model-b-rev2', '2835', 'inactive')):
            self.assertEqual(guard.classify('Raspberry Pi '+model, ['raspberrypi,'+board, 'brcm,bcm'+chip]), expected)
        for model, ids in [('Raspberry Pi 400', pi4), ('Raspberry Pi 5', pi4),
                           ('Raspberry Pi 5', pi5 + pi4), ('Raspberry Pi 5', [])]:
            with self.subTest(model=model, ids=ids), self.assertRaises(ValueError):
                guard.classify(model, ids)

    def test_enrollment_optout_and_deferred_detection(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()):
            root = Path(directory).resolve()
            (root/'var/lib').mkdir(parents=True)
            with patch.dict(os.environ, SYSTEMD_OFFLINE='1'):
                self.assertEqual(guard.policy(root, guard.regular), 'deferred')
                guard.marker(root, 'defer')
                guard.marker(root, 'defer')
            tree = root/'sys/firmware/devicetree/base'
            tree.mkdir(parents=True)
            (tree/'model').write_bytes(b'Raspberry Pi 5\0')
            (tree/'compatible').write_bytes(b'raspberrypi,5-model-b\0brcm,bcm2712\0')
            with patch.dict(os.environ, SYSTEMD_OFFLINE='0'), patch.object(
                    guard.subprocess, 'check_output', return_value='arm64') as architecture:
                with patch.object(guard.platform, 'freedesktop_os_release', return_value={'VERSION_CODENAME':'bookworm'}) as release:
                    architecture.return_value = 'armhf'
                    self.assertEqual(guard.policy(root, guard.regular), 'inactive')
                    record = root/'var/lib/wsprrypi-apt/enrollment.json'
                    record.parent.mkdir()
                    for choice in ('auto', 'preserve'):
                        record.write_text('{"rp1":"'+choice+'"}')
                        self.assertEqual(guard.policy(root, guard.regular), 'inactive')
                    record.unlink()
                    release.return_value = {'VERSION_CODENAME':'trixie'}
                    self.assertEqual(guard.policy(root, guard.regular), 'eligible')
                    release.return_value = {}
                    with self.assertRaises(ValueError):
                        guard.policy(root, guard.regular)
                    for invalid in ('', 'amd64'):
                        architecture.return_value = invalid
                        with self.assertRaises(ValueError):
                            guard.policy(root, guard.regular)
                    architecture.return_value = 'arm64'
                self.assertEqual(guard.policy(root, guard.regular), 'eligible')
                guard.marker(root, 'clear')
                record = root/'var/lib/wsprrypi-apt/enrollment.json'
                for choice, result in [('disabled', 'inactive'), ('auto', 'eligible'), ('preserve', 'eligible')]:
                    record.write_text('{"rp1":"'+choice+'"}')
                    self.assertEqual(guard.policy(root, guard.regular), result)
                for invalid in ('[]', '{}', '{"rp1":"none"}', '{"rp1":"disabled","rp1":"auto"}'):
                    record.write_text(invalid)
                    with self.assertRaises(ValueError):
                        guard.policy(root, guard.regular)
                record.unlink()
                marker = root/'etc/rp1-gpclk-dkms/disable-dkms'
                marker.parent.mkdir(parents=True)
                marker.touch()
                self.assertEqual(guard.policy(root, guard.regular), 'inactive')
                os.link(marker, marker.parent/'linked')
                with self.assertRaises(ValueError):
                    guard.policy(root, guard.regular)
                self.assertTrue(marker.exists())

    def test_bookworm_kernel_config_cache(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()):
            root = Path(directory).resolve()
            version = root/'cache'
            source = root/'source'
            source.mkdir()
            kernel = '6.12.115+rpt-rpi-v8'
            headers = root/'usr/src'/('linux-headers-'+kernel)
            headers.mkdir(parents=True)
            build = root/'lib/modules'/kernel/'build'
            build.parent.mkdir(parents=True)
            build.symlink_to(headers)
            reference = headers/'.config'
            reference.write_bytes(b'kernel config')
            (headers/'include/config').mkdir(parents=True)
            (headers/'include/config/kernel.release').write_text(kernel+'\n')
            copy = version/kernel/'aarch64/log/.config'
            copy.parent.mkdir(parents=True)
            copy.write_bytes(reference.read_bytes())
            guard.cache_ownership(version, source, root)
            copy.write_bytes(b'foreign')
            with self.assertRaises(ValueError):
                guard.cache_ownership(version, source, root)
            self.assertEqual(copy.read_bytes(), b'foreign')
            copy.unlink()
            os.link(reference, copy)
            with self.assertRaises(ValueError):
                guard.cache_ownership(version, source, root)
            copy.unlink()
            copy.symlink_to(reference)
            with self.assertRaises(ValueError):
                guard.cache_ownership(version, source, root)
            copy.unlink()
            copy.write_bytes(reference.read_bytes())
            headers.chmod(0o777)
            with self.assertRaises(ValueError):
                guard.cache_ownership(version, source, root)
            headers.chmod(0o755)
            build.unlink()
            build.symlink_to(source)
            with self.assertRaises(ValueError):
                guard.cache_ownership(version, source, root)

    def test_dkms_hook_requires_successful_positive_policy(self):
        config = stage.render_dkms((ROOT/'dkms.conf').read_text())
        config = config.replace('/usr/bin/dpkg --print-architecture', 'echo armhf')
        policy = '/usr/bin/python3 -I /usr/libexec/rp1-gpclk-dkms/package_preflight.py policy'
        self.assertIn(policy, config)
        for output, status in [('eligible', 0), ('inactive', 0), ('deferred', 0),
                               ('unknown', 0), ('', 1), ('eligible', 1)]:
            script = config.replace(policy, f"echo '{output}'; exit {status}")
            script += '\ntest "${STRIP[*]}" = "no no" || exit 1\n'
            if output == 'eligible' and status == 0:
                script += 'test "$AUTOINSTALL" = yes && [[ 6.12.119+rpt-rpi-v8 =~ $BUILD_EXCLUSIVE_KERNEL ]]'
            else:
                script += 'test -z "$AUTOINSTALL" && ! [[ 6.12.119+rpt-rpi-v8 =~ $BUILD_EXCLUSIVE_KERNEL ]]'
            with self.subTest(output=output, status=status):
                subprocess.run(['bash', '-c', script], check=True)

    def test_package_build_and_module_closure(self):
        sources = stage.payload_sources()
        self.assertIn(('usr/src/rp1-gpclk-dkms-' + VERSION + '/controller/main.c'), sources)
        for name in ('rp1_gpclk.h', 'rp1_route_admin.h'):
            self.assertIn(('usr/src/rp1-gpclk-dkms-' + VERSION + '/include/uapi/linux/')+name, sources)
        rendered = stage.render_dkms((ROOT/'dkms.conf').read_text())
        for value in (('PACKAGE_VERSION="' + VERSION + '"'), 'RP1_RUNTIME_CONTROLLER=1',
                      'BUILT_MODULE_NAME[1]="rp1_route_controller"'):
            self.assertIn(value, rendered)
        self.assertNotIn('#MODULE_VERSION#', rendered)
        self.assertEqual((ROOT/'debian/rp1-gpclk-dkms.dkms').read_text(), 'debian/build/dkms.conf\n')
        rules = (ROOT/'debian/rules').read_text()
        self.assertIn('override_dh_installsystemd:', rules)
        self.assertNotIn('dh_installsystemd --', rules)
        for name in ('rp1-gpclk-route-manager.socket', 'rp1-gpclk-route-manager@.service'):
            self.assertEqual(sources['usr/lib/systemd/system/'+name], 'systemd/'+name)
        self.assertIn('dh_builddeb -- -Zgzip -z9 --threads-max=1', (ROOT/'debian/rules').read_text())
        self.assertFalse(any(p.startswith(('boot/', 'etc/', 'dev/', 'lib/modules/')) for p in sources))

    def test_passive_scripts(self):
        for name in ('preinst', 'postinst', 'prerm'):
            text = (ROOT/f'debian/rp1-gpclk-dkms.{name}').read_text()
            for token in ('systemctl', 'deb-systemd', 'modprobe', 'insmod', 'rmmod',
                          'dtoverlay', '/boot/', 'gpioset'):
                self.assertNotIn(token, text)
        self.assertIn('package_preflight.py configure', (ROOT/'debian/rp1-gpclk-dkms.postinst').read_text())
        self.assertIn('package_preflight.py remove', (ROOT/'debian/rp1-gpclk-dkms.prerm').read_text())

    def test_guard_preserves_inactive_and_foreign_state(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()):
            root = Path(directory).resolve()
            guard.check(root)
            for name in ('sys/module/rp1_gpclk_dkms', 'sys/module/rp1_route_controller',
                         'dev/rp1-gpclk', 'etc/rp1-gpclk-dkms/runtime-controller.json',
                         'var/lib/rp1-gpclk-dkms/runtime-admin',
                         'etc/systemd/system/wsprrypi.service.d/90-rp1-route-inhibit.conf'):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'foreign')
                with self.assertRaises(ValueError):
                    guard.check(root)
                self.assertEqual(path.read_bytes(), b'foreign')
                path.unlink()
            path.symlink_to(root/'missing')
            with self.assertRaises(ValueError):
                guard.check(root)

    def test_framework_actions_and_dynamic_inputs_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()):
            root = Path(directory).resolve()
            path = root/'etc/dkms/framework.conf'
            path.parent.mkdir(parents=True)
            for value in ('modprobe_on_install="false"', 'post_transaction="echo unsafe"',
                          'symlink_modules="yes"', 'source_tree="/foreign"',
                          'mok_signing_key="$(touch /foreign)"', '. /foreign'):
                path.write_text(value+'\n')
                with self.assertRaises(ValueError):
                    guard.check(root)
            path.write_text('# administrator configuration\nmodprobe_on_install=""\n')
            guard.check(root)

    def test_generated_module_ownership_and_compression(self):
        import gzip
        import lzma
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()), patch.object(guard, 'native_features', return_value={'+XZ', '+ZLIB', '+ZSTD'}):
            root = Path(directory).resolve()
            kernel = '6.18.50+rpt-rpi-2712'
            module = root/'lib/modules'/kernel/'updates/dkms/rp1_gpclk_dkms.ko.xz'
            module.parent.mkdir(parents=True)
            configuration = root/'lib/modules'/kernel/'build/.config'
            configuration.parent.mkdir()
            configuration.write_text('# unsigned header fixture\n')
            elf = ('\x7fELF\x02\x01\x00version=' + VERSION + '\x00fixture').encode("latin1")
            module.write_bytes(lzma.compress(elf))
            with self.assertRaises(ValueError):
                guard.check(root)
            base = root/('var/lib/dkms/rp1-gpclk-dkms/' + VERSION + '')
            cache = base/kernel/'aarch64/module/rp1_gpclk_dkms.ko'
            cache.parent.mkdir(parents=True)
            cache.write_bytes(elf)
            source = root/('usr/src/rp1-gpclk-dkms-' + VERSION + '')
            source.mkdir(parents=True)
            config = source/'dkms.conf'
            config.write_bytes(b'fixture package-owned configuration')
            database = root/'var/lib/dpkg/info'
            database.mkdir(parents=True)
            (database/'rp1-gpclk-dkms.list').write_text('/'+str(source.relative_to(root))+'\n/'+
                                                       str(config.relative_to(root))+'\n')
            (database/'rp1-gpclk-dkms.md5sums').write_text(
                hashlib.md5(config.read_bytes()).hexdigest()+'  '+str(config.relative_to(root))+'\n')
            (base/'source').symlink_to(source)
            guard.check(root)
            guard.check(root, 'remove')
            cache.write_bytes(elf+b'substitution')
            with self.assertRaises(ValueError):
                guard.check(root, 'remove')
            self.assertEqual(lzma.decompress(module.read_bytes()), elf)
            cache.write_bytes(elf)
            module.unlink()
            module = module.with_suffix('.gz')
            module.write_bytes(gzip.compress(elf))
            guard.check(root, 'remove')
            import bz2
            module.unlink()
            module = module.with_suffix('.bz2')
            module.write_bytes(bz2.compress(elf))
            self.assertEqual(guard.module_elf(module), elf)
            with self.assertRaisesRegex(ValueError, 'bzip2'):
                guard.check(root, 'remove')
            if sys.platform == 'linux':
                import subprocess
                module.unlink()
                module = module.with_suffix('.zst')
                module.write_bytes(subprocess.check_output(['/usr/bin/zstd', '-q', '-c'], input=elf))
                guard.check(root, 'remove')
            backup = base.parent/'original_module'
            backup.mkdir()
            with self.assertRaises(ValueError):
                guard.check(root, 'remove')

    def test_pre_unpack_rejects_foreign_or_modified_files(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()):
            root = Path(directory).resolve()
            target = root/'usr/sbin/rp1-gpclk-route-manager'
            target.parent.mkdir(parents=True)
            target.write_bytes(b'foreign administrator bytes')
            with self.assertRaisesRegex(ValueError, 'foreign package payload'):
                guard.check(root, 'unpack')
            self.assertEqual(target.read_bytes(), b'foreign administrator bytes')
            target.unlink()
            target.symlink_to(root/'missing')
            with self.assertRaises(ValueError):
                guard.check(root, 'unpack')
            self.assertTrue(target.is_symlink())

    def test_signing_and_multiple_kernel_headers(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()):
            root = Path(directory).resolve()
            distribution = root/'etc/os-release'
            distribution.parent.mkdir(parents=True)
            distribution.write_text('ID=debian\n')
            for kernel in ('6.12.75+rpt-rpi-v8', '6.18.34+rpt-rpi-2712'):
                config = root/'lib/modules'/kernel/'build/.config'
                config.parent.mkdir(parents=True)
                config.write_text('CONFIG_MODULE_SIG_HASH="sha256"\n')
                signer = config.parent/'scripts/sign-file'
                signer.parent.mkdir()
                signer.write_text('#!/bin/sh\nexit 0\n')
                signer.chmod(0o755)
            with self.assertRaises(FileNotFoundError):
                guard.check(root)
            key = root/'var/lib/dkms/mok.key'
            key.parent.mkdir(parents=True)
            key.write_bytes(b'fixture existing key, never distributed')
            key.chmod(0o600)
            cert = key.with_name('mok.pub')
            cert.write_bytes(b'\xff\x00public certificate')
            guard.check(root)
            configuration = root/'etc/dkms/framework.conf'
            configuration.parent.mkdir(parents=True)
            configuration.write_text('sign_file="/foreign-signing-tool"\n')
            with self.assertRaises(OSError):
                guard.check(root)
            configuration.unlink()
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                guard.check(root)
            self.assertEqual(cert.read_bytes(), b'\xff\x00public certificate')
            (root/'lib/modules/6.18.34+rpt-rpi-2712/build/.config').unlink()
            with self.assertRaises(ValueError):
                guard.check(root)
            guard.check(root, 'remove')

    def test_effective_auto_conf_signing_cannot_bypass_key_preflight(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, 'OWNER_UID', os.getuid()):
            root = Path(directory).resolve()
            build = root/'lib/modules/6.18.50+rpt-rpi-2712/build'
            build.mkdir(parents=True)
            (build/'.config').write_text('# unsigned fallback\n')
            effective = build/'include/config/auto.conf'
            effective.parent.mkdir(parents=True)
            effective.write_text('CONFIG_MODULE_SIG_HASH="sha256"\n')
            signer = build/'scripts/sign-file'
            signer.parent.mkdir()
            signer.write_text('#!/bin/sh\nexit 0\n')
            signer.chmod(0o755)
            distro = root/'etc/os-release'
            distro.parent.mkdir()
            distro.write_text('ID=debian\n')
            with self.assertRaises(FileNotFoundError):
                guard.check(root)
            # Falling back to unsigned .config needs no generated identity.
            effective.unlink()
            guard.check(root)
            self.assertFalse((root/'var/lib/dkms/mok.key').exists())


if __name__ == '__main__':
    __import__("nonempty_unittest").main()
