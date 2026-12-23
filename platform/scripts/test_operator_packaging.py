"""Real enrollment and composition bytes; kernel/import execution is replaced at its boundary."""
import argparse
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import games_package as games
import operator_image as oi
import packaging_fixture
import image_flavor

NO_SSH_WORKER = b'\x7fELF\x00SERVED READY boot=\x00SERVED NET \x00'
SSH_WORKER = NO_SSH_WORKER + b'SSH LISTENING port=\x00sshd: \x00'
# The site files an SSH installer wrote at the base of this work (platform
# 0a9fb2c77, scripts/operator_image.py build): what every later SSH release
# must still read. Extend it when an installer's site layout changes; never
# edit an entry without an upgrade path for the images that have it.
BASE_SSH_SITE_LAYOUT = {'/ssh/authorized_keys', '/ssh/local-login'}

def programs(root):
    """The built programs a fixture platform tree needs, in both selections."""
    (root / 'no-ssh').mkdir(exist_ok=True)
    (root / 'absd-served.elf').write_bytes(SSH_WORKER)
    (root / 'absd-fsd.elf').write_bytes(b'\x7fELF fsd /ssh/host_ed25519_seed')
    (root / 'absd-logd.elf').write_bytes(b'\x7fELF logd service.sshd')
    (root / 'absd-served-no-ssh.elf').write_bytes(NO_SSH_WORKER)
    (root / 'absd-fsd-no-ssh.elf').write_bytes(b'\x7fELF fsd /ssh/local-login /accounts/local-login')
    (root / 'no-ssh/absd-logd.elf').write_bytes(b'\x7fELF logd service.served')

class Packaging(unittest.TestCase):
    def test_password_descriptor_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'descriptor'
            data = b'ABSD-LOCAL-2 operator AAECAwQFBgcICQoLDA0OD7Py+YmSlQkKtWycY0glMZvaElzVdPZs53U6MSRkL+GN\n'
            path.write_bytes(data)
            self.assertEqual(oi.local_login_files(directory, verifier=path), [('/ssh/local-login', data)])
            path.write_bytes(data[:-2] + b'=\n')
            with self.assertRaises(oi.Failed):
                oi.local_login_files(directory, verifier=path)

    def test_builder_help_needs_no_kernel_or_build_and_creates_nothing(self):
        script = Path(__file__).resolve().parent / 'build-operator-image.sh'
        env = dict(os.environ)
        env.pop('ABSD_KERNEL_RUN', None)
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(['sh', str(script), '--help'], cwd=directory,
                                    env=env, text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [])
        text = result.stdout + result.stderr
        self.assertIn('usage: build-operator-image.sh', text)
        self.assertIn('--disk-profile', text)
        self.assertIn('--reconfigure', text)
        self.assertIn('ABSD_NATIVE_C_TOOLCHAIN', text)
        self.assertNotIn('set ABSD_KERNEL_RUN to', text)

    def build_fixture(self, root, out, **kwargs):
        iso = root / 'source.iso'
        packaging_fixture.write_iso(iso, b'kernel ISO', packaging_fixture.SOURCE_ISO_SHA256)
        Path(str(iso) + '.kernel.debug').write_bytes(b'full kernel producer fixture')
        Path(str(iso) + '.kernel.json').write_text('{"fixture": "composition producer"}')
        imports = []
        programs(root)
        with mock.patch.object(oi, 'IMAGE_BYTES', 4096), \
             mock.patch.object(oi, 'check_platform_release'), \
             mock.patch.object(oi, 'system_files', return_value=[('/bin/absd-sh', b'shell')]), \
             mock.patch.object(oi, 'etc_files', return_value=[]), \
             mock.patch.object(oi, 'authorized', return_value=b'ssh-ed25519 fixture\n'), \
             mock.patch.object(oi, 'import_boots', side_effect=lambda k,i,plan,*a,**kw: imports.extend(plan)), \
             mock.patch.object(oi, 'verify'), \
             mock.patch.object(oi, 'check_successor_headroom', return_value={'peak_extra_blocks':0,'free_blocks':1}), \
             mock.patch.object(oi, 'kernel_iso', return_value=iso):
            files = oi.build(root, out, root/'keys', root=root, release_id='test', log=lambda _:None, **kwargs)
        return files, imports

    @unittest.skipUnless(shutil.which("clang-18"), "optional games host build needs Clang 18")
    def test_absd_games_host_builder(self):
        builder = Path(__file__).resolve().with_name("build-absd-games.py")
        with tempfile.TemporaryDirectory() as scratch:
            result = subprocess.run(
                [sys.executable, "-B", "-I", builder, "--host-only", "--output", Path(scratch) / "games"],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_absd_games_requires_explicit_verified_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stage = root / "stage"
            for name in games.PAYLOAD:
                path = stage / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            package = root / "absd-games.tgz"
            identity = games.package(stage, package, {"fixture": True})
            replay = root / "replay.tgz"
            self.assertEqual(games.package(stage, replay, {"fixture": True}), identity)
            self.assertEqual(replay.read_bytes(), package.read_bytes())

            base, _ = self.build_fixture(root, root / "base")
            chosen, imports = self.build_fixture(root, root / "chosen", absd_games=(package, identity))
            physical = {"/releases/test/" + name for name in games.PAYLOAD | {games.RECEIPT}}
            self.assertTrue(physical.isdisjoint(dict(base)))
            self.assertEqual(physical, set(dict(chosen)) - set(dict(base)))
            self.assertEqual(dict(chosen)["/releases/test/bin/fortune"], b"bin/fortune")
            self.assertEqual(
                {Path(path).name for path in physical
                 if path.startswith("/releases/test/share/absd-games/fortune/")},
                {"absd", "absd.dat", "fortunes", "fortunes.dat",
                 "unix-disc-horse", "unix-disc-horse.dat"},
            )
            self.assertEqual(dict(chosen), dict(line for _, entries in imports for line in entries))
            denied = root / "denied"
            with self.assertRaisesRegex(oi.Failed, "SHA-256 differs"):
                self.build_fixture(root, denied, absd_games=(package, "0" * 64))
            self.assertFalse(denied.exists())

    def test_default_enrollment_is_private_external_and_only_verifier_is_imported(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);out=root/'image';capture=io.StringIO()
            with contextlib.redirect_stdout(capture): files, imports=self.build_fixture(root,out)
            imported=dict(item for _,entries in imports for item in entries)
            self.assertIn('/ssh/local-login', imported)
            self.assertNotIn('/accounts/local-login', imported)
            token=root/'image.local-console-token';verifier=Path(str(token)+'.verifier')
            raw=token.read_bytes().strip()
            self.assertEqual(stat.S_IMODE(token.stat().st_mode),0o600)
            self.assertEqual(stat.S_IMODE(verifier.stat().st_mode),0o600)
            self.assertEqual(imported['/ssh/local-login'],b'ABSD-LOCAL-1 operator '+hashlib.sha256(raw).hexdigest().encode()+b'\n')
            self.assertNotIn(raw,capture.getvalue().encode())
            self.assertNotIn(raw,b'\n'.join(data for _,data in files))
            self.assertNotIn(raw,(out/'MANIFEST').read_bytes())
            self.assertFalse(any('token' in p.name for p in out.rglob('*')))

    def test_operator_guides_select_first_boot_through_the_direct_builder(self):
        for guide in ('LOCAL-CONSOLE.md', 'OPERATOR-RUNBOOK.md'):
            with self.subTest(guide=guide), tempfile.TemporaryDirectory() as directory:
                doc = (oi.ROOT / 'docs' / guide).read_text()
                command = re.search(r'^python3 scripts/operator_image\.py build (.+\\\n.+)$', doc, re.M)
                self.assertIsNotNone(command, 'missing direct builder command for first-boot enrollment')
                args = shlex.split(command[1].replace('\\\n', ' '))
                with mock.patch.object(sys, 'argv', ['operator_image.py', 'build', *args]), \
                     mock.patch.object(oi, 'build') as build:
                    oi.main()
                build.assert_called_once()
                root = Path(directory)
                _, imports = self.build_fixture(root, root / 'image', **{
                    name: value for name, value in build.call_args.kwargs.items() if name.startswith('local_')
                })
                imported = dict(item for _, entries in imports for item in entries)
                self.assertEqual(imported['/ssh/local-login'],
                                 b'ABSD-LOCAL-2 pending'.ljust(86, b'.') + b'\n')
                self.assertFalse((root / 'image.local-console-token').exists())

    def test_format_allowance_is_only_enabled_for_first_import_boot(self):
        # Execute the command through real make. A leaked environment flag
        # must not give later imports or the served image a format allowance.
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {'ABSD_FORMAT_IMPORT': '1'}):
            root = Path(directory)
            # The release builder inspects named payloads relative to make -C.
            for name in ('fixture-import.elf', 'sshd.elf', 'other.elf'):
                shutil.copyfile(oi.ROOT / 'tests/boot-artifacts-v1/kernel.boot', root / name)
            (root / 'Makefile').write_text(
                "durable-iso:\n"
                "\t@printf '%s\\n' '$(ABSD_FORMAT_IMPORT)' > format-flag\n"
                + packaging_fixture.stage_durable_isos(root, [(0, ""), (1, ""), (2, "")]))
            for inherited in ['', '1']:
                os.environ['ABSD_FORMAT_IMPORT'] = inherited
                for step, worker, expected in [(1, 'fixture-import.elf', '1'),
                                               (2, 'fixture-import.elf', ''),
                                               (0, 'sshd.elf', ''),
                                               (1, 'other.elf', '')]:
                    oi.kernel_iso(directory, step, root / worker, work=directory)
                    self.assertEqual((root / 'format-flag').read_text(), expected + '\n')

    def test_final_served_console_and_importer_console_flags_override_environment(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ,{'ABSD_LOCAL_CONSOLE':'1'}):
            root = Path(directory)
            # The release builder inspects named payloads relative to make -C.
            for name in ('import', 'sshd', 'fsd'):
                shutil.copyfile(oi.ROOT / 'tests/boot-artifacts-v1/kernel.boot', root / name)
            (root / 'Makefile').write_text(
                "durable-iso:\n"
                "\t@printf '%s\\n' '$(ABSD_LOCAL_CONSOLE)' > console-flag\n"
                + packaging_fixture.stage_durable_isos(root, [(2, ""), (0, "net fsd served")]))
            oi.kernel_iso(directory,2,'import',work=directory)
            self.assertEqual((root / 'console-flag').read_text(), '0\n')
            oi.kernel_iso(directory,0,'sshd',options='net fsd served',server='fsd',work=directory)
            self.assertEqual((root / 'console-flag').read_text(), '1\n')

    def test_final_served_graphics_and_importer_graphics_flags_override_environment(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {'ABSD_FOREGROUND_GRAPHICS': '1'}):
            root = Path(directory)
            for name in ('import', 'sshd', 'fsd'):
                shutil.copyfile(oi.ROOT / 'tests/boot-artifacts-v1/kernel.boot', root / name)
            (root / 'Makefile').write_text(
                "durable-iso:\n"
                "\t@printf '%s\\n' '$(ABSD_FOREGROUND_GRAPHICS)' > graphics-flag\n"
                + packaging_fixture.stage_durable_isos(root, [(2, ""), (0, "net fsd served")]))
            oi.kernel_iso(directory, 2, 'import', work=directory)
            self.assertEqual((root / 'graphics-flag').read_text(), '0\n')
            os.environ['ABSD_FOREGROUND_GRAPHICS'] = '0'
            oi.kernel_iso(directory, 0, 'sshd', options='net fsd served', server='fsd', work=directory)
            self.assertEqual((root / 'graphics-flag').read_text(), '1\n')

    def test_operator_media_selects_usb_keyboard_for_graphical_input(self):
        self.assertIn('usb-keyboard', oi.OPERATOR_OPTIONS.split())
        self.assertIn('usb-keyboard', oi.HALT_ONLY_OPTIONS.split())

    def test_operator_iso_explicitly_selects_its_nvme_scratch_disk(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {'BLOCK_DEVICE': 'ahci'}):
            root = Path(directory)
            # The release builder inspects named payloads relative to make -C.
            for name in ('import', 'sshd'):
                shutil.copyfile(oi.ROOT / 'tests/boot-artifacts-v1/kernel.boot', root / name)
            (root / 'Makefile').write_text(
                "durable-iso:\n"
                "\t@printf '%s\\n' '$(BLOCK_DEVICE)' > block-device\n"
                + packaging_fixture.stage_durable_isos(root, [(0, "net fsd served"), (2, "")]))
            oi.kernel_iso(root, 2, 'import', work=root)
            self.assertEqual((root / 'block-device').read_text(), 'nvme\n')
            oi.kernel_iso(root, 0, 'sshd', options='net fsd served', work=root)
            self.assertEqual((root / 'block-device').read_text(), 'nvme\n')

    def test_shell_alias_is_declared_and_has_canonical_manual(self):
        self.assertIn('sh',oi.command_names())
        self.assertEqual((oi.ROOT/'man/sh.1').is_file(),True)

    def test_pkg_is_installed_but_package_payloads_are_not(self):
        self.assertIn('pkg', oi.command_names())
        self.assertNotIn('minigzip', oi.command_names())
        self.assertNotIn('pkg-authority-witness', oi.command_names())
        self.assertEqual((oi.ROOT/'man/pkg.1').is_file(),True)

    def test_token_path_inside_artifacts_and_existing_enrollment_refuse_before_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);out=root/'artifact';out.mkdir()
            with self.assertRaisesRegex(oi.Failed,'outside'):
                oi.local_login_files(out, token_file=out/'token')
            self.assertEqual(list(out.iterdir()),[])
            existing=root/'existing';existing.write_bytes(b'owned prior token')
            with self.assertRaisesRegex(oi.Failed,'already exists'):
                oi.local_login_files(out, token_file=existing)
            self.assertEqual(existing.read_bytes(),b'owned prior token')
            self.assertFalse(Path(str(existing)+'.verifier').exists())

    def test_existing_verifier_reuses_enrollment_and_raw_token_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);original=root/'first'
            files=oi.local_login_files(original)
            token=root/'first.local-console-token';before=token.read_bytes()
            verifier=Path(str(token)+'.verifier')
            self.assertEqual(oi.local_login_files(root/'rebuilt',verifier=verifier),files)
            self.assertEqual(token.read_bytes(),before)
            self.assertFalse((root/'rebuilt.local-console-token').exists())
            with self.assertRaisesRegex(oi.Failed,'ABSD-LOCAL-1 or ABSD-LOCAL-2'):
                oi.local_login_files(root/'bad',verifier=token)
            with self.assertRaisesRegex(oi.Failed,'choose'):
                oi.local_login_files(root/'bad',token_file=root/'other',verifier=verifier)

    def test_release_site_defaults_and_manifest_include_only_descriptor(self):
        import release as release_tool
        import release_manifest
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);out=root/'release';(out/'site-defaults/etc').mkdir(parents=True)
            descriptor=dict(oi.local_login_files(out))['/ssh/local-login']
            (out/'site-defaults/local-login').write_bytes(descriptor)
            release=object.__new__(release_tool.Release);release.path=out
            self.assertEqual(release.site_defaults(),[('/ssh/local-login',descriptor)])
            release.artifact_digests=lambda:{'site-defaults/local-login':hashlib.sha256(descriptor).hexdigest()}
            self.assertEqual(release.verified_site_defaults(),[('/ssh/local-login',descriptor)])
            token=(root/'release.local-console-token').read_bytes().strip()
            for file in release_manifest.release_files(out):
                self.assertNotIn(token,(out/file).read_bytes())
            (out/'site-defaults/local-login').write_bytes(b'ABSD-LOCAL-1 operator '+b'0'*64+b'\n')
            with self.assertRaisesRegex(release_tool.Failed,'digest'):
                release.verified_site_defaults()

    def test_no_ssh_build_uses_neutral_worker_and_omits_ssh_site_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out = root / 'image'
            iso = root / 'source.iso'
            oi.va.admit(b'kernel ISO' + NO_SSH_WORKER, iso)
            Path(str(iso) + '.kernel.debug').write_bytes(b'debug')
            Path(str(iso) + '.kernel.json').write_text('{}')
            selected = {}
            def record_iso(kernel, step, worker, **kwargs):
                selected.update(worker=worker, server=kwargs['server'], no_ssh=kwargs['no_ssh'], logger=kwargs['logger'])
                return iso
            imports = []
            programs(root)
            disk = lambda image: dict(item for _, entries in imports for item in entries)
            with mock.patch.object(oi, 'IMAGE_BYTES', 4096), \
                 mock.patch.object(oi, 'check_platform_release'), \
                 mock.patch.object(oi, 'tree', side_effect=disk), \
                 mock.patch.object(oi, 'system_files', return_value=[('/bin/absd-sh', b'shell')]) as system, \
                 mock.patch.object(oi, 'etc_files', return_value=[]), \
                 mock.patch.object(oi, 'import_boots', side_effect=lambda k, i, plan, *a, **kw: imports.extend(plan)), \
                 mock.patch.object(oi, 'verify'), \
                 mock.patch.object(oi, 'check_successor_headroom', return_value={'peak_extra_blocks': 0, 'free_blocks': 1}), \
                 mock.patch.object(oi, 'kernel_iso', side_effect=record_iso):
                oi.build(root, out, None, root=root, release_id='test', log=lambda _: None, ssh=False)
            self.assertEqual(selected, {'worker': root / 'absd-served-no-ssh.elf', 'server': root / 'absd-fsd-no-ssh.elf', 'no_ssh': True,
                                        'logger': root / 'no-ssh/absd-logd.elf'})
            system.assert_called_once_with(root, private_https_fetch_receipt=None, release_id='test', ssh=False, native_readback={})
            imported = dict(item for _, entries in imports for item in entries)
            self.assertNotIn('/ssh/authorized_keys', imported)
            self.assertNotIn('/ssh/local-login', imported)
            self.assertIn('/accounts/local-login', imported)
            self.assertIn('worker absd-served-no-ssh.elf\n', (out / 'MANIFEST').read_text())
            self.assertTrue(image_flavor.is_no_ssh(out))

    def no_ssh_build(self, root, out, *, system=(('/bin/absd-sh', b'shell'),), iso_bytes=b'kernel ISO' + NO_SSH_WORKER,
                     site=(), boots=None):
        iso = root / 'source.iso'
        # Carry a validated copy even for deliberately wrong selection bytes.
        oi.va.admit(iso_bytes, iso)
        Path(str(iso) + '.kernel.debug').write_bytes(b'debug')
        Path(str(iso) + '.kernel.json').write_text('{}')
        imports = []
        disk = lambda image: dict(item for _, entries in imports for item in entries)
        with mock.patch.object(oi, 'IMAGE_BYTES', 4096), \
             mock.patch.object(oi, 'check_platform_release'), \
             mock.patch.object(oi, 'tree', side_effect=disk), \
             mock.patch.object(oi, 'system_files', return_value=list(system)), \
             mock.patch.object(oi, 'etc_files', return_value=list(site)), \
             mock.patch.object(oi, 'import_boots', side_effect=lambda k, i, plan, *a, **kw: imports.extend(plan)) as booted, \
             mock.patch.object(oi, 'verify'), \
             mock.patch.object(oi, 'check_successor_headroom', return_value={'peak_extra_blocks': 0, 'free_blocks': 1}), \
             mock.patch.object(oi, 'kernel_iso', return_value=iso):
            try:
                oi.build(root, out, None, root=root, release_id='test', log=lambda _: None, ssh=False)
            finally:
                if boots is not None:
                    boots.append(booted.call_count)

    def test_stock_images_request_dhcp_unless_the_site_supplies_a_policy(self):
        for ssh, directive in ((True, b'mode dhcp'), (False, b'address dhcp')):
            with self.subTest(ssh=ssh), tempfile.TemporaryDirectory() as site:
                files = dict(oi.etc_files(ssh=ssh))
                settings = [line.strip() for line in files['/etc/network.conf'].splitlines()
                            if line.strip() and not line.startswith(b'#')]
                self.assertEqual(settings, [directive])
                for policy in (b'# Network off\n', b'', b'address 192.0.2.7\nprefix 24\n'):
                    (Path(site) / 'network.conf').write_bytes(policy)
                    self.assertEqual(dict(oi.etc_files(site, ssh=ssh))['/etc/network.conf'], policy)

    def test_dhcp_forwarding_for_stock_and_legacy_images(self):
        for policy in (b'mode dhcp\n', b'address dhcp\n', None):
            with self.subTest(policy=policy):
                files = {'/etc/sshd.conf': b'port 2201\n'}
                if policy is not None:
                    files['/etc/network.conf'] = policy
                with mock.patch.object(oi, 'tree', return_value=files):
                    self.assertEqual(oi.endpoint('image'), ('10.0.2.15', '2201'))
        for policy in (b'# Network off\n', b'', b'mode invalid\n'):
            with mock.patch.object(oi, 'tree', return_value={'/etc/network.conf': policy}):
                with self.assertRaises(oi.Failed):
                    oi.endpoint('image')

    def test_the_default_etc_of_a_no_ssh_image_names_no_ssh_program(self):
        # The native build found it: the stock /etc/time.conf says when
        # sshd reads it, and a DHCP site replaces only network.conf.
        root = Path(oi.ROOT)
        files = dict(oi.etc_files(None, root, ssh=False))
        self.assertEqual(sorted(files), ['/etc/hostname', '/etc/network.conf', '/etc/time.conf'])
        for path, data in files.items():
            image_flavor.program(path, data)
        stock = dict(oi.etc_files(None, root, ssh=True))
        self.assertEqual(sorted(stock), ['/etc/hostname', '/etc/network.conf', '/etc/sshd.conf', '/etc/time.conf'])
        for name in ('network.conf', 'time.conf'):
            self.assertEqual(stock['/etc/' + name], (root / 'operator/etc' / name).read_bytes())
            if name == 'network.conf':  # The two workers use different DHCP directives.
                continue
            settings = lambda data: [line for line in data.splitlines() if line.strip() and not line.startswith(b'#')]
            self.assertEqual(settings(files['/etc/' + name]), settings(stock['/etc/' + name]))

    def test_a_no_ssh_file_naming_the_ssh_server_is_refused_before_any_boot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); programs(root); boots = []
            with self.assertRaisesRegex(oi.Failed, "NO-SSH IMAGE CHECK FAIL disk:/etc/time.conf: 'sshd'"):
                self.no_ssh_build(root, root / 'image', site=(('/etc/time.conf', b'# Read at sshd startup.\n'),), boots=boots)
            self.assertEqual(boots, [0])
            self.assertFalse((root / 'image/MANIFEST').exists())

    def test_a_program_of_the_other_selection_is_refused_whatever_its_name(self):
        # The prebuilt path once took the worker by filename alone.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); programs(root)
            (root / 'absd-served-no-ssh.elf').write_bytes(SSH_WORKER)   # stale or mis-staged
            with self.assertRaisesRegex(oi.Failed, "IMAGE SELECTION REFUSED: absd-served-no-ssh.elf: 'sshd'"):
                self.no_ssh_build(root, root / 'image')
            self.assertFalse((root / 'image').exists(), 'refused before anything is written')
        for stale in ('absd-fsd-no-ssh.elf', 'no-ssh/absd-logd.elf'):
            with self.subTest(stale=stale), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); programs(root)
                (root / stale).write_bytes(b'\x7fELF service.sshd')
                with self.assertRaisesRegex(oi.Failed, 'IMAGE SELECTION REFUSED'):
                    self.no_ssh_build(root, root / 'image')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); programs(root)
            (root / 'absd-served.elf').write_bytes(NO_SSH_WORKER)
            with self.assertRaisesRegex(oi.Failed, 'IMAGE SELECTION REFUSED: absd-served.elf: an SSH image needs the SSH worker'):
                self.build_fixture_keep_programs(root, root / 'image')

    def build_fixture_keep_programs(self, root, out):
        with mock.patch.object(oi, 'check_platform_release'):
            return oi.build(root, out, root / 'keys', root=root, release_id='test', log=lambda _: None)

    def test_a_release_made_before_the_worker_had_its_own_name_still_builds(self):
        # Such a release has sshd.elf and no absd-served.elf.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); programs(root)
            (root / 'absd-served.elf').rename(root / 'sshd.elf')
            self.assertEqual(oi.check_selection(root, True)[0], root / 'sshd.elf')
            _, imports = self.build_fixture_release(root, root / 'image')
            self.assertIn('worker sshd.elf\n', (root / 'image/MANIFEST').read_text())
            # Its sshd.elf must still be a worker: the stand-in that only exits is refused.
            (root / 'sshd.elf').write_bytes(b'\x7fELF sshd: the ABSD worker binary is absd-served')
            with self.assertRaisesRegex(oi.Failed, 'IMAGE SELECTION REFUSED: sshd.elf: not a served worker'):
                oi.check_selection(root, True)

    def build_fixture_release(self, root, out):
        """build_fixture, for a tree whose programs are already in place."""
        with mock.patch.object(sys.modules[__name__], 'programs', lambda root: None):
            return self.build_fixture(root, out)

    def test_the_finished_no_ssh_image_is_checked_whole_before_it_gets_a_manifest(self):
        cases = {
            'a command from the stock build': dict(system=(('/bin/absd-sh', b'\x7fELF svc status sshd'),)),
            'a manual page naming the SSH configuration': dict(system=(('/share/man/cat8/afterboot.0', b'edit /etc/sshd.conf'),)),
            'an init from the stock kernel build': dict(iso_bytes=b'kernel ISO' + NO_SSH_WORKER + b'service=sshd state='),
            'an ISO holding the SSH worker': dict(iso_bytes=b'kernel ISO' + SSH_WORKER),
        }
        for name, change in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); programs(root)
                with self.assertRaisesRegex(oi.Failed, 'NO-SSH IMAGE CHECK FAIL'):
                    self.no_ssh_build(root, root / 'image', **change)
                self.assertFalse((root / 'image/MANIFEST').exists())

    def test_reconfigure_cannot_give_a_no_ssh_image_ssh_files(self):
        # Fresh construction refuses them; reconfiguration once did not.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); out = root / 'image'; out.mkdir()
            (out / oi.IMAGE).write_bytes(b'disk')
            manifest = 'platform p\nworker absd-served-no-ssh.elf\nfile aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa /etc/hostname\n'
            (out / 'MANIFEST').write_text(manifest)
            selected = {oi.release_record.SELECTED: b'dev\n'}
            keys = root / 'keys'; keys.write_text('ssh-ed25519 AAAA operator\n')
            cases = {'sshd.conf': ({'sshd.conf': 'port 22\n'}, None, 'must not install /etc/sshd.conf'),
                     'keys': ({'hostname': 'absd\n'}, keys, '--authorized-keys does not apply'),
                     'a forbidden path': ({'absd-sftp': 'plain site text\n'}, None, 'absd-sftp'),
                     'a file naming sshd': ({'motd': 'see sshd.conf(5)\n'}, None, "'sshd'")}
            for name, (files, keys_arg, message) in cases.items():
                with self.subTest(name=name):
                    etc = root / f'etc-{name}'; etc.mkdir()
                    for file, text in files.items():
                        (etc / file).write_text(text)
                    with mock.patch.object(oi, 'tree', return_value=selected), \
                         mock.patch.object(oi.release_record, 'parse_selected', return_value='dev'), \
                         mock.patch.object(oi.storage_fence_resume, "mutation", return_value=contextlib.nullcontext()), \
                         mock.patch.object(oi, 'import_boots') as boots:
                        with self.assertRaisesRegex(oi.Failed, message):
                            oi.reconfigure(root, out, etc, keys_arg, log=lambda _: None)
                    boots.assert_not_called()
                    self.assertEqual((out / 'MANIFEST').read_text(), manifest)

    def test_reconfigure_checks_the_finished_image_against_the_pending_manifest(self):
        for raw_disk, passes in ((b'clean disk', True), (b'disk with absd-sftp', False)):
            with self.subTest(passes=passes), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                out = root / 'image'
                out.mkdir()
                etc = root / 'etc'
                etc.mkdir()
                (etc / 'hostname').write_bytes(b'new host\n')
                (out / oi.IMAGE).write_bytes(b'original disk')
                iso = b'ISO' + NO_SSH_WORKER
                (out / oi.ISO).write_bytes(iso)
                manifest = out / 'MANIFEST'
                original = (f'worker absd-served-no-ssh.elf\niso {hashlib.sha256(iso).hexdigest()}\n'
                            f'file {hashlib.sha256(b"old host").hexdigest()} /etc/hostname\n')
                manifest.write_text(original)
                files = {oi.release_record.SELECTED: b'dev\n', '/etc/hostname': b'old host'}

                def importer(_, image, steps, *args):
                    for _, update in steps:
                        files.update(update)
                    image.write_bytes(raw_disk)

                with mock.patch.object(oi, 'tree', return_value=files), \
                     mock.patch.object(oi.storage_fence_resume, 'mutation', return_value=contextlib.nullcontext()), \
                     mock.patch.object(oi, 'import_boots', side_effect=importer), \
                     mock.patch.object(oi, 'verify_import_paths'), \
                     mock.patch.object(image_flavor, 'no_ssh_image', wraps=image_flavor.no_ssh_image) as check:
                    if passes:
                        oi.reconfigure(root, out, etc, log=lambda _: None)
                        self.assertEqual(manifest.read_text(), check.call_args.kwargs['manifest_text'])
                        self.assertIn(hashlib.sha256(files['/etc/hostname']).hexdigest(), manifest.read_text())
                    else:
                        with self.assertRaisesRegex(oi.Failed, 'NO-SSH IMAGE CHECK FAIL raw:.*absd-sftp'):
                            oi.reconfigure(root, out, etc, log=lambda _: None)
                        self.assertEqual(manifest.read_text(), original)

    def test_an_ssh_install_still_writes_the_base_site_layout(self):
        """Upgrade coverage, installer side: a release installed over an
        image built at the base reads the site files that image has, so a
        fresh SSH install must still write exactly those paths. The file
        server and worker side is fsd/src/accounts.rs and
        served-core/src/local_auth.rs."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); out = root / 'image'
            _, imports = self.build_fixture(root, out)
            site = {path for step, entries in imports if step == 2 for path, _ in entries}
            fence = {path for path, _ in oi.ssh_absd.storage_fence_state.fresh_files()}
            self.assertEqual(site - fence, BASE_SSH_SITE_LAYOUT)
            self.assertEqual(oi.local_login_path(ssh=True), '/ssh/local-login')
            self.assertEqual(oi.local_login_path(ssh=False), '/accounts/local-login')
            self.assertIn('worker absd-served.elf\n', (out / 'MANIFEST').read_text())

    def test_no_ssh_command_and_manual_declarations_omit_ssh_only_payloads(self):
        self.assertIn('absd-sftp', oi.command_names())
        names = oi.command_names(ssh=False)
        self.assertNotIn('absd-sftp', names)
        self.assertIn('fetch', names)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Each selection has its own rendering; neither reads the other's.
            for tree, page in (('manpages', 'stock'), ('manpages-no-ssh', 'neutral')):
                (root / tree / 'cat8').mkdir(parents=True)
                (root / tree / 'whatis').write_text('afterboot(8) - booting\n')
                (root / tree / 'cat8/afterboot.0').write_text(page)
            manual = __import__('ssh_absd').manual
            self.assertEqual(dict(manual(root, ssh=False))['/share/man/cat8/afterboot.0'], b'neutral')
            self.assertEqual(dict(manual(root, ssh=True))['/share/man/cat8/afterboot.0'], b'stock')

    def test_no_ssh_rejects_ssh_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(oi.Failed, 'mutually exclusive'):
                oi.build(root, root / 'out', root / 'keys', root=root, ssh=False)
            (root / 'operator/etc').mkdir(parents=True)
            etc = root / 'etc'
            etc.mkdir()
            (etc / 'sshd.conf').write_text('port 22\n')
            with self.assertRaisesRegex(oi.Failed, 'must not install'):
                oi.etc_files(etc, root=root, ssh=False)

    def test_composition_refuses_a_different_shell_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'commands').mkdir()
            (root/'commands/absd-sh').write_bytes(b'canonical shell')
            (root/'commands/sh').write_bytes(b'different shell')
            with mock.patch.object(oi,'NATIVE',[]),mock.patch.object(oi,'PORTS',[]),mock.patch.object(oi,'RUST_PORTS',[]),mock.patch.object(oi,'c_ports_installed',return_value={}):
                with self.assertRaisesRegex(oi.Failed,'byte-identical'):
                    oi.system_files(root)

    def test_stock_image_selects_awk_binary_manual_and_notice(self):
        self.assertIn('awk', oi.command_names())
        self.assertTrue((oi.ROOT / 'man/awk.1').is_file())
        binary = b'verified fixture Awk ELF'
        cports = {name: binary for name in oi.PORTS if name not in oi.RUST_PORTS}
        with mock.patch.object(oi, 'command_names', return_value=['awk']), \
             mock.patch.object(oi, 'c_ports_installed', return_value=cports), \
             mock.patch.object(oi.native_c, 'files', return_value=[]), \
             mock.patch.object(oi.ssh_absd, 'manual', return_value=[]), \
             mock.patch.object(oi.manual_coverage, 'check'):
            files = dict(oi.system_files(oi.ROOT))
        self.assertEqual(files['/bin/awk'], binary)
        self.assertEqual(hashlib.sha256(files['/share/ports/awk.LICENSE']).hexdigest(),
                         '200230e6fbeee50b17faec485fe3018dac0d224e02ef5eda6ed65e4c809d933b')

CORPUS = "unix-disc-horse"
SOURCE = Path(__file__).resolve().parent.parent / "cports/absd-games/data" / CORPUS
CORPUS_MEMBER = f"{games.SHARE}/fortune/{CORPUS}"
INDEX_MEMBER = f"{CORPUS_MEMBER}.dat"
R2_SHA256 = "3ec856d85718cdfdae0f919d12a8e9a437b9fdf0080b69625b6b174545235611"


def check_index(entries, strfile):
    source = SOURCE.read_bytes()
    if entries[CORPUS_MEMBER] != source:
        raise ValueError(f"{CORPUS_MEMBER}: archived corpus differs from source")
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        (work / CORPUS).write_bytes(source)
        subprocess.run([strfile.resolve(), "-s", CORPUS], cwd=work,
                       env=dict(os.environ, LC_ALL="C"), check=True, timeout=5)
        expected = (work / f"{CORPUS}.dat").read_bytes()
    if entries[INDEX_MEMBER] != expected:
        raise ValueError(f"{INDEX_MEMBER}: archived index differs from patched strfile output")
    print(f"PASS {INDEX_MEMBER} matches patched strfile ({games.digest(expected)})")


def check_preservation(entries, r2_archive):
    raw = r2_archive.read_bytes()
    if games.digest(raw) != R2_SHA256:
        raise ValueError("R2 archive SHA-256 differs from the retained baseline")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        baseline = {member.name: archive.extractfile(member).read() for member in archive}
    if baseline.keys() & {CORPUS_MEMBER, INDEX_MEMBER}:
        raise ValueError("R2 archive already contains the new corpus or index")
    if entries.keys() != baseline.keys() | {CORPUS_MEMBER, INDEX_MEMBER}:
        raise ValueError("package must add exactly the new corpus and index to R2")
    protected = baseline.keys() - {games.RECEIPT, f"{games.SHARE}/notices/SOURCES"}
    for name in sorted(protected):
        if entries[name] != baseline[name]:
            raise ValueError(f"{name}: archived bytes differ from R2")
    print(f"PASS all {len(protected)} protected R2 members are byte-identical")


def check_built_absd_games():
    parser = argparse.ArgumentParser(description="Check a built absd-games archive against its patched strfile and R2.")
    parser.add_argument("package", type=Path)
    parser.add_argument("package_sha256")
    parser.add_argument("strfile", type=Path, help="host/strfile from build-absd-games.py")
    parser.add_argument("r2_archive", type=Path, help="retained evidence/r2/absd-games.tgz")
    args = parser.parse_args(sys.argv[2:])
    try:
        entries = {name[1:]: data for name, data in games.image_files(args.package, args.package_sha256)}
        check_index(entries, args.strfile)
        check_preservation(entries, args.r2_archive)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL {error}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--built-absd-games"]:
        check_built_absd_games()
    else:
        unittest.main()
