import os
import struct
import sys
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import install_disk

import installed_upgrade as u


class GuidedGPT(unittest.TestCase):
    def inspect(self, esp=install_disk.ESP_TYPE, root=install_disk.ABSD_TYPE,
                low=34, high=8191, revision=65536, reserved=0, padding=0,
                signature=0xaa55, hybrid=0, start_lba=1, protective_size=0xffffffff):
        # Address a backup beyond 32-bit LBAs without allocating a disk.
        last = (1 << 33) - 1
        disk = SimpleNamespace(stat=lambda: SimpleNamespace(st_size=(last+1)*512))
        table = bytearray(128*128)
        for i, (kind, start, end) in enumerate([
                ("21686148-6449-6E6F-744E-656564454649", 34, 2047),
                (esp, 2048, 4095), (root, 4096, 8191)]):
            struct.pack_into("<16s16sQQ", table, i*128, uuid.UUID(kind).bytes_le,
                             uuid.UUID(int=i+1).bytes_le, start, end)
        mbr = bytearray(512)
        mbr[0] = 0xeb
        mbr[450] = hybrid
        mbr[466] = 0xee
        struct.pack_into("<II", mbr, 470, start_lba, protective_size)
        struct.pack_into("<H", mbr, 510, signature)
        blocks = {(0, 512): bytes(mbr)}
        for here, other, entries in [(1, last, 2), (last, 1, last-32)]:
            h = bytearray(512)
            struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0, b"EFI PART", revision, 92,
                             0, reserved, here, other, low, high, uuid.UUID(int=4).bytes_le,
                             entries, 128, 128, zlib.crc32(table))
            struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
            if here == last:
                h[511] = padding
            blocks[here, 512] = bytes(h)
            blocks[entries, len(table)] = bytes(table)
        with patch.object(u, "read_at", lambda path, sector, size: blocks[sector, size]):
            return u.partitions(disk, dict(esp_first=2048, esp_sectors=2048,
                                           absd_first=4096, absd_sectors=4096))

    def test_large_disk_with_tight_usable_bounds(self):
        self.assertEqual(self.inspect(), tuple(str(uuid.UUID(int=i)) for i in (4, 3)))

    def test_consistent_checksums_do_not_establish_boot_layout(self):
        for change in (dict(esp=install_disk.ABSD_TYPE), dict(root=install_disk.ESP_TYPE),
                       dict(low=33), dict(low=35), dict(high=8190), dict(high=1 << 33),
                       dict(revision=65537), dict(reserved=1), dict(padding=1),
                       dict(signature=0), dict(hybrid=0x83), dict(start_lba=2),
                       dict(protective_size=0xfffffffe)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.inspect(**change)


class RetainedMedia(unittest.TestCase):
    def setUp(self):
        import native_installer as n
        self.n = n
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.iso = self.root/"installer.iso"
        self.iso.write_bytes(b"pinned iso")
        self.kernel = self.root/"kernel"
        self.image = self.root/"image"
        self.first = n.layout.ABSD_FIRST
        small = patch.object(n.layout, "ABSD_SECTORS", 4)
        small.start()
        self.addCleanup(small.stop)

    def recover(self, sectors, *, elf=b"kernel", iso=b"pinned iso", expected=None):
        payload = bytearray(128)
        struct.pack_into("<8s8xI", payload, 0, b"ABSDINS2", len(sectors))
        for sector in sectors:
            payload += struct.pack("<QII", sector, 512, 0) + b"x"*512
        state = bytes(512) + b"x"*512 + bytes(1024)
        plan = dict(layout=dict(absd_first=self.first, absd_sectors=4),
                    artifacts={"installer.iso": u.sha(iso), "installer.elf": u.sha(elf),
                               "payload.bin": u.sha(payload)},
                    payload_sha256=u.sha(payload), kernel=dict(sha256=u.sha(b"kernel")),
                    operator_image=dict(sha256=expected or u.sha(state)))
        with patch.object(self.n.ob, "iso_files", return_value=(elf, payload)):
            u.recover_media(self.iso, plan, self.kernel, self.image)
        self.assertEqual(self.kernel.read_bytes(), b"kernel")
        self.assertEqual(self.image.read_bytes(), state)

    def test_sparse_state_excludes_esp(self):
        self.recover([2048, self.first+1])

    def test_unrelated_iso(self):
        with self.assertRaisesRegex(ValueError, "wrong installer ISO"):
            self.recover([], iso=b"another")

    def test_different_installer_kernel(self):
        with self.assertRaisesRegex(ValueError, "installed kernel"):
            self.recover([], elf=b"installer only")

    def test_wrong_neutral_image(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.recover([self.first+1], expected=u.sha(b"other"))

    def test_overlapping_records(self):
        with self.assertRaisesRegex(ValueError, "invalid payload extent"):
            self.recover([self.first+1]*2)

    def test_past_end(self):
        with self.assertRaisesRegex(ValueError, "invalid payload extent"):
            self.recover([self.first+4])


class Advance(unittest.TestCase):
    def rotate(self, active="B", retired=b"first", keep=b"second", corrupt=False):
        cfg = b"boot /BOOT/SLOT_B.ELF keep preference"
        with tempfile.TemporaryDirectory() as d:
            def esp(path, offset, name, source=None):
                if source is None:
                    return {"KERNEL.ELF": b"first", "SLOT_B.ELF": b"second"}[name]
                self.assertEqual(name, "KERNEL.ELF")
                self.assertEqual(source.read_bytes(), b"second")
                self.writes += 1
                return b"bad" if corrupt else source.read_bytes()

            self.writes = 0
            with patch.object(u, "fat", side_effect=esp):
                return u.promote_current(None, Path(d), 10, cfg, active, u.sha(retired), u.sha(keep))

    def test_carry_current_into_rollback_slot(self):
        self.assertEqual(self.rotate(), b"boot /BOOT/KERNEL.ELF keep preference")
        self.assertEqual(self.writes, 1)

    def test_refuse_unapproved_or_unselected(self):
        for change in [dict(active="A"), dict(retired=b"other"), dict(keep=b"wrong")]:
            with self.assertRaises(ValueError):
                self.rotate(**change)
            self.assertEqual(self.writes, 0)

    def test_corrupt_carry(self):
        with self.assertRaisesRegex(ValueError, "readback"):
            self.rotate(corrupt=True)


class Maintenance(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"guest.raw"
        self.path.write_bytes(b"working A")
        self.args = SimpleNamespace(disk=self.path, action="stage")

    def test_copy_interrupted(self):
        def interrupt(args, work, copy):
            copy.write_bytes(b"mixed")
            raise InterruptedError
        with patch.object(u, "prepare", interrupt), self.assertRaises(InterruptedError):
            u.publish(self.args)
        self.assertEqual(self.path.read_bytes(), b"working A")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_substitution_and_drift(self):
        def drift(args, work, copy):
            args.disk.write_bytes(b"newer work")
        def replace(args, work, copy):
            other = work/"replacement"
            other.write_bytes(b"replacement")
            os.replace(other, args.disk)
        for fn, expected in [(drift, b"newer work"), (replace, b"replacement")]:
            with patch.object(u, "prepare", fn), self.assertRaisesRegex(ValueError, "changed"):
                u.publish(self.args)
            self.assertEqual(self.path.read_bytes(), expected)

    def test_standalone_only(self):
        alias = self.path.with_suffix(".link")
        alias.symlink_to(self.path)
        with self.assertRaisesRegex(ValueError, "standalone"):
            u.publish(SimpleNamespace(disk=alias))
        os.link(self.path, self.path.with_suffix(".bak"))
        with self.assertRaisesRegex(ValueError, "standalone"):
            u.publish(self.args)

    def test_dry_check_and_publication(self):
        def ready(args, work, copy):
            copy.write_bytes(b"verified pair")
            return "verified pair"
        with patch.object(u, "prepare", ready):
            self.args.action = "check"
            u.publish(self.args)
            self.assertEqual(self.path.read_bytes(), b"working A")
            self.args.action = "activate"
            u.publish(self.args)
            self.assertEqual(self.path.read_bytes(), b"verified pair")

    def test_manifest_is_exact(self):
        good = {"/releases/r/app": ("digest",)}
        expected = {"/releases/r/app": "digest"}
        u.verify_tree(good, "r", expected)
        for files in ({}, {**good, "/releases/r/more": ("x",)},
                      {"/releases/r/app": ("different",)}):
            with self.assertRaises(ValueError):
                u.verify_tree(files, "r", expected)

    def test_both_installation_guids_precede_boot_and_filesystem_access(self):
        # Two installations of one template can have the same filesystem ID.
        # Hold the plans and bytes fixed while varying just the GPT observation.
        disk, root, other = (str(uuid.uuid4()) for _ in range(3))
        args = SimpleNamespace(disk=self.path, action="stage", disk_id=disk, root_id=root,
                               old="a", new="b", old_sha="", new_sha="",
                               old_manifest=None, new_manifest=None)
        def plan(name, *_):
            return {"layout": {"esp_first": 2048}}, name, {}

        for observed in ((other, root), (disk, other), (other, other), (disk, root)):
            with self.subTest(observed=observed), patch.object(u, "plan", plan), \
                    patch.object(u, "compatible_menus"), patch.object(u, "partitions", return_value=observed), \
                    patch.object(u.subprocess, "check_output", side_effect=InterruptedError) as read:
                if observed == (disk, root):
                    with self.assertRaises(InterruptedError):
                        u.publish(args)
                    read.assert_called_once()
                    self.assertEqual(read.call_args.args[0][-1], "::/EFI/BOOT/BOOTX64.EFI")
                else:
                    with self.assertRaisesRegex(ValueError, "wrong installation"):
                        u.publish(args)
                    read.assert_not_called()
                self.assertEqual(self.path.read_bytes(), b"working A")
                self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_explicit_retirement_is_exact_and_disjoint(self):
        args = SimpleNamespace(action="advance", retire_plan="plan", retire_plan_sha="p",
                               retire_manifest="manifest", retire_kernel_sha="old")
        record = {"kernel": {"sha256": "old"}}
        files = {"/releases/A/release": "h"}
        actual = {"/releases/A/release": ("h",), "/home/operator/notes": ("mine",)}
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for rid, state in [("B", actual), ("C", actual), ("A", {}),
                               ("A", dict(actual, **{"/releases/A/extra": ("x",)})),
                               ("A", {"/releases/A/release": ("wrong",)})]:
                with patch.object(u, "plan", return_value=(record, rid, files)), self.assertRaises(ValueError):
                    u.retirement(args, "B", "C", state, work)
            with patch.object(u, "plan", return_value=(record, "A", files)):
                args.retire_kernel_sha = "other"
                with self.assertRaises(ValueError):
                    u.retirement(args, "B", "C", actual, work)
                args.retire_kernel_sha = "old"
                args.action = "stage"
                with self.assertRaises(ValueError):
                    u.retirement(args, "B", "C", actual, work)
                self.assertFalse((work/"retired.man").exists())
                args.action = "advance"
                self.assertEqual(u.retirement(args, "B", "C", actual, work), ("A", files))
                self.assertEqual((work/"retired.man").read_text(), "file h /releases/A/release\n")

    def test_known_boot_menus(self):
        import tomllib
        profile = Path(__file__).resolve().parents[1]/"media/disk-install.toml"
        configs = tomllib.loads(profile.read_text())["grub"]
        line = "multiboot2 /BOOT/KERNEL.ELF smp-operator=auto block-partition=root"

        def plan(key, command):
            digest = u.sha(configs[key].format(kernel_line=command).encode())
            return {"installed_line_template": line, "kernel": {"sha256": key},
                    "esp_template_files": {"BOOT/GRUB.CFG": {"sha256": digest},
                                           "BOOT/KERNEL.ELF": {"sha256": key},
                                           "EFI/BOOT/BOOTX64.EFI": {"sha256": "fixed"}}}

        old = plan("config", line)
        new = plan("portable_config", line.replace("smp-operator=auto", "$@"))
        u.compatible_menus(old, new)
        previous = configs["portable_config"].split("menuentry 'Safe mode")[0] + "menuentry 'ABSD with one processor'" + configs["portable_config"].split("menuentry 'ABSD with one processor'")[1]
        configs["previous"] = previous
        before = plan("previous", line.replace("smp-operator=auto", "$@"))
        u.compatible_menus(before, new)
        hinted = line + " root-probe=--:--.-"
        future = plan("portable_config", hinted.replace("smp-operator=auto", "$@"))
        future["installed_line_template"] = hinted
        old["layout"] = future["layout"] = {"esp_first": 2048}
        args = SimpleNamespace(old=None, new=None, old_sha=None, new_sha=None,
                               old_manifest=None, new_manifest=None)
        with patch.object(u, "plan", side_effect=[(old, "A", {}), (future, "B", {})]), \
                patch.object(u, "partitions", side_effect=InterruptedError) as inspect:
            with self.assertRaises(InterruptedError):
                u.prepare(args, None, self.path)
            inspect.assert_called_once_with(self.path, old["layout"])
        u.compatible_menus(old, future)
        u.compatible_menus(future, future)
        with self.assertRaises(ValueError):
            u.compatible_menus(future, old)
        for changed in [plan("config", line+" unexpected"), plan("portable_config", line)]:
            with self.assertRaises(ValueError):
                u.compatible_menus(old, changed)
        new["esp_template_files"]["EFI/BOOT/BOOTX64.EFI"]["sha256"] = "changed"
        with self.assertRaises(ValueError):
            u.compatible_menus(old, new)

    def test_port_choice_follows_verified_slot_and_restores_original_menu(self):
        import tomllib
        profile = Path(__file__).resolve().parents[1]/"media/disk-install.toml"
        menus = tomllib.loads(profile.read_text())["grub"]
        ids = str(uuid.uuid4()), str(uuid.uuid4())
        zero = str(uuid.UUID(int=0))
        mac = "02:12:34:56:78:9a"
        pins = {"A": "a"*64, "B": "b"*64}
        for key, opt in [("config", "smp-operator=auto"), ("portable_config", "$@")]:
            def menu(d, r, digest):
                command = (f"multiboot2 /BOOT/KERNEL.ELF durable=0 net fsd served {opt} "
                           f"block-partition={r} root-bind=v1.{d}.{digest}")
                return menus[key].format(kernel_line=command).encode()
            original = menu(*ids, "1"*64)
            template = menu(zero, zero, "0"*64)
            p = {"esp_template_files": {"BOOT/GRUB.CFG": {"sha256": u.sha(template)}}}
            pin = u.sha(original)
            target = pins["B"]+"/"+mac
            b, expected = u.select_menu(original, "A", "B", pins, None, target)
            self.assertEqual(expected, mac)
            self.assertEqual(u.grub(b, ids, p, pin, mac), "B")
            self.assertEqual(u.select_menu(b, "B", "B", pins, mac, None), (b, mac))
            self.assertEqual(u.select_menu(b, "B", "A", pins, mac, "auto"), (original, None))
            for forged in [b+b" x", b.replace(b" net-prefer=", b" net-prefer=00 net-prefer="),
                           b.replace(b"9a ", b"9b "), b.replace(b" net-prefer=", b" net-prefer= ")]:
                with self.assertRaises(ValueError):
                    u.grub(forged, ids, p, pin, mac)
            with self.assertRaises(ValueError):
                u.grub(b, ids, p, pin)
            with self.assertRaises(ValueError):
                u.grub(original, ids, p, pin, mac)
            for bad in [None, target, pins["A"]+"/00:00:00:00:00:00", pins["A"]+"/03:00:00:00:00:01",
                        pins["A"]+"/"+mac+" net", pins["A"]+"/"+mac+"\n", mac]:
                with self.assertRaises(ValueError):
                    u.select_menu(b, "B", "A", pins, mac, bad)

    def test_installed_binding(self):
        ids = str(uuid.uuid4()), str(uuid.uuid4())
        def line(d, r, digest):
            return f"/BOOT/KERNEL.ELF block-partition={r} root-bind=v1.{d}.{digest}".encode()
        zero = str(uuid.UUID(int=0))
        template = line(zero, zero, "0"*64)
        p = {"esp_template_files": {"BOOT/GRUB.CFG": {"sha256": u.sha(template)}}}
        cfg = line(*ids, "1"*64)
        mixed = cfg+b" /BOOT/SLOT_B.ELF"
        with self.assertRaisesRegex(ValueError, "exactly one"):
            u.grub(mixed, ids, p, u.sha(mixed.replace(b"SLOT_B", b"KERNEL")))
        hinted = cfg + b" root-probe=ab:1e.5"
        hp = {"esp_template_files": {"BOOT/GRUB.CFG": {"sha256": u.sha(template + b" root-probe=--:--.-")}}}
        self.assertEqual(u.grub(hinted, ids, hp, u.sha(hinted)), "A")
        with self.assertRaises(ValueError):
            u.grub(hinted[:-1]+b"6", ids, hp, u.sha(hinted))
        for bad in (b"ab:20.0", b"ab:10.8", b"--:--.-"):
            data = hinted[:-7]+bad
            with self.assertRaises(ValueError):
                u.grub(data, ids, hp, u.sha(data))
        pin = u.sha(cfg)
        self.assertEqual(u.grub(cfg, ids, p, pin), "A")
        self.assertEqual(u.grub(cfg.replace(b"KERNEL", b"SLOT_B"), ids, p, pin), "B")
        for change, receipt in [(cfg+b" x", pin), (line(*ids, "2"*64), pin),
                                (template, u.sha(template)), (cfg+b" x", u.sha(cfg+b" x"))]:
            with self.assertRaises(ValueError):
                u.grub(change, ids, p, receipt)
        with self.assertRaises(ValueError):
            u.grub(cfg, ids[::-1], p, pin)


if __name__ == "__main__":
    unittest.main()
