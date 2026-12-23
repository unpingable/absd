"""Interrupted writes to a fixed-length, offline regular file."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import installed_copy as c


class Copy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.disk, self.delta = root/'disk', root/'update'
        self.old = b''.join(bytes([i])*512 for i in range(1, 15))
        self.new = bytearray(self.old)
        for i in (2, 4, 5, 10):
            self.new[512*i:512*(i+1)] = bytes([i+50])*512
        self.disk.write_bytes(self.old)
        candidate = root/'candidate'
        candidate.write_bytes(self.new)
        with self.disk.open('rb') as disk:
            self.pin = c.record(disk, candidate, self.delta, 2, [(2, 6), (10, 12)])
        self.assertEqual(self.pin, hashlib.sha256(self.delta.read_bytes()).hexdigest())

    def apply(self, action='finish', **kwargs):
        return c.apply(self.disk, self.delta, self.pin, action, **kwargs)

    def cut(self, step):
        def interrupt(name):
            if name == step:
                raise InterruptedError
        with self.assertRaises(InterruptedError):
            self.apply(observe=interrupt)

    def test_each_cut_and_both_recovery_directions(self):
        for step in ('fenced', 'extent', 'verified'):
            for direction in ('finish', 'restore'):
                with self.subTest(step=step, direction=direction):
                    self.disk.write_bytes(self.old)
                    self.cut(step)
                    self.assertEqual(self.disk.read_bytes()[1024], 0)
                    self.assertEqual(self.apply('inspect'), 'fenced')
                    self.apply(direction)
                    self.assertEqual(self.disk.read_bytes(), self.new if direction=='finish' else self.old)

    def test_completed_update_is_not_authority_to_restore_old_data(self):
        self.cut('published')
        self.assertEqual(self.apply('inspect'), 'after')
        with self.assertRaises(ValueError):
            self.apply('restore')
        self.assertEqual(self.disk.read_bytes(), self.new)
        self.assertEqual(self.apply(), 'after')

    def test_damage_or_other_work_refuses_before_any_write(self):
        self.cut('fenced')
        fenced = self.disk.read_bytes()
        for offset in (0, 1027, 2049, 5600):
            changed = bytearray(fenced)
            changed[offset] ^= 1
            self.disk.write_bytes(changed)
            with self.assertRaises(ValueError):
                self.apply()
            self.assertEqual(self.disk.read_bytes(), changed)
        self.disk.write_bytes(fenced)
        self.delta.write_bytes(self.delta.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.disk.read_bytes(), fenced)

    def test_unfenced_partial_and_substitution_refused(self):
        mixed = self.old[:2048] + self.new[2048:]
        self.disk.write_bytes(mixed)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.disk.read_bytes(), mixed)
        self.disk.rename(self.disk.with_suffix('.saved'))
        self.disk.write_bytes(self.old)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.disk.read_bytes(), self.old)

    def test_recovery_after_host_file_identity_changes(self):
        self.cut('extent')
        fenced = self.disk.read_bytes()
        self.disk.rename(self.disk.with_suffix('.saved'))
        self.disk.write_bytes(fenced)
        with self.assertRaisesRegex(ValueError, 'wrong target'):
            self.apply()
        for invalid in (self.old, self.new, fenced[:1025]+b'X'*32+fenced[1057:]):
            self.disk.write_bytes(invalid)
            with self.assertRaises(ValueError):
                self.apply(recover_copy=True)
            self.assertEqual(self.disk.read_bytes(), invalid)
        self.disk.write_bytes(fenced)
        self.assertEqual(self.apply(recover_copy=True), 'after')
        self.assertEqual(self.disk.read_bytes(), self.new)

    def test_wrong_range_and_linked_target(self):
        with self.disk.open('rb') as disk, self.assertRaises(ValueError):
            c.record(disk, self.disk.parent/'candidate', self.disk.parent/'bad', 2, [(2, 6)])
        os.link(self.disk, self.disk.parent/'linked')
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.disk.read_bytes(), self.old)


class GuidedFat(unittest.TestCase):
    def test_boot_sector_removes_real_fat_paths_until_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disk, candidate, packet = (root/n for n in ('original', 'candidate', 'packet'))
            with disk.open('xb') as out:
                out.truncate(64 << 20)
            def command(*args):
                subprocess.run(args, stdout=subprocess.DEVNULL, check=True)
            command('mkfs.vfat', '--invariant', '-F', '32', '-s', '1', disk)
            command('mmd', '-i', disk, '::/BOOT')
            menu = root/'GRUB.CFG'
            menu.write_bytes(b'original')
            command('mcopy', '-i', disk, menu, '::/BOOT/GRUB.CFG')
            command('mcopy', '-i', disk, menu, '::/BOOT/KERNEL.ELF')
            command('cp', '--sparse=always', disk, candidate)
            menu.write_bytes(b'new menu')
            command('mcopy', '-o', '-i', candidate, menu, '::/BOOT/GRUB.CFG')
            layout = dict(esp_first=0, esp_sectors=(64 << 20)//512)
            gate = c.boot_directory(disk, layout)
            self.assertEqual(c.boot_directory(candidate, layout), gate)
            with disk.open('rb') as src:
                pin = c.record(src, candidate, packet, gate, [(0, layout['esp_sectors'])])
            def stop(event):
                if event == 'verified':
                    raise InterruptedError
            with self.assertRaises(InterruptedError):
                c.apply(disk, packet, pin, 'finish', stop)
            for file in ('GRUB.CFG', 'KERNEL.ELF'):
                result = subprocess.run(['mtype', '-i', disk, '::/BOOT/'+file], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')
            self.assertEqual(c.apply(disk, packet, pin, 'finish'), 'after')
            command('fsck.fat', '-n', disk)
            self.assertEqual(subprocess.check_output(['mtype', '-i', disk, '::/BOOT/GRUB.CFG']), b'new menu')


if __name__ == '__main__':
    unittest.main()
