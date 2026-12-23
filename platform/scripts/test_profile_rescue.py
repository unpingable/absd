from pathlib import Path
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import install_disk
import installed_upgrade as update
import native_installer
import profile_rescue


class Rescue(unittest.TestCase):
    def setUp(self):
        self.ids = (str(uuid.uuid4()),str(uuid.uuid4()))
        blank = native_installer.installed_menu(install_disk.load_profile()).encode()
        self.plan = dict(installed_line_template=native_installer.PORTABLE_ROOT,
                         esp_template_files={"BOOT/GRUB.CFG":{"sha256":update.sha(blank)}})
        disk, root = self.ids
        binding = f"block-partition={root} root-bind=v1.{disk}."+"a"*64+" root-probe=04:00.0"
        self.cfg = blank.replace(native_installer.ROOT_TEMPLATE.encode(),binding.encode())

    def test_only_bound_rescue_is_on_media(self):
        for slot in ("A","B"):
            cfg = self.cfg if slot=="A" else self.cfg.replace(b"/BOOT/KERNEL.ELF",b"/BOOT/SLOT_B.ELF")
            active, menu = profile_rescue.rescue_menu(cfg,self.ids,self.plan,update.sha(self.cfg))
            self.assertEqual(active,slot)
            self.assertEqual(menu.count(b"multiboot2 "),1)
            self.assertIn(b"safe-mode rescue-media",menu)
            self.assertIn(b"/BOOT/KERNEL.ELF",menu)
            self.assertNotIn(b"install-mode",menu)
            self.assertNotIn(b"$@",menu)
            for pin in self.ids:
                self.assertIn(pin.encode(),menu)

    def test_wrong_disk_and_menu(self):
        with self.assertRaises(ValueError):
            profile_rescue.rescue_menu(self.cfg,self.ids[::-1],self.plan,update.sha(self.cfg))
        changed = self.cfg+b"extra\n"
        with self.assertRaises(ValueError):
            profile_rescue.rescue_menu(changed,self.ids,self.plan,update.sha(changed))
