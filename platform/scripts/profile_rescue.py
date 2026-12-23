"""Build a private, disk-bound repair ISO from a stopped guided-install image.

Never mount or update the source. The caller supplies the installed release
plan and a trusted SHA-256 for the stopped installation's original boot menu.
"""
import argparse
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import installed_upgrade as update
import media_operator
import native_installer
import operator_boot_binding as binding
import validated_artifact

require = update.require


def rescue_menu(cfg, ids, plan, boot_sha):
    # Validate the entire installed template before extracting its identity.
    # Construct fresh GRUB input from a known template, never a copied script.
    active = update.grub(cfg, ids, plan, boot_sha)
    match = re.search(rb"block-partition=[0-9a-f-]{36} root-bind=v1\.[0-9a-f-]{36}\.[0-9a-f]{64}"
                      rb" root-probe=(?:--:--\.-|[0-9a-f]{2}:[01][0-9a-f]\.[0-7])(?=\n)", cfg)
    require(match and match[0].startswith(b"block-partition="+ids[1].encode()+
            b" root-bind=v1."+ids[0].encode()+b"."), "missing exact disk binding")
    require(plan["installed_line_template"] == native_installer.PORTABLE_ROOT,
            "unsupported installed command")
    command = native_installer.PORTABLE_ROOT.replace(native_installer.ROOT_TEMPLATE,
                                                      match[0].decode("ascii"))
    command = command.replace(" smp-operator=auto ", " smp-operator=auto safe-mode rescue-media ")
    require(command.count(" rescue-media ") == 1, "missing rescue selection")
    return active, ("insmod all_video\nset gfxmode=1024x768,auto\nset gfxpayload=keep\n"
                    "set default=0\nset timeout=5\n"
                    "menuentry 'ABSD local rescue - inspect first' {\n    "+command+
                    "\n    boot\n}\n").encode("ascii")


def build(args):
    plan, release, _ = update.plan(args.plan, args.plan_sha, args.manifest)
    update.compatible_menus(plan, plan)
    require(args.disk.is_file() and not args.disk.is_symlink(), "need stopped raw file")
    with args.disk.open("rb") as source:
        fcntl.flock(source, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.lockf(source, fcntl.LOCK_SH | fcntl.LOCK_NB)
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode), "need regular file")
        esp = plan["layout"]["esp_first"]
        ids = update.partitions(args.disk, plan["layout"])
        cfg = update.fat(args.disk, esp, "GRUB.CFG")
        slot, menu = rescue_menu(cfg, ids, plan, args.boot_sha)
        kernel = update.fat(args.disk, esp, {"A":"KERNEL.ELF","B":"SLOT_B.ELF"}[slot])
        require(update.sha(kernel) == plan["kernel"]["sha256"], "kernel differs from plan")
        after = args.disk.lstat()
        require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns,
                "source changed while reading")
    paths = {"boot/grub/grub.cfg": menu, "BOOT/KERNEL.ELF": kernel,
             "NOT-FOR-PUBLICATION": b"Private ABSD recovery image\n"}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tree = root/"tree"
        for name, data in paths.items():
            (tree/name).parent.mkdir(parents=True, exist_ok=True)
            (tree/name).write_bytes(data)
        subprocess.run(["grub-script-check", tree/"boot/grub/grub.cfg"], check=True)
        image = root/"rescue.iso"
        media_operator.build_iso(tree, image, native_installer.EPOCH,
            {"iso":{"locales":"", "efi_serial_prefix":"1430"}},
            plan["kernel_source"], plan["platform_source"], root/"normalize")

        def verify(data):
            require(list(binding.iso_files(data, *paths)) == list(paths.values()),
                    "rescue ISO readback failed")
        require(not args.output.exists() and not args.output.is_symlink(), "output exists")
        digest = validated_artifact.admit(image.read_bytes(), args.output, verify)
        print(f"Private rescue ISO for {release}, disk {ids[0]}, root {ids[1]}\nSHA256 {digest}")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("disk", "plan", "manifest", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--plan-sha", required=True)
    parser.add_argument("--boot-sha", required=True)
    build(parser.parse_args())
