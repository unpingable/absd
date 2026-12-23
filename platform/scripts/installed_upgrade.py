"""Attended two-release update of a stopped, standalone guided-install raw file."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib
import uuid
import zlib

import absd_fs
import absd_image
import install_disk


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(path, expected):
    require(path.is_file(), f"missing regular input {path}")
    with path.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == expected,
                f"digest mismatch for {path}")


def plan(path, pin, manifest):
    data = path.read_bytes()
    require(sha(data) == pin, f"untrusted plan {path}")
    p = json.loads(data)
    require(p["schema"] == "absd-native-install-plan/2" and
            p["logical_sector_bytes"] == 512 and
            p["artifacts"]["installed.elf"] == p["kernel"]["sha256"],
            "unsupported install plan")
    data = manifest.read_bytes()
    require(sha(data) == p["operator_image"]["manifest_sha256"], "wrong manifest")
    rows = data.decode().splitlines()
    for key in ("platform", "kernel"):
        require([x for x in rows if x.startswith(key+" ")] == [key+" "+p[key+"_source"]],
                f"{key} source mismatch")
    release, = [x[8:] for x in rows if x.startswith("release ")]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", release) and release not in (".", ".."),
            "invalid release ID")
    prefix = "/releases/"+release+"/"
    files = {}
    for row in rows:
        if row.startswith("file "):
            _, digest, name = row.split(" ", 2)
            if name.startswith(prefix):
                require(name not in files and re.fullmatch("[0-9a-f]{64}", digest)
                        and not set(name.split("/")[1:]) & {"", ".", ".."}, "invalid manifest entry")
                files[name] = digest
    require(prefix+"release" in files, "missing release record")
    return p, release, files


def read_at(path, start, size):
    with path.open("rb") as f:
        f.seek(start * 512)
        data = f.read(size)
        require(len(data) == size, "truncated image")
        return data


def partitions(path, layout):
    last = path.stat().st_size // 512 - 1
    require(path.stat().st_size % 512 == 0 and last > 67, "wrong sector geometry")
    # Match kernel gpt::protective_mbr, including saturated sizes on large disks.
    mbr = read_at(path, 0, 512)
    records = [mbr[i:i+16] for i in range(446, 510, 16) if any(mbr[i:i+16])]
    require(mbr[510:] == b"\x55\xaa" and len(records) == 1 and records[0][4] == 0xee
            and struct.unpack_from("<II", records[0], 8) == (1, min(last, 0xffffffff)),
            "missing, invalid or hybrid protective MBR")
    copies = []
    for here, other in ((1, last), (last, 1)):
        h = read_at(path, here, 512)
        try:
            header = install_disk.parse_header(h, here)
        except install_disk.Refused as exc:
            raise ValueError(str(exc)) from exc
        require((header["my_lba"], header["alt_lba"]) == (here, other), "bad GPT header")
        low, high = header["first_usable"], header["last_usable"]
        require(34 <= low <= high < last-32, "invalid GPT usable range")
        first, crc = header["entries_lba"], header["entries_crc"]
        count, width = header["count"], header["entry_size"]
        require(width == 128 and count == 128 and first == (2 if here == 1 else last-32),
                "unsupported GPT table")
        table = read_at(path, first, count*width)
        require(zlib.crc32(table) == crc, "bad GPT entries")
        copies.append((bytes(h[40:72]), table))
    require(copies[0] == copies[1], "GPT copies disagree")
    disk = uuid.UUID(bytes_le=bytes(h[56:72]))
    esp = layout["esp_first"], layout["esp_sectors"]
    root = layout["absd_first"], layout["absd_sectors"]
    ids = {}
    types = {}
    ranges = []
    for offset in range(0, len(table), width):
        if table[offset:offset+16] == bytes(16):
            continue
        start, end = struct.unpack_from("<QQ", table, offset+32)
        ident = uuid.UUID(bytes_le=table[offset+16:offset+32])
        require(low <= start <= end <= high and ident.int and ident not in ids.values()
                and all(end < lo or start > hi for lo, hi in ranges), "invalid GPT partition")
        ranges.append((start, end))
        ids[start, end-start+1] = ident
        types[start, end-start+1] = uuid.UUID(bytes_le=table[offset:offset+16])
    require(disk.int, "missing GPT disk identity")
    require(types.get(esp) == uuid.UUID(install_disk.ESP_TYPE), "missing or retyped ESP")
    require(types.get(root) == uuid.UUID(install_disk.ABSD_TYPE), "missing or retyped ABSD partition")
    return str(disk), str(ids[root])


def region(path, base, sectors):
    regions = absd_image.parse_layout_sector(read_at(path, base, 512), sectors)
    fs = absd_image.region_of_kind(regions, absd_image.KIND_FS)
    return base + fs.first, fs.sectors


def snapshot(path, area):
    start, sectors = area
    data = absd_fs.Region.of_bytes(read_at(path, start, sectors*512))
    image = absd_fs.select(data)
    require(image is not None, "unformatted filesystem")
    files = {}
    for name, item in absd_fs.tree(data, image).items():
        if not item["dir"]:
            files[name] = (sha(absd_fs.content(data, image, item)),
                           item["serial"], item["readonly"], item["mtime"])
    return image["fs_id"], files


def verify_tree(files, release, expected):
    actual = {n: v[0] for n, v in files.items() if n.startswith("/releases/"+release+"/")}
    require(actual == expected, f"incomplete or changed release {release}")


def compatible_menus(a, b):
    # The guided installer has shipped both a direct entry and a menu
    # passing the same default options through start_absd. Accept only
    # those known expansions, including the exact loader template.
    profile = Path(__file__).resolve().parents[1]/"media/disk-install.toml"
    config = tomllib.loads(profile.read_text())["grub"]
    line = a["installed_line_template"]
    # The existing installation keeps its A menu. A newer B may also
    # support an optional probe hint. Never send it to an older kernel.
    target = b["installed_line_template"]
    require(line.count(" smp-operator=auto ") == 1 and
            target in (line, line + " root-probe=--:--.-") and
            target.count(" root-probe=") <= 1, "incompatible installed boot arguments")
    for p in (a, b):
        command = p["installed_line_template"]
        menu = config["portable_config"].format(kernel_line=command.replace(" smp-operator=auto ", " $@ "))
        direct = config["config"].format(kernel_line=command)
        # Staging retains the actual installed menu. An older two-entry
        # installation gains no new menu choice through kernel rotation.
        safe = menu.replace("menuentry 'Repair login profile (recovery password)' --id absd-rescue {\n    start_absd smp-operator=auto safe-mode rescue-media\n}\n", "")
        legacy = safe.replace("menuentry 'Safe mode (local login, network off)' --id absd-safe {\n    start_absd smp-operator=auto safe-mode\n}\n", "")
        known = {sha(x.encode()) for x in (menu, safe, legacy, direct)}
        files = p["esp_template_files"]
        require(files["BOOT/GRUB.CFG"]["sha256"] in known and
                files["BOOT/KERNEL.ELF"]["sha256"] == p["kernel"]["sha256"] and
                files["EFI/BOOT/BOOTX64.EFI"] == a["esp_template_files"]["EFI/BOOT/BOOTX64.EFI"],
                "incompatible boot menu, loader or kernel")


def port_anchor(mac):
    anchor = b" block-partition="
    if mac is None:
        return anchor
    require(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
            and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1,
            "expected a lowercase unicast MAC address")
    return b" net-prefer=" + mac.encode() + anchor


def select_menu(cfg, active, target, pins, current, setting):
    # Only called on the exact menu authenticated by grub(). An older
    # kernel may reject even a well-formed preference at boot.
    if setting is None:
        require(current is None or pins[active] == pins[target],
                "choose --set-port auto or approve the destination kernel and MAC")
        desired = current
    elif setting == "auto":
        desired = None
    else:
        digest, separator, desired = setting.partition("/")
        require(separator and digest == pins[target], "wrong port preference kernel digest")
    paths = {"A": b"/BOOT/KERNEL.ELF", "B": b"/BOOT/SLOT_B.ELF"}
    cfg = cfg.replace(paths[active], paths[target])
    anchor = port_anchor(current)
    require(cfg.count(anchor) == 1, "missing or ambiguous port insertion point")
    return cfg.replace(anchor, port_anchor(desired)), desired


def grub(cfg, ids, plan, boot_sha, expected_port=None):
    disk, root = ids
    require(cfg.count(b"/BOOT/SLOT_B.ELF") + cfg.count(b"/BOOT/KERNEL.ELF") == 1,
            "expected exactly one boot path")
    normalized = cfg.replace(b"/BOOT/SLOT_B.ELF", b"/BOOT/KERNEL.ELF")
    if expected_port is not None:
        anchor = port_anchor(expected_port)
        require(normalized.count(anchor) == 1, "wrong installed port preference")
        normalized = normalized.replace(anchor, port_anchor(None))
    require(sha(normalized) == boot_sha, "wrong installed boot receipt")
    if b" root-probe=" in normalized:
        normalized, probes = re.subn(
            rb" root-probe=[0-9a-f]{2}:[01][0-9a-f]\.[0-7](?=\n|\Z)",
            b" root-probe=--:--.-", normalized)
        require(probes == 1, "wrong installed storage probe")
    normalized, n = re.subn(
        rb"block-partition="+root.encode()+rb" root-bind=v1\."+disk.encode()+rb"\.(?!0{64})[0-9a-f]{64}",
        b"block-partition="+str(uuid.UUID(int=0)).encode()+b" root-bind=v1."+
        str(uuid.UUID(int=0)).encode()+b"."+b"0"*64, normalized)
    require(n == 1 and sha(normalized) == plan["esp_template_files"]["BOOT/GRUB.CFG"]["sha256"],
            "unrecognized installed boot configuration or root binding")
    return "B" if b"/BOOT/SLOT_B.ELF" in cfg else "A"


def fat(path, offset, name, source=None):
    args = ["-i", f"{path}@@{offset*512}"]
    dest = "::/BOOT/"+name
    if source is not None:
        subprocess.run(["mcopy", "-o", *args, source, dest], stdin=subprocess.DEVNULL, check=True)
    return subprocess.check_output(["mtype", *args, dest])


def promote_current(candidate, work, esp, cfg, active, retired_sha, keep_sha):
    """Rotate only inside the unpublished standalone disk copy."""
    require(active == "B", "advance requires the selected B and unchanged port")
    previous = fat(candidate, esp, "KERNEL.ELF")
    keep = fat(candidate, esp, "SLOT_B.ELF")
    require(sha(previous) == retired_sha, "wrong retiring kernel")
    require(sha(keep) == keep_sha, "wrong continuing kernel")
    saved = work/"continuing.elf"
    saved.write_bytes(keep)
    require(fat(candidate, esp, "KERNEL.ELF", saved) == keep, "continuing kernel readback")
    return cfg.replace(b"/BOOT/SLOT_B.ELF", b"/BOOT/KERNEL.ELF")


def retirement(args, aid, bid, before, work):
    inputs = (getattr(args, "retire_plan", None), getattr(args, "retire_plan_sha", None),
              getattr(args, "retire_manifest", None))
    if all(value is None for value in inputs):
        return None, {}
    require(args.action == "advance" and all(inputs), "need complete advance retirement inputs")
    old, rid, files = plan(*inputs)
    require(rid not in (aid, bid) and old["kernel"]["sha256"] == args.retire_kernel_sha,
            "wrong retired platform")
    verify_tree(before, rid, files)
    # Materialize only validated names and digests, never a mutable input link.
    (work/"retired.man").write_text("".join(f"file {digest} {path}\n" for path, digest in files.items()))
    return rid, files


def prepare(args, work, candidate):
    a, aid, af = plan(args.old, args.old_sha, args.old_manifest)
    b, bid, bf = plan(args.new, args.new_sha, args.new_manifest)
    require(aid != bid and a["layout"] == b["layout"], "incompatible plans")
    compatible_menus(a, b)
    layout = a["layout"]
    esp = layout["esp_first"]
    ids = partitions(candidate, layout)
    require(ids == (args.disk_id, args.root_id), "wrong installation")
    loader = ["mtype", "-i", f"{candidate}@@{esp*512}", "::/EFI/BOOT/BOOTX64.EFI"]
    require(sha(subprocess.check_output(loader)) == args.loader_sha, "wrong installed EFI loader")
    cfg = fat(candidate, esp, "GRUB.CFG")
    current = args.expect_port
    active = grub(cfg, ids, a, args.boot_sha, current)
    require(args.set_port is None or args.action in ("activate", "rollback"),
            "--set-port requires activate or rollback")
    advance = args.action == "advance"
    require(advance == (getattr(args, "retire_kernel_sha", None) is not None),
            "supply --retire-kernel-sha only and always for advance")
    original = cfg
    if advance:
        require(getattr(args, "export_copy", None) is None, "advance requires standalone VM copy")
        cfg = promote_current(candidate, work, esp, cfg, active,
                              args.retire_kernel_sha, a["kernel"]["sha256"])
        active = "A"
    pins = {"A": a["kernel"]["sha256"], "B": b["kernel"]["sha256"]}
    target = {"activate": "B", "rollback": "A"}.get(args.action, active)
    next_cfg, desired = select_menu(cfg, active, target, pins, current, args.set_port)
    require(grub(next_cfg, ids, a, args.boot_sha, desired) == target, "wrong target menu")
    require(sha(fat(candidate, esp, "KERNEL.ELF")) == a["kernel"]["sha256"], "wrong A kernel")
    area = region(candidate, layout["absd_first"], layout["absd_sectors"])
    verify(args.image, b["operator_image"]["sha256"])
    verify(args.kernel, b["kernel"]["sha256"])
    source = region(args.image, 0, layout["absd_sectors"])
    fsid, before = snapshot(candidate, area)
    verify_tree(before, aid, af)
    rid, retired = retirement(args, aid, bid, before, work)
    stage = args.action == "stage" or advance
    if stage:
        require(active == "A", "stage requires A")
        names = subprocess.check_output(["mdir", "-b", "-i", f"{candidate}@@{esp*512}", "::/BOOT"])
        require(advance or b"SLOT_B.ELF" not in names.upper(), "B slot occupied, inspect before selecting")
        require(not any(n.startswith("/releases/"+bid+"/") for n in before), "B tree occupied")
    else:
        verify_tree(before, bid, bf)
    for name, path in (("0state", candidate), ("1state", args.image),
                       ("a.man", args.old_manifest), ("b.man", args.new_manifest)):
        (work/name).symlink_to(path.resolve())
    (work/"regions").write_text("".join(f"{start} {size}\n" for start, size in (area, source)))
    op = {"advance": "stage", "stage": "stage", "activate": "B", "rollback": "A", "check": "check"}[args.action]
    worker = [args.worker.resolve(), op, aid, bid]
    if rid is not None:
        worker.append(rid)
    out = subprocess.check_output(worker, cwd=work, text=True)
    print("Candidate preparation", out, end="")
    chosen, = re.findall("^selected (.+)$", out, re.M)
    if args.action == "check" or getattr(args, "export_copy", None) is not None:
        require(chosen == (aid if active == "A" else bid), "mixed pair")
    if args.action != "check":
        result = work/"result.fs"
        require(result.stat().st_size == area[1]*512, "short filesystem output")
        with result.open("rb") as src, candidate.open("r+b") as dst:
            dst.seek(area[0]*512)
            shutil.copyfileobj(src, dst, 1024*1024)
    if stage:
        fat(candidate, esp, "SLOT_B.ELF", args.kernel)
    require(sha(fat(candidate, esp, "SLOT_B.ELF")) == b["kernel"]["sha256"], "wrong B kernel")
    if next_cfg != original:
        cfg = next_cfg
        (work/"grub").write_bytes(cfg)
        fat(candidate, esp, "GRUB.CFG", work/"grub")
    require(partitions(candidate, layout) == ids and fat(candidate, esp, "GRUB.CFG") == cfg
            and sha(fat(candidate, esp, "KERNEL.ELF")) == a["kernel"]["sha256"]
            and sha(fat(candidate, esp, "SLOT_B.ELF")) == b["kernel"]["sha256"], "ESP readback")
    require(sha(subprocess.check_output(loader)) == args.loader_sha, "EFI loader changed")
    require(grub(cfg, ids, a, args.boot_sha, desired) == target, "wrong boot selection")
    selected = aid if target == "A" else bid
    new_id, after = snapshot(candidate, area)
    verify_tree(after, aid, af)
    verify_tree(after, bid, bf)
    if rid is not None:
        verify_tree(after, rid, {})
    def retained(files):
        return {k: v for k, v in files.items()
                if not (k in retired or stage and k in bf or op in ("A", "B") and k == "/absd/selected")}
    require(new_id == fsid and retained(before) == retained(after), "unrelated file change")
    check = subprocess.check_output([worker[0], "check", aid, bid], cwd=work, text=True)
    require(f"selected {selected}\n" in check, "platform readback mismatch")
    return f"verified {selected} installation={ids[0]} root={ids[1]} fs={fsid} port={desired or 'auto'}"


def publish(args):
    path = args.disk.absolute()
    initial = path.lstat()
    require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1
            and initial.st_uid == os.getuid(), "need an owned, standalone regular file")
    with path.open("r+b") as disk:
        fcntl.flock(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.lockf(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(initial, os.fstat(disk.fileno())), "disk changed while opening")
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".absd-prepare-") as name:
            work = Path(name)
            candidate = work/"candidate"
            subprocess.run(["cp", "--reflink=auto", "--sparse=always", "--", path, candidate],
                           check=True)
            candidate.chmod(0o600)
            export = getattr(args, "export_copy", None)
            if export is not None:
                import installed_copy
                raw = args.old.read_bytes()
                require(sha(raw) == args.old_sha, "wrong source plan")
                layout = json.loads(raw)["layout"]
                gate = installed_copy.boot_directory(candidate, layout)
                base, count = region(candidate, layout["absd_first"], layout["absd_sectors"])
            summary = prepare(args, work, candidate)
            if args.action != "check":
                with candidate.open("rb") as f:
                    os.fsync(f.fileno())
            now = path.lstat()
            require(os.path.samestat(initial, now) and initial.st_ctime_ns == now.st_ctime_ns
                    and initial.st_size == now.st_size, "target changed during preparation")
            if args.action == "check":
                print(summary)
                return summary
            if export is not None:
                require(gate == installed_copy.boot_directory(candidate, layout),
                        "BOOT directory moved")
                ranges = [(layout["esp_first"], layout["esp_first"] + layout["esp_sectors"])]
                ranges.append((base, base + count))
                pin = installed_copy.record(disk, candidate, export, gate, ranges)
                require(os.path.samestat(initial, path.lstat()) and
                        initial.st_ctime_ns == path.lstat().st_ctime_ns, "disk changed during export")
                print("Prepared only", args.action, summary, "sha256=" + pin)
                return
            os.replace(candidate, path)
            try:
                fd = os.open(path.parent, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                print("Rename completed, directory sync uncertain. Run check before boot.",
                      file=sys.stderr)
                raise
            print("Published", args.action, summary)


def recover_media(iso, plan_b, kernel, image):
    """Recover only B's pinned build inputs, never a personalized installation."""
    import native_installer as installer

    require(iso.is_file(), "need a regular installer ISO")
    data = iso.read_bytes()
    artifacts = plan_b["artifacts"]
    require(sha(data) == artifacts["installer.iso"], "wrong installer ISO")
    elf, payload = installer.ob.iso_files(data, "boot/installer.elf", "boot/payload.bin")
    require(sha(elf) == artifacts["installer.elf"] == plan_b["kernel"]["sha256"],
            "ISO does not carry the installed kernel")
    require(payload.startswith(b"ABSDINS2") and len(payload) >= installer.HEADER and
            sha(payload) == artifacts["payload.bin"] == plan_b["payload_sha256"],
            "wrong portable payload")
    layout = plan_b["layout"]
    first, count = layout["absd_first"], layout["absd_sectors"]
    require((first, count) == (installer.layout.ABSD_FIRST, installer.layout.ABSD_SECTORS),
            "unsupported operator image geometry")
    last = 0
    with image.open("xb") as out:
        out.truncate(count * 512)
        try:
            for sector, chunk in installer.records(payload):
                end = sector + len(chunk) // 512
                require(last <= sector and end <= first + count, "invalid payload extent")
                last = end
                if end <= first:
                    continue
                require(sector >= first, "extent crosses partition boundary")
                out.seek((sector - first) * 512)
                out.write(chunk)
        except installer.layout.Refused as exc:
            raise ValueError(str(exc)) from exc
    verify(image, plan_b["operator_image"]["sha256"])
    with kernel.open("xb") as out:
        out.write(elf)
    verify(kernel, plan_b["kernel"]["sha256"])


def execute(args):
    if args.action != "rehearse-update":
        return publish(args)
    import rehearse_update
    releases = [plan(path, pin, manifest)[1] for path, pin, manifest in (
        (args.old, args.old_sha, args.old_manifest),
        (args.new, args.new_sha, args.new_manifest))]
    rehearse_update.rehearse(args, publish, releases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["rehearse-update", "advance", "stage", "activate", "rollback", "check"])
    parser.add_argument("disk", type=Path, help="exclusive, offline raw file in a private directory")
    for name in ("old", "new", "old-manifest", "new-manifest", "worker"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--retire-plan", type=Path)
    parser.add_argument("--retire-plan-sha")
    parser.add_argument("--retire-manifest", type=Path)
    parser.add_argument("--retire-kernel-sha", help="advance only, digest of the previous A kernel")
    parser.add_argument("--iso", type=Path, help="B installer ISO in place of --kernel and --image")
    parser.add_argument("--kernel", type=Path)
    parser.add_argument("--image", type=Path)
    for name in ("disk-id", "root-id", "old-sha", "new-sha", "boot-sha", "loader-sha"):
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--expect-port", metavar="MAC", help="exact current preference, omit for automatic")
    parser.add_argument("--set-port", metavar="SHA256/MAC|auto",
                        help="activate or rollback only, approve target kernel support or restore automatic choice")
    parser.add_argument("--export-copy", type=Path,
                        help="write a private, restartable file-only update instead of replacing the disk")
    parser.add_argument("--boot-check", type=Path, help="trusted isolated VM adapter for rehearse-update")
    args = parser.parse_args()
    if args.action == "rehearse-update":
        if not args.boot_check or any((args.export_copy, args.set_port, args.retire_plan,
                                       args.retire_plan_sha, args.retire_manifest, args.retire_kernel_sha)):
            parser.error("rehearse-update requires --boot-check and a standalone A-only disk")
    elif args.boot_check:
        parser.error("--boot-check requires rehearse-update")
    if (args.iso and (args.kernel or args.image)) or (not args.iso and not (args.kernel and args.image)):
        parser.error("supply either --iso or both --kernel and --image")
    if args.action == "check" and args.export_copy:
        parser.error("check does not export changes")
    os.umask(0o077)
    try:
        if args.iso is None:
            execute(args)
        else:
            b, _, _ = plan(args.new, args.new_sha, args.new_manifest)
            with tempfile.TemporaryDirectory(dir=args.disk.absolute().parent) as tmp:
                args.kernel = Path(tmp)/"installed.elf"
                args.image = Path(tmp)/"absd-operator.img"
                recover_media(args.iso, b, args.kernel, args.image)
                execute(args)
    except (OSError, ValueError, KeyError, IndexError, TypeError, struct.error,
            absd_fs.Refused, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"installed upgrade stopped: {exc}\n")


if __name__ == "__main__":
    main()
