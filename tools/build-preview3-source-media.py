#!/usr/bin/env python3
"""Build the Preview 4 ISO leaves from a checked source export and rebuilt ELFs."""
import argparse
from datetime import datetime
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

PROFILE = "vm-operator"
RELEASE = "absd-preview-4"
KIT_COMPONENT = {"platform-kit": "0258024f24daaf34dca9aa38596095a4a0ac43c9"}
SOURCES = {
    "kernel": "54a0a9efa0c1f8d7711d3307a255adc17bb4619a",
    "platform": "c8df1ee5cb27ada86cf8aab36eeeef3a80d4ea94",
    "utils": "4606e24a1bcf4296222e881a18d5637460711be2",
}
ENROLL_LOCALES = ("en@quot", "en_AU", "en_CA", "en_GB")
LOCALE_FILES = {name + ".mo" + suffix for name in ENROLL_LOCALES for suffix in ("", "~")}
LOCALE_PATH = "/boot/grub/locale/"
WORKERS = {
    "external-workload": "sshd.elf",
    "file-server": "absd-fsd.elf",
    "logd": "absd-logd.elf",
}


def require(condition, error):
    if not condition:
        raise ValueError(error)


def summary(path):
    with path.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    return {"sha256": digest, "bytes": path.stat().st_size}


def enrollment_locales(iso, layout):
    members = {}
    with iso.open("rb") as image:
        for name, (sector, length) in layout.items():
            if not name.startswith(LOCALE_PATH):
                continue
            leaf = name.removeprefix(LOCALE_PATH)
            require(leaf in LOCALE_FILES and 0 < length <= 1024 * 1024,
                    f"unexpected enrollment locale entry: {leaf}")
            image.seek(sector * 2048)
            contents = image.read(length)
            require(len(contents) == length, f"short enrollment locale entry: {leaf}")
            members[leaf] = contents
    require(members.keys() == LOCALE_FILES, "enrollment locale inventory differs")
    require(all(members[name + ".mo"] == members[name + ".mo~"] for name in ENROLL_LOCALES),
            "enrollment locale duplicate bytes differ")
    return members


def supplied_locales(directory):
    """The four GRUB catalogs as built from the pinned language-pack source
    (tools/preview3_boot_sources.py catalogs), each under both of its names."""
    members = {}
    for name in ENROLL_LOCALES:
        path = directory / (name + ".mo")
        require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 1024 * 1024,
                f"supplied enrollment catalog is missing or out of bounds: {name}")
        members[name + ".mo"] = members[name + ".mo~"] = path.read_bytes()
    return members


def normalize_enrollment(raw, kernel, destination, epoch, profile, scratch, operator, binding, catalogs=None):
    boot, cfg = binding.iso_payload(raw.read_bytes())
    require(b"durable=1" in cfg and b"served" not in cfg, "enrollment boot configuration differs")
    # grub-mkrescue copies whatever GRUB catalogs the build host's language
    # pack installed, and none on a host without one. Supplied catalogs make
    # the medium the same on both; a host that has catalogs must agree.
    found = [name for name in operator.iso_layout(raw) if name.startswith(LOCALE_PATH)]
    if catalogs is None:
        members = enrollment_locales(raw, operator.iso_layout(raw))
    else:
        members = supplied_locales(catalogs)
        require(not found or enrollment_locales(raw, operator.iso_layout(raw)) == members,
                "the build host's GRUB catalogs differ from the supplied ones")
    tree = scratch / "normalized-enrollment"
    shutil.copytree(kernel / "build/durable/iso-1", tree)
    require(cfg == (tree / "boot/grub/grub.cfg").read_bytes(), "enrollment GRUB differs from kernel build")
    (tree / "boot/absd-kernel").write_bytes(boot)
    locale = tree / "boot/grub/locale"
    locale.mkdir()
    for name, contents in members.items():
        (locale / name).write_bytes(contents)
    # The same fixed-clock packer used for the operator ISO disables host
    # locale collection. The enrollment-specific catalog bytes travel as inputs.
    operator.build_iso(tree, destination, epoch, profile, SOURCES["kernel"], SOURCES["platform"], scratch)
    binding.verify_iso(destination.read_bytes(), boot, cfg)
    require(enrollment_locales(destination, operator.iso_layout(destination)) == members,
            "normalized enrollment ISO changed its catalog bytes")
    return sorted(members)


def build(source, outputs, reference, out, locale_catalogs=None):
    require(not os.path.lexists(out), "fresh media output is required")
    manifest = tomllib.loads((source / "SOURCE-MANIFEST.toml").read_text())
    components = {entry["name"]: entry for entry in manifest["component"]}
    require(len(manifest["component"]) == 4
            and {name: row["commit"] for name, row in components.items()} == SOURCES | KIT_COMPONENT
            and manifest["release"]["id"] == RELEASE, "unexpected Preview source tuple or release")
    subprocess.run([sys.executable, "-B", source / "tools/check_inputs.py", source],
                   check=True, stdout=subprocess.PIPE)
    names = {*WORKERS.values(), "fixture-import.elf", "absd-enroll.elf"}
    prior = None
    if reference is not None:
        prior = json.loads(reference.read_bytes())
        require(prior["sources"] == SOURCES and prior["profile"] == PROFILE and prior["release_id"] == RELEASE,
                "reference media receipt uses a different source tuple or profile")
        require(prior["platform_elves"].keys() == names, "prior media receipt has unexpected ELF inventory")
    platform_elves = {name: summary(outputs / name) for name in sorted(names)}
    if prior is not None:
        require(platform_elves == prior["platform_elves"], "rebuilt Platform ELF inventory differs")
    epoch = int(datetime.fromisoformat(components["platform"]["commit_date"]).timestamp())

    platform = source / "platform"
    sys.path.insert(0, str(platform / "scripts"))
    import kernel_artifacts
    import media
    import media_operator as operator
    import operator_boot_binding as binding
    import operator_image
    from served_kernel import kernel_make

    profile = operator.load_operator_profile(PROFILE)
    media.check_pins(profile)
    out.mkdir(mode=0o700)
    owned = out / "rebuilt-workers"
    owned.mkdir()
    for name in sorted(names):
        shutil.copyfile(outputs / name, owned / name)
        require(summary(owned / name) == platform_elves[name], f"copied ELF differs: {name}")

    kernel = out / "kernel-run"
    kernel.mkdir()
    subprocess.run(["sh", "-ec",
                    'root=$1; . "$root/scripts/inputs.sh"; absd_kernel_run "$2" "$3" "$4"',
                    "preview-source", platform, source / "kernel", SOURCES["kernel"], kernel], check=True)
    scratch = out / "media-scratch"
    scratch.mkdir()
    env = operator.operator_env(scratch, epoch, profile, kernel, RELEASE)
    env.update(CARGO_INCREMENTAL="0", MAKEFLAGS="-j1", PYTHONDONTWRITEBYTECODE="1", QEMU="/bin/false")

    # Keep the stock composition's selection in the isolated media environment.
    # The boot ISOs themselves contain workers. The disk importer adds native C.
    if "ABSD_NATIVE_C_TOOLCHAIN" in os.environ:
        env["ABSD_NATIVE_C_TOOLCHAIN"] = os.environ["ABSD_NATIVE_C_TOOLCHAIN"]
    previous = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        raw_operator = operator_image.kernel_iso(
            kernel, 0, owned / WORKERS["external-workload"], options=operator_image.OPERATOR_OPTIONS,
            server=owned / WORKERS["file-server"], logger=owned / WORKERS["logd"], work=scratch)
    finally:
        os.environ.clear()
        os.environ.update(previous)

    tree = scratch / "normalized-operator"
    shutil.copytree(operator.iso_tree_expected(kernel, profile), tree)
    boot, cfg = binding.iso_payload(raw_operator.read_bytes())
    require(cfg == (tree / "boot/grub/grub.cfg").read_bytes()
            and binding.validate_operator_grub(cfg)["acpi_poweroff"], "operator boot configuration differs")
    original = kernel / operator.KERNEL_OUTPUT
    catalogs = {"operator": binding.verify_kernel_catalog(
        original.read_bytes(), {role: (owned / name).read_bytes() for role, name in WORKERS.items()})}
    (tree / "boot/absd-kernel").write_bytes(boot)
    operator_iso = out / "operator.iso"
    operator.build_iso(tree, operator_iso, epoch, profile, SOURCES["kernel"], SOURCES["platform"], scratch)
    binding.verify_iso(operator_iso.read_bytes(), boot, cfg)
    kernel_artifacts.copy_sidecars(raw_operator, operator_iso)

    empty = scratch / "enrollment-input"
    empty.touch(exist_ok=False)
    with (out / "ENROLL-MAKE.log").open("xb") as log:
        subprocess.run([*kernel_make(release=True), "--no-print-directory", "-C", kernel, "durable-iso",
                        "DURABLE_STEP=1", f"EXTERNAL_USER_ELF={owned / 'absd-enroll.elf'}",
                        f"EXTERNAL_INPUT={empty}", "ENROLL_STREAM=1"],
                       env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    raw_enroll = kernel / "build/durable/absd-durable-1.iso"
    enroll_iso = out / "enroll.iso"
    enrollment_locale_files = normalize_enrollment(raw_enroll, kernel, enroll_iso, epoch, profile,
                                                    scratch, operator, binding, locale_catalogs)
    kernel_artifacts.copy_sidecars(raw_enroll, enroll_iso)
    catalogs["enroll"] = binding.verify_kernel_catalog(
        original.read_bytes(), {"external-workload": (owned / "absd-enroll.elf").read_bytes()})
    for path in (operator_iso, enroll_iso):
        debug, manifest_path = kernel_artifacts.sidecars(path)
        boot_path = scratch / (path.stem + ".elf")
        boot_path.write_bytes(binding.iso_payload(path.read_bytes())[0])
        kernel_artifacts.verify(boot_path, debug, manifest_path)

    media_files = {path.name: summary(path) for path in (operator_iso, enroll_iso)}
    record = {
        "sources": SOURCES,
        "component_trees": {name: row["tree"] for name, row in components.items()},
        "release_id": RELEASE,
        "profile": PROFILE,
        "catalogs": catalogs,
        "enrollment_locale_files": enrollment_locale_files,
        "enrollment_locale_origin": "build host language pack" if locale_catalogs is None else "supplied catalogs",
        "artifacts": media_files,
        "platform_elves": platform_elves,
        "byte_identical_to_rehearsed_kit": None if prior is None else {
            name: value == prior["artifacts"][name] for name, value in media_files.items()
        },
    }
    (out / "REBUILT-MEDIA.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    print(json.dumps(record["byte_identical_to_rehearsed_kit"], sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("rebuilt_platform", type=Path)
    parser.add_argument("media_reference", help="checked receipt for this source tuple, or - for a fresh build")
    parser.add_argument("out", type=Path)
    parser.add_argument("--enrollment-catalogs", type=Path,
                        help="the four GRUB catalogs built from the pinned language-pack source")
    args = parser.parse_args()
    reference = None if args.media_reference == "-" else Path(args.media_reference).resolve(strict=True)
    catalogs = args.enrollment_catalogs.resolve(strict=True) if args.enrollment_catalogs else None
    build(args.source.resolve(strict=True), args.rebuilt_platform.resolve(strict=True),
          reference, args.out.absolute(), catalogs)


if __name__ == "__main__":
    main()
