"""Release-approved ISO inputs for the host packaging tests."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import operator_boot_binding as boot
import validated_artifact as validated

ROOT = Path(__file__).resolve().parent.parent
SOURCE_ISO_SHA256 = "7d9f4fc35830be67167f7f81e252cef5c555296c72af62da5afe21710671c830"
SELECTION_ISO_SHA256 = {
    "release-a": "a72eae1665df1513dd3f3e8210e9bde5f48f1b9b2964db8ca62455f7eb42056f",
    "release-b": "ef6e2a20127c2f7cd206339b8a58b136b89188b17a93f1cca4804bbb87977030",
}
DURABLE_ISO_SHA256 = {
    (0, ""): "a1298a0da2d8cc37130f909dcfeeab094d14a8ccf54abb73294367822f777d24",
    (0, "net fsd served"): "0e69ea72cd0df5161787af499941ddb74e44dca3255df707ffb54928824ef567",
    (1, ""): "e14b2d9edbeef698b3458f74900a17d6e18fa7b5a8a25225f033fa5b6305fcdf",
    (2, ""): "fa0a92a64ca1de2d8fabdf19859ca5cf4168ebbe2d954920d1fc3a14f7eb054c",
}


def write_iso(output, data, digest):
    if validated.sha256(data) != digest:
        raise AssertionError(f"{output}: fixture ISO differs from the approved SHA-256 {digest}")
    validated.admit(data, output)


def pack_iso(output, boot_elf, step, options, digest):
    with tempfile.TemporaryDirectory() as directory:
        scratch = Path(directory)
        tree = scratch / "tree"
        grub = tree / "boot/grub/grub.cfg"
        grub.parent.mkdir(parents=True)
        kernel = tree / "boot/absd-kernel"
        shutil.copyfile(boot_elf, kernel)
        grub.write_bytes(boot.durable_grub(boot.durable_boot_line(step, options)))
        for path in (tree, kernel.parent, grub.parent, kernel):
            path.chmod(0o755)
        grub.chmod(0o644)
        built = scratch / output.name
        subprocess.run(
            ["xorriso", "-as", "mkisofs", "-V", "ABSD_FIXTURE", "-uid", "0", "-gid", "0",
             "--modification-date=2026121200000000", "--set_all_file_dates", "2026121200000000",
             "-o", str(built), str(tree)],
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"}, capture_output=True, check=True,
        )
        write_iso(output, built.read_bytes(), digest)


def stage_durable_isos(directory, cases):
    """Return a Make recipe fragment that copies a fresh output for its inputs."""
    for step, options in cases:
        output = directory / f"absd-durable-{step}{'-served' if options else ''}.iso"
        pack_iso(output, ROOT / "tests/boot-artifacts-v1/kernel.boot", step, options,
                 DURABLE_ISO_SHA256[step, options])
    return (
        "\t@mkdir -p build/durable\n"
        "\t@case '$(DURABLE_OPTIONS)' in 'net fsd served') suffix=-served;; '') suffix=;; *) exit 1;; esac; "
        'cp "absd-durable-$(DURABLE_STEP)$$suffix.iso" "build/durable/absd-durable-$(DURABLE_STEP).iso"\n'
    )
