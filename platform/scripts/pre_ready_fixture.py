"""Charge an offline, disposable matrix disk, with no served-ready fact."""
import os
from pathlib import Path
import subprocess
import uuid

import storage_fence_resume as sfr


def charge_before_ready(image, release):
    image = Path(image)
    if not image.is_file() or image.is_symlink() or image.stat().st_nlink != 1:
        raise ValueError("expected a private regular matrix disk")
    region = sfr.absd_fs.fs_region(image, sfr.image_sectors(image))
    if region is None:
        raise ValueError("missing filesystem region")
    # Built from this checkout with cargo build -p absd-fsd --example charge-before-ready.
    tool = os.environ["ABSD_CHARGE_BEFORE_READY"]
    subprocess.run([tool, str(image), str(region.first), str(region.sectors),
                    str(Path(release) / "release"), uuid.uuid4().hex], check=True)
    disk = sfr.read_disk(image)
    if disk["guard"] != "dirty" or sfr.recovery_state(disk["files"], disk["guard"])["previous"] != "not_ready":
        raise ValueError("fixture did not establish dirty/not_ready")
