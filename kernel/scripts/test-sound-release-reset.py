#!/usr/bin/env python3
"""Check the actual VirtIO sound stop path with an expired RELEASE."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    sound = (ROOT / "src/virtio_sound.rs").read_text()
    bounded = sound[sound.index("fn bounded("):sound.index("impl Driver {")]
    quarantine = sound[sound.index("    fn quarantine("):sound.index("pub static BACKEND:")]
    stop = sound[sound.index("pub fn stop("):sound.index("/// Producer withdrawal")]
    template = (ROOT / "scripts/fixtures/sound-release-reset.rs").read_text()
    source = (
        template.replace("// BOUNDED", bounded)
        .replace("// QUARANTINE", "impl Driver {\n" + quarantine)
        .replace("// STOP", stop)
    )
    with tempfile.TemporaryDirectory(prefix="sound-release-reset-") as work:
        fixture = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        fixture.write_text(source)
        subprocess.run(["rustc", "--edition=2024", "--test", "--cfg", 'feature="native-pcm-experiment"', fixture, "-o", binary], check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
