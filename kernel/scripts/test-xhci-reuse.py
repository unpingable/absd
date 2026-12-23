#!/usr/bin/env python3
"""Exercise production PCM dequeue ordering with a host DMA-page substitute."""

import argparse
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def method(source, name):
    begin = source.index(f"    pub(super) fn {name}(")
    end = source.index("\n    }", begin) + len("\n    }")
    return source[begin:end].replace("pub(super) ", "", 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mutant = parser.add_mutually_exclusive_group()
    mutant.add_argument("--clear-before-dequeue-receipt", action="store_true")
    mutant.add_argument("--omit-report-initialization", action="store_true")
    args = parser.parse_args()
    source = (ROOT / "src/xhci_iso_out.rs").read_text()
    prepare = method(source, "reset_dequeue")
    if args.clear_before_dequeue_receipt:
        marker = "        let base = page(ring);"
        if prepare.count(marker) != 1:
            raise ValueError("dequeue command construction changed")
        prepare = prepare.replace(marker, "        zero(ring);\n" + marker)
    keyboard = (ROOT / "src/xhci_keyboard.rs").read_text()
    begin = keyboard.index("fn post_interrupt_in(")
    end = keyboard.index("\n}\n", begin) + 2
    post = keyboard[begin:end]
    if args.omit_report_initialization:
        marker = "    zero(pages.endpoint_buffer);\n"
        if post.count(marker) != 1:
            raise ValueError("report initialization changed")
        post = post.replace(marker, "")
    fixture = (ROOT / "scripts/fixtures/xhci-reuse.rs").read_text()
    fixture = fixture.replace("    // PREPARE", prepare).replace(
        "    // CONFIRM", method(source, "dequeue_confirmed")
    ).replace("// POST_INTERRUPT_IN", post)
    with tempfile.TemporaryDirectory(prefix="xhci-reuse-") as work:
        test = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        test.write_text(fixture)
        subprocess.run(["rustc", "--edition=2024", "--test", test, "-o", binary], check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
