#!/usr/bin/env python3
"""Run the actual MWM retirement and final cleanup against a delayed reap."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    guest = (ROOT / "user/src/mwm_successor_guest.rs").read_text()
    peer = guest.split("struct Peer {", 1)[1].split("// Split one pipe", 1)[0]
    retire = guest.split("    fn retire(", 1)[1].split("impl Stream for Peer", 1)[0]
    source_adapter = guest.split("struct Source(", 1)[1].split("impl Stream for Source", 1)[0]
    attempt = guest.split("let outcome = peers[0]", 1)[1].split("let expected =", 1)[0]
    cleanup = guest.split("let mut cleanup = Ok(());", 1)[1].split("scenario?;", 1)[0]
    template = (ROOT / "scripts/fixtures/mwm-peer-retirement.rs").read_text()
    lib = (ROOT / "user/src/lib.rs").read_text()
    start = lib.index("pub fn timeout_before(")
    template += "\n" + lib[start:lib.index("\n}", start) + 2]
    template = (
        template.replace("// PEER", "struct Peer {" + peer)
        .replace("// RETIRE", "impl Peer { fn retire(" + retire)
        .replace("// ADAPTER", "struct Source(" + source_adapter)
        .replace("// TRY", "let outcome = peers[0]" + attempt)
        .replace("// CLEANUP", "let mut cleanup = Ok(());" + cleanup)
        .replace("PEER_CHILD", "Some(child)" if "child: Option<Child>" in peer else "child")
    )
    with tempfile.TemporaryDirectory(prefix="mwm-peer-retirement-") as work:
        source = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        source.write_text(template)
        subprocess.run(["rustc", "--edition=2024", "--test", source, "-o", binary], check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
