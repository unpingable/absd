"""Replay the scratch-reclaim shell checks with a host-only serial fixture."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ScratchRetention(unittest.TestCase):
    def test_final_disposition(self):
        retained = "XHCI SCRATCHPAD RETAINED set=0 stop=device-reported remaining=32"
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            scripts = root / "scripts"
            scripts.mkdir()
            harness = shutil.copy(Path(__file__).with_name("xhci-test.sh"), scripts)
            # Only the boot is simulated. The harness reads its ordinary log.
            (root / "boot.sh").write_text(
                'cp serial build/xhci/scratch-reclaim.log || exit 1\nexit 3\n')
            for report in (
                retained,
                retained.split(" remaining=")[0],
                retained.replace("32", "31"),
                retained.replace("set=0", "set=1"),
                retained.replace("device-reported", "unconfirmed"),
                retained + "\n" + retained,
                retained + "\nXHCI DMA RECLAIM stop=enforced r3=confirmed set=0",
                retained + "\nXHCI SCRATCHPAD state=free",
            ):
                with self.subTest(report=report):
                    (root / "serial").write_text(
                        "XHCI FAULT INJECTED early-reclaim\n"
                        "XHCI SCRATCHPAD REUSE REFUSED state=installed halted=0 bus_master=1\n"
                        "XHCI EP0 OK round=1 reads=8 transfer_ring_wraps=3\n"
                        "XHCI ROUND OK round=1\nXHCI DONE rounds=1\n"
                        f"{report}\nABSD BOOT OK\n")
                    result = subprocess.run(
                        ["sh", harness, "sh boot.sh"], cwd=root,
                        env=dict(os.environ, XHCI_CASES="scratch-reclaim"),
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0 if report == retained else 1,
                                     result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
