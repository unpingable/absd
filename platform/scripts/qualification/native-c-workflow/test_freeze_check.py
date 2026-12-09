"""ADVISORY packet freeze check: source-level sanity for both modes. The binding is the receipt
(test_acquisition_compound.Adjudication.test_effective_*), which these source patterns cannot replace."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import freeze_check

# The committed template pins the historical pair; a W4 freeze passes the rebased pair instead.
KERNEL = "6d5861e8aa080f3eb5b08741686ba482cf700374"
PLATFORM = "5f7d2289cd21feb395f6987e88dc7aa8357f8a28"


def rewrite(path, old, new):
    text = path.read_text()
    assert text.count(old) == 1, old
    path.write_text(text.replace(old, new))


def seal(packet):
    names = ("workflow-driver", "boot-gate.py", "acquisition.py", "adjudicate.py", "evidence.py", "claim.py",
             "stock_observation.py", "scratch_observation.py", "launch_settings.py", "loaded-unit.c")
    (packet / "PACKET.sha256").write_text("".join(
        f"{hashlib.sha256((packet / name).read_bytes()).hexdigest()}  {name}\n" for name in names))


def build(root, mode, change=None):
    packet = Path(root) / f"mode{mode}"
    shutil.copytree(HERE, packet, ignore=shutil.ignore_patterns("__pycache__", "fixtures", "test_*"))
    if mode == "1":
        rewrite(packet / "boot-gate.py", 'MEDIA / "absd-operator.iso") == "0"', 'MEDIA / "absd-operator.iso") == "1"')
        rewrite(packet / "workflow-driver", 'MODE = "0"', 'MODE = "1"')
        rewrite(packet / "boot-gate.py", 'os.environ.get("ABSD_FSD_ACCOUNTED") == "0"', 'os.environ.get("ABSD_FSD_ACCOUNTED") == "1"')
        launcher = packet / "run-native-host.sh"
        launcher.write_text(launcher.read_text().replace("env ABSD_FSD_ACCOUNTED=0 ", "env ABSD_FSD_ACCOUNTED=1 "))
    if change:
        change(packet)
    seal(packet)
    return packet


def run(mode0, mode1, kernel=KERNEL, platform=PLATFORM):
    result = subprocess.run([sys.executable, "-B", "-I", str(HERE / "freeze_check.py"), "--kernel", kernel,
                             "--platform", platform, "--mode0", str(mode0), "--mode1", str(mode1)],
                            capture_output=True, text=True)
    return result.returncode, result.stdout


class FreezeCheck(unittest.TestCase):
    def test_both_modes_with_the_limits_freeze(self):
        with tempfile.TemporaryDirectory() as root:
            rc, out = run(build(root, "0"), build(root, "1"))
        self.assertEqual(rc, 0, out)
        self.assertIn("FREEZE ADVISORY OK mode0 mode=0 window_seconds=456 absd_timeout=11700", out)
        self.assertIn("FREEZE ADVISORY OK mode1 mode=1 window_seconds=456 absd_timeout=11700", out)

    def assert_refused(self, mode, change, text, **pair):
        with tempfile.TemporaryDirectory() as root:
            packets = {m: build(root, m, change if m == mode else None) for m in ("0", "1")}
            rc, out = run(packets["0"], packets["1"], **pair)
        self.assertEqual(rc, 1, out)
        self.assertIn(f"FREEZE ADVISORY REFUSED mode{mode}", out)
        self.assertIn(text, out)

    def test_reviewed_short_window_refused_in_either_mode(self):
        for mode in ("0", "1"):
            with self.subTest(mode=mode):
                self.assert_refused(mode, lambda p: rewrite(p / "workflow-driver",
                                    "window_seconds=acquisition.INTERRUPT_WINDOW_SECONDS)", "window_seconds=300)"),
                                    "window_seconds': 300")

    def test_reviewed_short_route_limit_refused_in_either_mode(self):
        for mode in ("0", "1"):
            with self.subTest(mode=mode):
                self.assert_refused(mode, lambda p: rewrite(p / "run-native-host.sh", "ABSD_TIMEOUT=11700 ",
                                                            "ABSD_TIMEOUT=7200 "), "absd_timeout': 7200")

    def test_larger_than_frozen_limits_are_refused_too(self):
        self.assert_refused("1", lambda p: rewrite(p / "run-native-host.sh", "ABSD_TIMEOUT=11700 ",
                                                   "ABSD_TIMEOUT=99999 "), "absd_timeout': 99999")

    def test_launcher_invoking_another_driver_is_refused(self):
        self.assert_refused("0", lambda p: rewrite(p / "run-native-host.sh", '"$control/workflow-driver" "$control/boot-gate.py" "$work" "$1" </dev/null',
                                                   '"$control/other-driver" "$control/boot-gate.py" "$work" "$1" </dev/null'), "does not invoke")

    def test_launcher_without_its_settings_check_is_refused(self):
        self.assert_refused("1", lambda p: rewrite(p / "run-native-host.sh",
                                                   "python3 -B -I launch_settings.py . || exit 65\n", ""),
                            "launch settings before the lease")

    def test_stale_route_pin_is_refused(self):
        # The reviewed reuse-02 launcher pinned absd-run ea55fb39; the integrated route is f6e958f0.
        stale = "ea55fb39e9814998e938b72674b68d5423b0b24bbdb9d579574bfa5ce20de360"
        for mode in ("0", "1"):
            with self.subTest(mode=mode):
                self.assert_refused(mode, lambda p: rewrite(p / "run-native-host.sh",
                                    'f6e958f040424350dd4e4bd13c13b28964f05dbc635322cc5a14cdb205e513db "$route"',
                                    f'{stale} "$route"'), "launcher pins route")

    def test_committed_launcher_pins_the_integrated_route(self):
        self.assertEqual(freeze_check.route_pins(HERE),
                         "f6e958f040424350dd4e4bd13c13b28964f05dbc635322cc5a14cdb205e513db")

    def test_wrong_mode_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            rc, out = run(build(root, "1"), build(Path(root) / "x", "0"))
        self.assertEqual(rc, 1)
        self.assertIn("packet runs profile 1, expected mode0", out)

    def test_stale_pair_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            rc, out = run(build(root, "0"), build(root, "1"), kernel="2e6ebada" + "0" * 32)
        self.assertEqual(rc, 1)
        self.assertIn("boot gate pins", out)

    def test_driver_edited_after_sealing_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            mode0 = build(root, "0")
            (mode0 / "workflow-driver").write_text((mode0 / "workflow-driver").read_text() + "\n")
            rc, out = run(mode0, build(root, "1"))
        self.assertEqual(rc, 1)
        self.assertIn("workflow-driver does not match PACKET.sha256", out)


    def test_output_never_claims_a_binding_freeze(self):
        with tempfile.TemporaryDirectory() as root:
            rc, out = run(build(root, "0"), build(root, "1"))
        self.assertEqual(rc, 0)
        self.assertNotIn("FREEZE OK", out)
        self.assertTrue(all(line.startswith("FREEZE ADVISORY") for line in out.splitlines()))

    def test_source_check_is_blind_to_effective_values(self):
        # Codex r3: both edits leave the source patterns at 456/11700 while the effective values differ.
        # The advisory check still says OK; the adjudicator refuses the resulting receipts (compound tests).
        def double_assignment(packet):
            rewrite(packet / "run-native-host.sh", "ABSD_TIMEOUT=11700 ", 'ABSD_TIMEOUT=11700 ABSD_TIMEOUT="7200" ')

        def reassignment(packet):
            rewrite(packet / "workflow-driver", "import claim\n",
                    "import claim\nacquisition.INTERRUPT_WINDOW_SECONDS = 300\n")
        for change in (double_assignment, reassignment):
            with self.subTest(change=change.__name__), tempfile.TemporaryDirectory() as root:
                rc, out = run(build(root, "0", change), build(root, "1"))
            self.assertIn("FREEZE ADVISORY OK mode0", out)


if __name__ == "__main__":
    unittest.main()
