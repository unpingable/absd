"""The limits the packet actually launches with: the driver's window and the route's ABSD_TIMEOUT."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import acquisition
import launch_settings

# The values the reviewed mode0 reuse-02 and mode1 batch-04 packets launched with.
REVIEWED_WINDOW = "window_seconds=300)"
REVIEWED_ROUTE = "ABSD_TIMEOUT=7200 "


def packet_copy(directory):
    packet = Path(directory) / "packet"
    shutil.copytree(HERE, packet, ignore=shutil.ignore_patterns("__pycache__", "fixtures"))
    return packet


def rewrite(path, old, new):
    text = path.read_text()
    assert text.count(old) == 1, old
    path.write_text(text.replace(old, new))


class LaunchSettings(unittest.TestCase):
    def test_committed_driver_and_launcher_launch_with_the_derived_limits(self):
        settings, short = launch_settings.effective(HERE)
        self.assertEqual(settings, dict(window_seconds=acquisition.INTERRUPT_WINDOW_SECONDS,
                                        absd_timeout=acquisition.WORKFLOW_WALL_TIMEOUT))
        self.assertEqual(settings, dict(window_seconds=456, absd_timeout=11700))
        self.assertEqual(short, {})

    def test_the_launcher_runs_the_check_before_any_effect(self):
        text = (HERE / "run-native-host.sh").read_text()
        check = text.index("python3 -B -I launch_settings.py . || exit 65")
        self.assertLess(text.index("sha256sum --strict -c PACKET.sha256"), check)
        self.assertLess(check, text.index("flock -n 9"))
        self.assertLess(check, text.index('"$route" "$job"'))

    def test_reviewed_short_window_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            packet = packet_copy(directory)
            rewrite(packet / "workflow-driver", "window_seconds=acquisition.INTERRUPT_WINDOW_SECONDS)",
                    "window_seconds=300)")
            settings, short = launch_settings.effective(packet)
        self.assertEqual(settings["window_seconds"], 300)
        self.assertEqual(list(short), ["window_seconds"])

    def test_reviewed_short_route_limit_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            packet = packet_copy(directory)
            rewrite(packet / "run-native-host.sh", "ABSD_TIMEOUT=11700 ", REVIEWED_ROUTE)
            result = subprocess.run([sys.executable, "-B", "-I", str(packet / "launch_settings.py"), str(packet)],
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("absd_timeout=7200 below 11700", result.stdout)

    def test_missing_or_ambiguous_settings_are_refused(self):
        cases = (("workflow-driver", "window_seconds=acquisition.INTERRUPT_WINDOW_SECONDS)", ")"),
                 ("run-native-host.sh", "ABSD_TIMEOUT=11700 ", ""),
                 ("run-native-host.sh", "ABSD_TIMEOUT=11700 ", "ABSD_TIMEOUT=11700 ABSD_TIMEOUT=60 "))
        for name, old, new in cases:
            with self.subTest(file=name, new=new), tempfile.TemporaryDirectory() as directory:
                packet = packet_copy(directory)
                rewrite(packet / name, old, new)
                with self.assertRaises(ValueError):
                    launch_settings.effective(packet)


def launcher_block(tag):
    """The launcher's inline Python between <<'TAG' and TAG, exactly as bash feeds it."""
    text = (HERE / "run-native-host.sh").read_text()
    start = text.index(f"<<'{tag}'\n") + len(f"<<'{tag}'\n")
    return text[start:text.index(f"\n{tag}\n", start) + 1]


class LauncherAdmissionJson(unittest.TestCase):
    """Codex r6: both host-admission reads refuse duplicate keys, so key order cannot decide admission."""

    LEASE = "43:16656561"

    def run_block(self, tag, admission, *args):
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)
            (control / "PACKET.sha256").write_bytes(b"packet\n")
            (control / "workflow-driver").write_bytes(b"driver\n")
            (control / "WORKFLOW-ADMITTED.json").write_text(admission(control))
            return subprocess.run([sys.executable, "-B", "-I", "-", *args], input=launcher_block(tag), text=True,
                                  cwd=control, capture_output=True)

    def admission(self, control, scope="native-C-workflow-mode0-r4-reuse-only", lease=LEASE):
        import hashlib
        import json
        body = dict(scope=scope,
                    packet_sha256=hashlib.sha256((control / "PACKET.sha256").read_bytes()).hexdigest(),
                    driver_sha256=hashlib.sha256((control / "workflow-driver").read_bytes()).hexdigest(),
                    readiness_evidence_sha256="a83a1eb6c94d66bf48d4fb5b55761278298511648f3e05c8f8799891c46e550a",
                    prior_boot_id="c5a49d8aeaa1e94197c999c9207dba39", boot_order=["first", "reboot"],
                    loopback_port=22288, lease_device_inode=lease)
        return json.dumps(body, sort_keys=True)

    def duplicated(self, key, first, second):
        def build(control):
            text = self.admission(control)
            import json
            value = json.loads(text)[key]
            old = f'"{key}": {json.dumps(value)}'
            assert text.count(old) == 1, old
            return text.replace(old, f'"{key}": {json.dumps(first)}, "{key}": {json.dumps(second)}')
        return build

    def test_controls_admit(self):
        self.assertEqual(self.run_block("PY", self.admission).returncode, 0)
        self.assertEqual(self.run_block("LEASE", self.admission, self.LEASE).returncode, 0)
        self.assertIn("wrong admitted common lease",
                      self.run_block("LEASE", self.admission, "43:1").stderr)

    def test_packet_approval_refuses_duplicates_in_both_orders(self):
        good, bad = "native-C-workflow-mode0-r4-reuse-only", "native-C-workflow-mode1-other"
        for first, second in ((bad, good), (good, bad)):
            with self.subTest(order=(first, second)):
                result = self.run_block("PY", self.duplicated("scope", first, second))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("duplicate JSON key 'scope'", result.stderr)

    def test_lease_match_refuses_duplicates_in_both_orders(self):
        for first, second in (("43:1", self.LEASE), (self.LEASE, "43:1")):
            with self.subTest(order=(first, second)):
                result = self.run_block("LEASE", self.duplicated("lease_device_inode", first, second), self.LEASE)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("duplicate JSON key 'lease_device_inode'", result.stderr)

    def test_launcher_has_no_lenient_json_read(self):
        text = (HERE / "run-native-host.sh").read_text()
        self.assertEqual(text.count("json.loads("), 2)
        self.assertEqual(text.count("object_pairs_hook=unique)"), 2)
        self.assertNotIn("json.load(", text)


if __name__ == "__main__":
    unittest.main()
