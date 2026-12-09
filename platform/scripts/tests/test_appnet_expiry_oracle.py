"""Offline controls for the selected host-leg AppNet expiry witness."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "appnet-wire.py"
SPEC = importlib.util.spec_from_file_location("appnet_wire", SCRIPT)
wire = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wire)


def event(rows, kind):
    return next(row for row in rows if row["event"] == kind)


class ExpiryOracle(unittest.TestCase):
    def setUp(self):
        evidence = Path(__file__).with_name("fixtures") / "appnetdiag-02-expiry.jsonl"
        data = evidence.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "7b5c9932b9e3194990a6c0bfc4e73cc471ca7b1b960f10072f2db1ac13a57c2a")
        self.rows = [json.loads(line) for line in data.splitlines()]

    def test_exact_retained_diagnostic_supplies_host_fixture_only(self):
        self.assertTrue(wire.expiry_witness(self.rows)[0])

    def test_fin_absence_or_unrelated_socket_refuses(self):
        for change in ("absent", "fin", "socket", "ordinal"):
            with self.subTest(change=change):
                rows = copy.deepcopy(self.rows)
                reset = event(rows, "expiry-peer-reset")
                if change == "absent":
                    rows.remove(reset)
                elif change == "fin":
                    reset["event"] = "peer-write-eof"
                elif change == "socket":
                    reset["peer"][1] += 1
                else:
                    reset["request"] = 1
                self.assertFalse(wire.expiry_witness(rows)[0])

    def test_terminal_and_duplicate_request_refuse(self):
        for change in ("missing terminal", "incomplete", "observer failure", "other candidate"):
            with self.subTest(change=change):
                rows = copy.deepcopy(self.rows)
                terminal = event(rows, "diagnostic-terminal")
                if change == "missing terminal":
                    rows.remove(terminal)
                elif change == "incomplete":
                    terminal["active_requests"] = [2]
                elif change == "observer failure":
                    terminal["observer_admission_failures"] = [2]
                else:
                    extra = dict(next(row for row in rows if row.get("request") == 2 and row["event"] == "request"),
                                 request=3)
                    rows.insert(-2, extra)
                self.assertFalse(wire.expiry_witness(rows)[0])

    def test_local_cleanup_and_observer_errors_refuse(self):
        for kind in ("expiry-local-cancel", "expiry-write-cancelled", "expiry-inspection-error",
                     "expiry-peer-unclassified", "expiry-cancel-error"):
            with self.subTest(kind=kind):
                rows = copy.deepcopy(self.rows)
                reset = event(rows, "expiry-peer-reset")
                rows.insert(-2, dict(reset, event=kind))
                self.assertFalse(wire.expiry_witness(rows)[0])

    def test_response_order_and_entire_exact_timing_bracket(self):
        for lower, upper, expected in (
            (27, 33, True), (26, 27, False), (32, 34, False),
            (28, 27, False), (34, 34, False),
        ):
            with self.subTest(lower=lower, upper=upper):
                rows = copy.deepcopy(self.rows)
                reset = event(rows, "expiry-peer-reset")
                selected = reset["request"]
                start = next(row["monotonic_ns"] for row in rows
                             if row.get("request") == selected and row["event"] == "request")
                reset["lower_ns"] = start + int(lower * 1e9)
                reset["upper_ns"] = reset["monotonic_ns"] = start + int(upper * 1e9)
                next(row for row in rows if row["event"] == "local-close" and row.get("request") == selected
                     )["monotonic_ns"] = start + 35 * 10**9
                end = event(rows, "exhaust-selection")
                end["ended_ns"] = end["monotonic_ns"] = start + 34 * 10**9
                event(rows, "diagnostic-terminal")["monotonic_ns"] = start + 36 * 10**9
                self.assertEqual(wire.expiry_witness(rows)[0], expected)
        rows = copy.deepcopy(self.rows)
        reset = event(rows, "expiry-peer-reset")
        next(row for row in rows if row["event"] == "local-close" and row.get("request") == reset["request"]
             )["monotonic_ns"] = reset["upper_ns"]
        self.assertFalse(wire.expiry_witness(rows)[0])

    def test_exact_exhaust_return_bounds_same_socket_reset(self):
        for offset in (-1, 0, 1):
            with self.subTest(reset_after_return_ns=offset):
                rows = copy.deepcopy(self.rows)
                reset = event(rows, "expiry-peer-reset")
                end = event(rows, "exhaust-selection")
                end["monotonic_ns"] = end["ended_ns"] = reset["upper_ns"] - offset
                self.assertEqual(wire.expiry_witness(rows)[0], offset <= 0)

    def test_selected_ordinal_cannot_be_registered_outside_the_window_again(self):
        for kind in ("request", "observer-admission-error"):
            with self.subTest(kind=kind):
                rows = copy.deepcopy(self.rows)
                selected = event(rows, "exhaust-selection")["selected_request"]
                duplicate = next(row for row in rows if row.get("request") == selected
                                 and row["event"] == "request").copy()
                duplicate["event"] = kind
                duplicate["monotonic_ns"] = event(rows, "exhaust-begin")["monotonic_ns"] - 1
                rows.insert(0, duplicate)
                self.assertFalse(wire.expiry_witness(rows)[0])

    def test_private_recorder_refuses_ordinary_request_and_timed_out_drain(self):
        with tempfile.TemporaryDirectory() as scratch:
            trace = wire.BigDiagnostics(Path(scratch) / "observations", (27, 33), exhaust_only=True)
            self.assertIsNone(trace.begin(object()))
            worker = trace.writer
            fake = Mock()
            fake.is_alive.return_value = True
            with patch.object(trace, "writer", fake):
                ok, detail = trace.finish_expiry()
            worker.join(1)
            self.assertFalse(worker.is_alive())
            fake.join.assert_called_once_with(1)
            self.assertFalse(ok)
            self.assertIn("drain timed out", detail)

    def test_stock_writer_reset_requires_real_errno_and_no_completed_write(self):
        rows = copy.deepcopy(self.rows)
        reset = event(rows, "expiry-peer-reset")
        writer = next(row for row in rows if row["event"] == "write-complete" and row.get("request") == reset["request"])
        reset["source"] = "stock-writer"
        self.assertFalse(wire.expiry_witness(rows)[0])
        writer.update(event="write-reset", errno=104, monotonic_ns=reset["upper_ns"])
        self.assertTrue(wire.expiry_witness(rows)[0])
        writer["errno"] = 32
        self.assertFalse(wire.expiry_witness(rows)[0])


if __name__ == "__main__":
    unittest.main()
