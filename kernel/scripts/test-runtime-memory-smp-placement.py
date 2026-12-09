#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-runtime-memory-smp-placement.py"
SPEC = importlib.util.spec_from_file_location("runtime_placement", SCRIPT)
placement = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(placement)

OUTPUT = b"""RUNTIME S1 READER pid=3
RUNTIME S1 READER pid=4
RUNTIME S1 readers=2 result=42
RUNTIME S1 OK
"""
SERIAL = b"""SMP OPERATOR ADMITTED cpus=4 placement=fixed global-time=CPU0
SPAWN OK pid=2 parent=1 program=external-workload
SMP OPERATOR PLACE cpu=0 pid=2 epoch=0
SMP OPERATOR TRAP cpu=0 pid=2 epoch=1
SMP OPERATOR PLACE cpu=1 pid=3 epoch=0
SMP OPERATOR TRAP cpu=1 pid=3 epoch=1
SMP OPERATOR PLACE cpu=2 pid=4 epoch=0
SMP OPERATOR TRAP cpu=2 pid=4 epoch=1
"""


class PlacementTests(unittest.TestCase):
    def test_two_cpu_readers_each_have_cpu1_place_and_trap_lines(self):
        serial = SERIAL.replace(b"cpus=4", b"cpus=2").replace(
            b"SMP OPERATOR PLACE cpu=2 pid=4 epoch=0",
            b"SMP OPERATOR PLACE cpu=1 pid=4 epoch=0",
        ).replace(
            b"SMP OPERATOR TRAP cpu=2 pid=4 epoch=1",
            b"SMP OPERATOR TRAP cpu=1 pid=4 epoch=1",
        )
        placement.verify(serial, OUTPUT)

    def test_reader_pids_match_distinct_ap_place_and_trap_lines(self):
        placement.verify(SERIAL, OUTPUT)

    def test_manager_on_an_ap_is_refused(self):
        misplaced = SERIAL.replace(
            b"SMP OPERATOR PLACE cpu=0 pid=2 epoch=0",
            b"SMP OPERATOR PLACE cpu=1 pid=2 epoch=0",
        )
        with self.assertRaisesRegex(ValueError, "manager=2"):
            placement.verify(misplaced, OUTPUT)

    def test_s5_manager_stays_on_cpu0_and_reader_uses_cpu1(self):
        serial = b"""SMP OPERATOR ADMITTED cpus=2 placement=fixed global-time=CPU0
SPAWN OK pid=2 parent=1 program=external-workload
SMP OPERATOR PLACE cpu=0 pid=2 epoch=0
SMP OPERATOR TRAP cpu=0 pid=2 epoch=1
SPAWN OK pid=3 parent=2 program=external-workload
SMP OPERATOR PLACE cpu=1 pid=3 epoch=0
SMP OPERATOR TRAP cpu=1 pid=3 epoch=1
"""
        output = b"""RUNTIME S5 pending
RUNTIME S5 recovered result=42
RUNTIME S5 OK
"""
        placement.verify(serial, output)

    def test_manager_cpu_line_duplicated_as_a_reader_is_refused(self):
        ambiguous = SERIAL.replace(
            b"SMP OPERATOR PLACE cpu=1 pid=3 epoch=0",
            b"SMP OPERATOR PLACE cpu=1 pid=2 epoch=0",
        ).replace(
            b"SMP OPERATOR TRAP cpu=1 pid=3 epoch=1",
            b"SMP OPERATOR TRAP cpu=1 pid=2 epoch=1",
        )
        with self.assertRaisesRegex(ValueError, "manager=2"):
            placement.verify(ambiguous, OUTPUT)

    def test_readers_must_be_distinct(self):
        with self.assertRaisesRegex(ValueError, "distinct"):
            placement.verify(SERIAL, OUTPUT.replace(b"pid=4", b"pid=3"))

    def test_contradictory_cpu0_reader_place_is_refused(self):
        contradictory = SERIAL + b"SMP OPERATOR PLACE cpu=0 pid=3 epoch=2\n"
        with self.assertRaisesRegex(ValueError, "contradictory"):
            placement.verify(contradictory, OUTPUT)

    def test_conflicting_admitted_cpu_counts_are_refused(self):
        two_cpu = SERIAL.replace(b"cpus=4", b"cpus=2").replace(
            b"SMP OPERATOR PLACE cpu=2 pid=4 epoch=0",
            b"SMP OPERATOR PLACE cpu=1 pid=4 epoch=0",
        ).replace(
            b"SMP OPERATOR TRAP cpu=2 pid=4 epoch=1",
            b"SMP OPERATOR TRAP cpu=1 pid=4 epoch=1",
        )
        conflicting = two_cpu.replace(
            b"SMP OPERATOR ADMITTED cpus=2 placement=fixed global-time=CPU0",
            b"SMP OPERATOR ADMITTED cpus=2 placement=fixed global-time=CPU0\n"
            b"SMP OPERATOR ADMITTED cpus=4 placement=fixed global-time=CPU0",
        )
        with self.assertRaisesRegex(ValueError, "admission"):
            placement.verify(conflicting, OUTPUT)

    def test_topology_must_match_the_admitted_cpu_count(self):
        mismatch = SERIAL + b"SMP OPERATOR TOPOLOGY enabled=2 ids=0,1 bsp=0 lapic=matched\n"
        with self.assertRaisesRegex(ValueError, "topology"):
            placement.verify(mismatch, OUTPUT)

    def test_extra_six_cpu_admission_and_topology_are_contradictions(self):
        contradictory = SERIAL + (
            b"SMP OPERATOR ADMITTED cpus=6 placement=fixed global-time=CPU0\n"
            b"SMP OPERATOR TOPOLOGY enabled=6 ids=0,1,2,3,4,5 bsp=0 lapic=matched\n"
        )
        with self.assertRaisesRegex(ValueError, "admission"):
            placement.verify(contradictory, OUTPUT)


if __name__ == "__main__":
    unittest.main()
