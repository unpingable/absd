#!/usr/bin/env python3
"""Kernel #188 slice 3: run-link-matrix.sh selects the kernel's
fault-qualification build for exactly the link cases that use NIC fault
words, and the ordinary served kernel for every other case, through
served_kernel.py's own policy. net-matrix's dead-NIC boot uses its
--fault-qualification flag. Source-level guards only; the
matrices themselves run natively."""
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent


def fault_word_cases(source):
    """Link cases whose method sets ring_fault or tx_hold."""
    cases = re.findall(r'"([a-z-]+)"', re.search(r"CASES = \((.*?)\)", source, re.S).group(1))
    users = set()
    for case in cases:
        method = re.search(r"\n    def " + case.replace("-", "_") + r"\(self\):\n(.*?)(?=\n    def |\Z)", source, re.S)
        if method and re.search(r"t\.(ring_fault = True|tx_hold = \"nic-tx-hold)", method.group(1)):
            users.add(case)
    return cases, users


class LinkMatrixKernelFeatures(unittest.TestCase):
    def test_wrapper_routes_exactly_the_fault_word_cases(self):
        cases, users = fault_word_cases((HERE / "link-matrix.py").read_text())
        wrapper = (HERE / "run-link-matrix.sh").read_text()
        fault = re.search(r'fault_cases="([^"]+)"', wrapper).group(1).split()
        production = re.search(r'production_cases="([^"]+)"', wrapper).group(1).split()
        self.assertEqual(set(fault), users)
        self.assertEqual(production + fault, cases)
        self.assertIn("fault=1", wrapper)
        self.assertIn("ABSD_SERVED_FAULT_QUALIFICATION=$fault", wrapper)
        self.assertNotIn("EXTERNAL_KERNEL_FEATURES", wrapper)
        # Each case starts from a fresh, marked work directory.
        body = wrapper[wrapper.index("run_case() {"):wrapper.index("\n}\n", wrapper.index("run_case() {"))]
        self.assertLess(body.index('rm -rf "${work:?}"'), body.index("link-matrix.py"))
        self.assertIn('absd_mark_work "$work"', body)

    def test_net_matrix_dead_nic_alone_selects_the_feature(self):
        source = (HERE / "net-matrix.py").read_text()
        self.assertIn('["--fault-qualification"] if fault_qualification else []', source)
        self.assertNotIn("EXTERNAL_KERNEL_FEATURES", source)
        calls = re.findall(r"build_iso\([^\n]*\)", source)
        fault_calls = [call for call in calls if "fault_qualification=True" in call]
        self.assertEqual(len(fault_calls), 1)
        self.assertIn("nic-ring-fault", fault_calls[0])
        for call in calls:
            if "nic-ring-fault" in call or "nic-tx-hold" in call:
                self.assertIn("fault_qualification=True", call)


if __name__ == "__main__":
    unittest.main()
