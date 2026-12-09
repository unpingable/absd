#!/usr/bin/env python3
"""Controls for kernel-stack-estimate.py on synthetic disassembly."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECK = Path(__file__).resolve().parent / "kernel-stack-estimate.py"
REASON = "a reason long enough to be one"


def function(address, name, frame, calls=(), tail=None, extra=(), probed=True):
    """`extra` instructions run after the prologue, before the calls. A frame
    of a page or more is taken in probed page steps, as the compiler does."""
    lines = [f"{address:016x} <{name}>:", f"  {address:x}:\tpush   %rbp"]
    pages, rest = (frame // 4096, frame % 4096) if probed else (0, frame)
    for page in range(pages):
        lines.append(f"  {address + 0x20 + page:x}:\tsub    $0x1000,%rsp")
        lines.append(f"  {address + 0x20 + page:x}:\tmovq   $0x0,(%rsp)")
    if rest:
        lines.append(f"  {address + 1:x}:\tsub    $0x{rest:x},%rsp")
    for offset, text in enumerate(extra):
        lines.append(f"  {address + 2 + offset:x}:\t{text}")
    for offset, (target, callee) in enumerate(calls):
        lines.append(f"  {address + 0x40 + offset:x}:\tcall   {target:x} <{callee}>")
    if tail:
        lines.append(f"  {address + 0x80:x}:\tjmp    {tail[0]:x} <{tail[1]}>")
    lines.append(f"  {address + 0x90:x}:\tret")
    return "\n".join(lines) + "\n\n"


def stub(sub=0):
    pushes = "".join(f"  {0x10 + i:x}:\tpush   %rax\n" for i in range(15))
    reserve = f"  30:\tsub    $0x{sub:x},%rsp\n" if sub else ""
    return f"{0x10:016x} <syscall_stub>:\n{pushes}{reserve}  40:\tcall   1000 <user_syscall_dispatch>\n\n"


def run(text, *options, allow=""):
    with tempfile.TemporaryDirectory(prefix="absd-kstack-") as work:
        listing = Path(work) / "kernel.s"
        listing.write_text(text, encoding="utf-8")
        allowlist = Path(work) / "allow.txt"
        allowlist.write_text(allow, encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-I", str(CHECK), "--disassembly", str(listing),
             "--allowlist", str(allowlist), *options],
            capture_output=True, text=True,
        )


# Interrupt frame, fifteen pushes, and the stub's return address.
ENTRY = 40 + 120 + 8


class Budget(unittest.TestCase):
    def kernel(self, claim_frame, stub_sub=0, spawn_extra=()):
        return (
            stub(stub_sub)
            + function(0x1000, "user_syscall_dispatch", 0x48, [(0x2000, "spawn")])
            + function(0x2000, "spawn", 0x1c48, [(0x3000, "claim"), (0x4000, "small")], extra=spawn_extra)
            + function(0x3000, "claim", claim_frame)
            + function(0x4000, "small", 0x20)
        )

    def refused(self, result, *needles):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"KERNEL STACK ESTIMATE \(advisory lower bound; not a gate\) findings=[1-9]")
        for needle in needles:
            self.assertIn(needle, result.stderr)

    def accepted(self, result, worst=None):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("KERNEL STACK ESTIMATE (advisory lower bound; not a gate) findings=0 ", result.stdout)
        if worst is not None:
            self.assertIn(f"findings=0 worst={worst} ", result.stdout)

    # The original five.

    def test_the_r2_frame_is_refused_and_named(self):
        self.refused(run(self.kernel(0x6068)), "over the limit", "claim")

    def test_a_fitting_chain_passes_with_the_exact_sum(self):
        result = run(self.kernel(0x100), "--stack-bytes", "32768", "--margin", "2048")
        # Each frame is push 8 + sub; each call adds a return address.
        self.accepted(result, ENTRY + (0x48 + 8) + 8 + (0x1c48 + 8) + 8 + (0x100 + 8))
        self.assertIn("limit=30720", result.stdout)

    def test_the_margin_is_part_of_the_limit(self):
        text = self.kernel(0x100)
        self.assertEqual(run(text, "--stack-bytes", "9000", "--margin", "0").returncode, 0)
        self.assertEqual(run(text, "--stack-bytes", "9000", "--margin", "2048").returncode, 1)

    def test_tail_jumps_are_followed(self):
        text = (
            stub()
            + function(0x1000, "user_syscall_dispatch", 0x48, tail=(0x2000, "deep"))
            + function(0x2000, "deep", 0x7800)
        )
        self.refused(run(text), "over the limit", "deep")

    def test_a_kernel_without_the_dispatcher_is_not_a_pass(self):
        result = run(function(0x2000, "spawn", 0x10))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("findings=0", result.stdout)

    # Fail closed on what the model cannot account for.

    def test_an_unmodelled_rsp_write_is_refused_with_its_instruction(self):
        for text in ("and    $0xffffffffffffffc0,%rsp", "lea    -0x200(%rbp),%rsp",
                     "mov    %r12,%rsp", "sub    %rax,%rsp", "leave"):
            with self.subTest(text):
                self.refused(run(self.kernel(0x100, spawn_extra=[text])),
                             "spawn: unmodelled %rsp write at 2002: " + text)

    def test_reads_of_rsp_and_stack_probes_are_not_writes(self):
        extra = ["movq   $0x0,(%rsp)", "mov    %rsp,%rdi", "cmp    %rax,%rsp", "lea    0x10(%rsp),%rdi"]
        self.accepted(run(self.kernel(0x100, spawn_extra=extra)))

    def test_an_rsp_write_in_unreachable_code_is_not_charged(self):
        text = self.kernel(0x100) + function(0x9000, "elsewhere", 0x10, extra=["mov    %r12,%rsp"])
        self.accepted(run(text))

    def test_a_direct_target_that_is_not_a_function_start_is_refused(self):
        text = (
            stub()
            + function(0x1000, "user_syscall_dispatch", 0x48, [(0x2004, "spawn+0x4")])
            + function(0x2000, "spawn", 0x100)
        )
        self.refused(run(text), "user_syscall_dispatch: direct target is not a function start at 1040: call   2004")
        missing = stub() + function(0x1000, "user_syscall_dispatch", 0x48, [(0x7000, "gone")])
        self.refused(run(missing), "direct target is not a function start")

    def test_a_cycle_of_small_frames_is_refused(self):
        text = (
            stub()
            + function(0x1000, "user_syscall_dispatch", 0x48, [(0x2000, "ping")])
            + function(0x2000, "ping", 0x20, [(0x3000, "pong")])
            + function(0x3000, "pong", 0x20, [(0x2000, "ping")])
        )
        self.refused(run(text), "pong: recursion at 3040", "ping -> pong -> ping")

    def test_a_self_call_is_refused(self):
        text = (
            stub()
            + function(0x1000, "user_syscall_dispatch", 0x48, [(0x2000, "again")])
            + function(0x2000, "again", 0x20, [(0x2000, "again")])
        )
        self.refused(run(text), "again: recursion at 2040", "again -> again")

    def test_listed_recursion_is_charged_for_its_levels(self):
        text = (
            stub()
            + function(0x1000, "user_syscall_dispatch", 0x48, [(0x2000, "again")])
            + function(0x2000, "again", 0x20, [(0x2000, "again")])
        )
        one_pass = (0x20 + 8) + 8
        base = ENTRY + (0x48 + 8) + 8 + (0x20 + 8)
        self.accepted(run(text, allow=f"recursion\tagain\tlevels=5 {REASON}\n"), base + 4 * one_pass)
        self.refused(run(text, allow=f"recursion\tagain\tlevels=900 {REASON}\n"), "over the limit")
        unbounded = run(text, allow=f"recursion\tagain\t{REASON}\n")
        self.assertNotEqual(unbounded.returncode, 0)
        self.assertIn("levels=N", unbounded.stderr)

    def test_the_stub_subtraction_is_part_of_the_entry_frame(self):
        plain = run(self.kernel(0x100))
        self.accepted(plain)
        self.assertIn(f"entry={ENTRY}\n", plain.stdout)
        reserved = run(self.kernel(0x100, stub_sub=0x200))
        self.accepted(reserved)
        self.assertIn(f"entry={ENTRY + 0x200}\n", reserved.stdout)
        worst = ENTRY + 0x200 + (0x48 + 8) + 8 + (0x1c48 + 8) + 8 + (0x100 + 8)
        self.assertIn(f"worst={worst} ", reserved.stdout)
        self.refused(run(self.kernel(0x100, stub_sub=0x6000)), "over the limit")

    def test_an_unlisted_indirect_call_is_refused_and_a_listed_one_is_reported(self):
        for text in ("call   *%rax", "call   *0x18(%rdi)", "jmp    *%rcx"):
            with self.subTest(text):
                kernel = self.kernel(0x100, spawn_extra=[text])
                self.refused(run(kernel), "spawn: unlisted indirect transfer at 2002: " + text)
                listed = run(kernel, allow=f"indirect\tspawn\t{REASON}\n")
                self.accepted(listed)
                self.assertIn("KERNEL STACK INDIRECT sites=1 functions=1", listed.stdout)
                self.assertIn("indirect   1 listed spawn", listed.stdout)
        # A listing for another function does not cover this one.
        self.refused(run(self.kernel(0x100, spawn_extra=["call   *%rax"]),
                         allow=f"indirect\tclaim\t{REASON}\n"), "spawn: unlisted indirect transfer")

    def test_a_large_frame_without_probes_is_a_finding_anywhere_in_the_kernel(self):
        probed = "".join(f"  {0x9000 + 2 * i:x}:\tsub    $0x1000,%rsp\n  {0x9001 + 2 * i:x}:\tmovq   $0x0,(%rsp)\n"
                         for i in range(3))
        ok = self.kernel(0x100) + f"{0x9000:016x} <probed>:\n{probed}  9010:\tsub    $0x48,%rsp\n  9011:\tret\n\n"
        result = run(ok)
        self.accepted(result)
        self.assertIn("KERNEL STACK PROBES functions-with-probed-frames=2 unprobed-page-steps=0", result.stdout)
        bare = run(self.kernel(0x100) + function(0x9000, "elsewhere", 0x3000, probed=False))
        self.refused(bare, "frame grows a page or more without a stack probe: elsewhere: 9001: sub    $0x3000,%rsp")
        skipped = self.kernel(0x100) + f"{0x9000:016x} <gap>:\n  9000:\tsub    $0x1000,%rsp\n  9001:\tsub    $0x1000,%rsp\n  9002:\tmovq   $0x0,(%rsp)\n  9003:\tret\n\n"
        self.refused(run(skipped), "without a stack probe: gap: 9000")

    def test_every_run_reports_the_indirect_count(self):
        result = run(self.kernel(0x100))
        self.accepted(result)
        self.assertIn("KERNEL STACK INDIRECT sites=0 functions=0", result.stdout)

    def test_indirect_inventory_keeps_linked_addresses_with_the_same_name(self):
        text = (
            stub()
            + function(0x1000, "user_syscall_dispatch", 0, [(0x2000, "fmt"), (0x3000, "fmt")])
            + function(0x2000, "fmt[1234567890abcdef]", 0, extra=["call   *%rax"])
            + function(0x3000, "fmt[abcdef1234567890]", 0, extra=["jmp    *%rcx"])
        )
        result = run(text, allow=f"indirect\tfmt\t{REASON}\n")
        self.accepted(result)
        self.assertIn("KERNEL STACK INDIRECT sites=2 functions=2", result.stdout)
        self.assertIn("listed fmt at 0x2000 (callees omitted)", result.stdout)
        self.assertIn("listed fmt at 0x3000 (callees omitted)", result.stdout)
        self.assertIn("2002: call   *%rax", result.stdout)
        self.assertIn("3002: jmp    *%rcx", result.stdout)

    def test_inferred_indirect_targets_are_counted_separately(self):
        text = self.kernel(0x100, spawn_extra=["mov    $0x3000,%rax", "call   *%rax"])
        result = run(text)
        self.accepted(result)
        self.assertIn("KERNEL STACK INDIRECT sites=0 functions=0", result.stdout)
        self.assertIn("inferred-target-sites=1", result.stdout)

    def test_the_allowlist_is_required_and_needs_reasons(self):
        with tempfile.TemporaryDirectory(prefix="absd-kstack-") as work:
            listing = Path(work) / "kernel.s"
            listing.write_text(self.kernel(0x100), encoding="utf-8")
            base = [sys.executable, "-I", str(CHECK), "--disassembly", str(listing)]
            self.assertNotEqual(subprocess.run(base, capture_output=True).returncode, 0)
            absent = subprocess.run(base + ["--allowlist", str(Path(work) / "none.txt")], capture_output=True)
            self.assertNotEqual(absent.returncode, 0)
        for bad in ("indirect\tspawn\n", "indirect\tspawn\tshort\n", "trusted\tspawn\t" + REASON + "\n"):
            result = run(self.kernel(0x100), allow=bad)
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertNotIn("findings=0", result.stdout)

    def test_a_stack_switch_or_terminal_ends_the_charge(self):
        text = (
            stub()
            + function(0x1000, "user_syscall_dispatch", 0x48, [(0x2000, "leave_stack")])
            + function(0x2000, "leave_stack", 0, [(0x3000, "huge")], extra=["lea    0x100(%r14),%rsp"])
            + function(0x3000, "huge", 0x9000)
        )
        self.refused(run(text), "leave_stack: unmodelled %rsp write")
        for kind in ("stack-switch", "terminal"):
            self.accepted(run(text, allow=f"{kind}\tleave_stack\t{REASON}\n"), ENTRY + (0x48 + 8) + 8)


if __name__ == "__main__":
    unittest.main()
