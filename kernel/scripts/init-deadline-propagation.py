#!/usr/bin/env python3
"""Run the production deadline decisions against deterministic clocks.

Each control removes the expiry or lets the affected hop start a fresh
interval. The expected test must fail on that control, with no other
failures. These adapters exercise decisions, not device or scheduler timing.
"""

import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def item(path, prefix):
    source = (ROOT / path).read_text()
    start = source.index(prefix)
    closing = "\n" + prefix[:len(prefix) - len(prefix.lstrip())] + "}"
    end = source.index(closing, start) + len(closing)
    return source[start:end]


def change(source, old, new):
    if source.count(old) != 1:
        raise SystemExit(f"deadline control must match exactly once: {old!r}")
    return source.replace(old, new)


# Each adapter module imports the relevant production function from here.
SITES = {
    "readiness": ("user/src/reservation_fixture.rs", "pub fn until(",
                  "let remaining = deadline.saturating_sub(time());", "let remaining = 1_001;"),
    "console": ("src/serial_pace.rs", "pub fn write_deadline(",
                "pending.unwrap_or_else", "None::<u64>.unwrap_or_else"),
    "dma": ("src/ahci_block.rs", "    fn stop_engines(",
            "self.stop_fis(deadline)", "self.stop_fis(fresh_deadline())"),
    "command": ("src/ahci_block.rs", "fn issue(",
                "if !observed {\n        return Ok((Completion::Timeout, submitted));\n    }", ""),
    "foreign": ("user/src/linux_syscalls.rs", "pub fn next_request(",
                "crate::timeout_before(deadline)?;", ""),
    "probe": ("user/src/child_guard.rs", "pub fn wait_probe(",
              "wait_timeout(Some(child), ticks)", "wait_timeout(Some(child), 0)"),
    "broker": ("user/src/init_broker.rs", "fn close_requester(",
               'remaining_wait(deadline, RECLAIM_TICKS).map_err(|_| "broker cleanup deadline")?',
               "RECLAIM_TICKS"),
    "durable": ("user/src/bin/init.rs", "fn run_durable(",
                "Some(deadline),", "Some(time().saturating_add(100)),"),
    "lock": ("src/kernel_lock.rs", "fn acquire_inner(",
             "crate::smp_operator::check_stop();\n        check_deadline(deadline);",
             "crate::smp_operator::check_stop();"),
    "mwm": ("user/src/mwm_protocol.rs", "pub fn wait_ack_until_with(",
            "deadline.saturating_sub(now()) < 2", "false"),
    "identify": ("src/ahci.rs", "fn identify(",
                 "if !hba.wait(cmd, CMD_FR, 0, stop)", "if !hba.wait(cmd, CMD_FR, 0, poll_deadline(STOP_TICKS))"),
    "hba_wait": ("src/ahci.rs", "    fn wait(", None, None),
    "block_acquire": ("src/ahci_block.rs", "fn acquire(",
                      "rules::TFD_BSY | rules::TFD_DRQ, deadline",
                      "rules::TFD_BSY | rules::TFD_DRQ, poll_deadline(STOP_TICKS)"),
    "regs_poll": ("src/ahci_block.rs", "    fn poll(",
                  "        while !poll_expired(deadline) {\n            if done(self) {\n                return !poll_expired(deadline);\n            }",
                  "        loop {\n            if done(self) {\n                return !poll_expired(deadline);\n            }\n            if poll_expired(deadline) { break; }"),
    "regs_clear": ("src/ahci_block.rs", "    fn clear(", None, None),
    "regs_stop_engine": ("src/ahci_block.rs", "    fn stop_engine(", None, None),
    "regs_stop_fis": ("src/ahci_block.rs", "    fn stop_fis(", None, None),
    "regs_stop_engines": ("src/ahci_block.rs", "    fn stop_engines(", None, None),
    "wrap": ("src/kernel_lock.rs", "pub fn before_deadline(",
             "cycles().wrapping_sub(deadline) >= (1 << 63)", "cycles() < deadline"),
    "arm_lock": ("src/arch/aarch64/kernel_lock.rs", "fn acquire_inner(",
                 "        check();\n        if OWNER.try_acquire", "        if OWNER.try_acquire"),
    "arm_ticket": ("src/arch/aarch64/litmus.rs", "pub fn secondary(",
                   "TICKET_DEADLINE.load(Ordering::Relaxed)", "super::virtio::counter() + 2"),
    "arm_ticket_wait": ("src/arch/aarch64/litmus.rs", "fn wait_until(",
                        "super::virtio::counter() < end,", "true,"),
    "arm_park": ("src/arch/aarch64/smp.rs", "pub fn finish(",
                 "crate::kernel_lock::acquire_until(0, end);",
                 "crate::kernel_lock::acquire_until(0, super::virtio::counter() + 3);"),
    "arm_start": ("src/arch/aarch64/smp.rs", "pub fn bring_up(",
                  '        assert!(super::virtio::counter() < end, "secondary bring-up timeout");\n        let result',
                  "        let result"),
}
ADAPTERS = (ROOT / "scripts/fixtures/deadline-propagation.rs").read_text()
PREFIX = (ROOT / "src/counter_deadline.rs").read_text()
PREFIX += "\n" + item("src/kernel_lock.rs", "fn check_deadline(")
PREFIX += "\n" + item("user/src/bin/init.rs", "fn remaining_wait(")
PREFIX += "\n" + (ROOT / "user/src/mwm_protocol.rs").read_text().split(
    "pub fn wait_ack_with(", maxsplit=1)[0].replace("//!", "//")
PREFIX += "\nconst WRITE_RETRY_TICKS: u64 = 1000;\n"
EXERCISES = {
    "readiness": "wrong_versions_use_one_window",
    "console": "same_console_trap_keeps_original_deadline",
    "dma": "second_stop_hop_uses_first_hops_window",
    "command": "late_ahci_completion_does_not_authorize_success",
    "foreign": "foreign_idle_poll_reaches_outer_deadline",
    "probe": "missing_child_outcome_triggers_bounded_stop",
    "broker": "recursive_retirement_spends_remaining_window",
    "durable": "replacement_inherits_remaining_workload_window",
    "lock": "contention_consumes_continuation_budget",
    "mwm": "late_ack_cannot_begin_trailing_poll",
    "identify": "identify_stop_window_precedes_dma_base_replacement",
    "block_acquire": "task_file_wait_uses_engine_stop_window",
    "regs_poll": "expired_poll_does_not_read_mmio",
    "wrap": "deadline_order_survives_counter_wrap",
    "arm_lock": "arm_contention_checks_before_next_attempt",
    "arm_ticket": "secondary_refuses_an_expired_primary_ticket",
    "arm_ticket_wait": "arm_litmus_wait_rejects_late_ready_before_read",
    "arm_park": "arm_park_and_reacquire_share_the_window",
    "arm_start": "arm_cpu_on_budget_precedes_next_psci_call",
}


def run(parent, mutant=None):
    out = parent / (mutant or "candidate")
    out.mkdir()
    rust = ADAPTERS
    for name, (path, prefix, old, new) in SITES.items():
        source = item(path, prefix)
        if mutant == name:
            source = change(source, old, new)
        if name == "hba_wait":
            # STI/CLI are privileged. Keep the complete poll around them.
            source = source.replace('unsafe { core::arch::asm!("sti", options(nostack, preserves_flags)) };', '')
            source = source.replace('unsafe { core::arch::asm!("cli", options(nostack, preserves_flags)) };', '')
            if "asm!" in source:
                raise SystemExit("Hba::wait interrupt adapter no longer matches")
        if name == "arm_park":
            source = "fn park() {\n" + source[source.index("    let end ="):source.index("    use core::fmt::Write;")] + "}"
        rust = change(rust, f"// INCLUDE {name}\n", source + "\n")
    source = out / "checks.rs"
    source.write_text(PREFIX + "\n" + rust)
    binary = out / "checks"
    subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    "-Aunused", str(source), "-o", str(binary)], check=True, timeout=60)
    return subprocess.run([str(binary), "--test-threads=1"], capture_output=True, text=True, timeout=15)


with tempfile.TemporaryDirectory(prefix="deadline-propagation-") as tmp:
    parent = Path(tmp)
    result = run(parent)
    if result.returncode or f"{len(EXERCISES)} passed" not in result.stdout:
        raise SystemExit(result.stdout + result.stderr)
    print(result.stdout, end="")
    for mutant, expected in EXERCISES.items():
        result = run(parent, mutant)
        failed = [line.split()[1].rsplit("::", 1)[-1]
                  for line in result.stdout.splitlines()
                  if line.startswith("test ") and line.endswith(" FAILED")]
        if result.returncode == 0 or failed != [expected]:
            raise SystemExit(f"{mutant} control: expected {expected} only\n{result.stdout}{result.stderr}")
        print(f"{mutant} control: {expected} failed as required")
