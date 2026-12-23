#!/usr/bin/env python3
"""Run the driver's own confirm_command: a refusal keeps its completion code,
and a completion naming the wrong slot fails the controller."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = """
#![allow(dead_code)]
#[path = "@RULES@"]
mod rules;
#[derive(Debug, PartialEq)]
enum XhciError { SlotId(u8), Command { kind: u32, code: u8 } }
struct Controller { commands: u64, last_command: u64, failed: bool }
impl Controller {
    fn fail<T>(&mut self, error: XhciError) -> Result<T, XhciError> {
        self.failed = true;
        Err(error)
    }
@CONFIRM@
}
// What the driver concludes, and whether the controller is still in service.
fn answer(kind: u32, code: u8, slot: u8) -> (Result<(), XhciError>, bool) {
    let mut c = Controller { commands: 0, last_command: 0, failed: false };
    (c.confirm_command(16, kind, 5, code, slot), !c.failed)
}
const SLOT_COMMANDS: [u32; 7] = [
    rules::TRB_DISABLE_SLOT, rules::TRB_ADDRESS_DEVICE, rules::TRB_CONFIGURE_ENDPOINT,
    rules::TRB_EVALUATE_CONTEXT, rules::TRB_RESET_ENDPOINT, rules::TRB_STOP_ENDPOINT,
    rules::TRB_SET_TR_DEQUEUE,
];
#[test]
fn success_must_name_the_commanded_slot() {
    for kind in SLOT_COMMANDS {
        assert_eq!(answer(kind, 1, 5), (Ok(()), true));
        for slot in (0..=u8::MAX).filter(|&s| s != 5) {
            assert_eq!(answer(kind, 1, slot), (Err(XhciError::SlotId(slot)), false));
        }
    }
}
#[test]
fn slot_not_enabled_keeps_its_code_and_confirms_nothing() {
    for kind in SLOT_COMMANDS {
        for slot in [0, 5] {
            assert_eq!(answer(kind, 11, slot), (Err(XhciError::Command { kind, code: 11 }), true));
        }
        assert_eq!(answer(kind, 11, 4), (Err(XhciError::SlotId(4)), false));
    }
}
#[test]
fn other_refusals_must_name_the_commanded_slot() {
    for kind in SLOT_COMMANDS {
        for code in (0..=u8::MAX).filter(|c| ![1, 11].contains(c)) {
            assert_eq!(answer(kind, code, 5), (Err(XhciError::Command { kind, code }), true));
            assert_eq!(answer(kind, code, 0), (Err(XhciError::SlotId(0)), false));
        }
    }
}
"""


def run(confirm, work):
    fixture, binary = work / "fixture.rs", work / "fixture"
    fixture.write_text(FIXTURE.replace("@RULES@", str(ROOT / "src/xhci_ring.rs")).replace("@CONFIRM@", confirm))
    subprocess.run(["rustc", "--edition=2024", "--test", fixture, "-o", binary], check=True)
    result = subprocess.run([binary, "--skip", "rules::"], capture_output=True, text=True, timeout=10)
    assert "running 3 tests" in result.stdout, result.stdout
    return result


def main():
    source = (ROOT / "src/xhci.rs").read_text()
    start = source.index("    fn confirm_command(")
    confirm = source[start:source.index("\n    }\n", start) + 6]
    call = "!rules::completion_names_slot(kind, expected_slot, code, slot)"
    assert confirm.count(call) == 1
    with tempfile.TemporaryDirectory(prefix="xhci-command-") as work:
        result = run(confirm, Path(work))
        assert result.returncode == 0, result.stdout
        for name, mutant, red in [
            ("identity unchecked", "false", "success_must_name"),
            ("refusals unchecked", "code == 1 && slot != expected_slot", "other_refusals"),
            ("identity before every code", "slot != expected_slot", "slot_not_enabled"),
        ]:
            result = run(confirm.replace(call, mutant), Path(work))
            assert result.returncode != 0 and f"test {red}" in result.stdout, f"{name} survived"
            assert any(line.startswith(f"test {red}") and line.endswith("FAILED") for line in result.stdout.splitlines()), name
    print("xHCI command completion OK: 3 tests, 3 mutants red")


if __name__ == "__main__":
    main()
