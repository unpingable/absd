#!/usr/bin/env python3
"""Exercise the production AHCI command outcome through the block ABI."""

from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def definition(path, pattern):
    source = (ROOT / path).read_text()
    matches = list(re.finditer(pattern, source, re.MULTILINE))
    assert len(matches) == 1, (path, pattern)
    start = matches[0].start()
    braces = 0
    for i in range(source.index("{", start), len(source)):
        braces += (source[i] == "{") - (source[i] == "}")
        if braces == 0:
            return source[start:i + 1]
    raise ValueError(f"unclosed definition in {path}")


def main():
    template = (ROOT / "scripts/fixtures/ahci-write-outcome.rs").read_text()
    port = (ROOT / "src/ahci.rs").read_text() + (ROOT / "src/ahci_block.rs").read_text()
    constants = re.findall(
        r"^(?:pub\(crate\) )?const (?:PX_\w+|CMD_\w+|SCTL|TSC_PER_TICK_BACKSTOP|STOP_TICKS):.*;$",
        port, re.M,
    )
    template = template.replace("// PORT_CONSTANTS", "\n".join(constants))
    fence = (ROOT / "src/storage_fence.rs").read_text()
    template = template.replace("// RESET_RULES", fence[fence.index("pub fn reset_ready("):
                                                      fence.index("/// The operator")])
    definitions = {
        "RESET_PORT": ("src/ahci_block.rs", r"^fn reset_port\("),
        "AHCI_ERROR": ("src/ahci_block.rs", r"^pub enum AhciError \{"),
        "BLOCK_ERROR": ("src/block.rs", r"^pub enum BlockError \{"),
        "EXECUTE": ("src/ahci_block.rs", r"^    fn execute\("),
        "RETIRE_PORT": ("src/ahci_block.rs", r"^    fn retire_port\("),
        "WRITES_COMPLETE": ("src/ahci_block.rs", r"^pub fn writes_complete\("),
        "FINISH_HALT": ("src/main.rs", r"^fn finish_halt\("),
        "AHCI_MAPPING": ("src/block.rs", r"^fn ahci_error\("),
        "SYSCALL_MAPPING": ("src/syscalls.rs", r"^fn block_error\("),
        "USER_ERROR": ("user/src/lib.rs", r"^pub enum Error \{"),
        "USER_MAPPING": ("user/src/lib.rs", r"^impl Error \{"),
    }
    template = template.replace("// EXIT_PLAN", "\n".join(
        definition("src/serial_tx.rs", pattern) for pattern in (
            r"^pub struct ExitPlan \{", r"^pub fn stopped_exit_code\(", r"^pub fn exit_plan\(")))
    for token, (path, pattern) in definitions.items():
        template = template.replace("// " + token, definition(path, pattern))
    constants = re.findall(r"^pub const ERROR_.*;$", (ROOT / "abi/src/syscall.rs").read_text(), re.M)
    template = template.replace("// ABI_ERRORS", "\n".join(constants))
    rules = "src/ahci_command.rs"
    constants = re.findall(
        r"^(?:pub )?const (?:ATA_\w+|IS_PCS|IS_PRCS|SERR_DIAG_[NX]|TFD_BSY|SECTOR_BYTES|MAX_SECTORS|LBA48_LIMIT):.*;$",
        (ROOT / rules).read_text(),
        re.M,
    )
    template = template.replace("// AHCI_CONSTANTS", "\n".join(constants))
    for token, pattern in {
        "LINK_CHANGED": r"^pub fn link_changed\(",
        "OP_ENUM": r"^pub enum Op \{",
        "OP_IMPL": r"^impl Op \{",
        "COMPLETION": r"^pub enum Completion \{",
    }.items():
        template = template.replace("// " + token, definition(rules, pattern))
    with tempfile.TemporaryDirectory(prefix="ahci-write-outcome-") as work:
        source = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        source.write_text(template)
        subprocess.run(
            ["rustc", "--edition=2024", "--test", source, "-o", binary],
            check=True,
        )
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
