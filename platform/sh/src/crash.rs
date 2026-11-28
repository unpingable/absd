//! The `lastcrash` builtin (#231): the most recent crash record of a child this
//! shell started with crash records on (kernel `SPAWN_CRASH_RECORD`). The
//! registers are shown only when asked for: a faulting command still prints
//! just its one fault line.

use super::fault::{self, Arch, Fault};

/// A faulted child's registers as the platform collected them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrashRecord {
    pub pid: u64,
    pub arch: Arch,
    pub fault: Fault,
    /// (name, value) in the kernel's crash-record order.
    pub registers: Vec<(&'static str, u64)>,
}

/// The report: the fault line, then the registers four to a line, with the
/// program counter and stack pointer first.
pub fn report(record: &CrashRecord) -> String {
    let mut text = format!(
        "pid {}: {}\n",
        record.pid,
        fault::describe(record.arch, &record.fault)
    );
    let first: &[&str] = match record.arch {
        Arch::X86_64 => &["rip", "rsp"],
        Arch::Aarch64 => &["pc", "sp"],
    };
    let ordered = first
        .iter()
        .filter_map(|name| record.registers.iter().find(|(n, _)| n == name))
        .chain(record.registers.iter().filter(|(n, _)| !first.contains(n)));
    for (index, (name, value)) in ordered.enumerate() {
        text.push_str(&format!("{name:>6} {value:#018x}"));
        text.push(if index % 4 == 3 { '\n' } else { ' ' });
    }
    if !text.ends_with('\n') {
        text.pop();
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_leads_with_the_fault_then_pc_and_sp() {
        let names = ["r15", "rbx", "rip", "rsp", "rax"];
        let record = CrashRecord {
            pid: 42,
            arch: Arch::X86_64,
            fault: Fault { vector: 6, address: Some(0x40_1000), error: Some(0), pc: Some(0x40_1000) },
            registers: names.iter().enumerate().map(|(i, &n)| (n, 0x5e00 + i as u64)).collect(),
        };
        let text = report(&record);
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap(), "pid 42: invalid opcode at pc 0x401000, vector 6");
        assert_eq!(
            lines.next().unwrap(),
            "   rip 0x0000000000005e02    rsp 0x0000000000005e03    r15 0x0000000000005e00    rbx 0x0000000000005e01"
        );
        assert_eq!(lines.next().unwrap(), "   rax 0x0000000000005e04");
        assert_eq!(lines.next(), None);
        assert!(text.ends_with('\n'));
    }
}
