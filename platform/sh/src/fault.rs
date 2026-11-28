//! The line absd-sh prints for a child that faulted: what the kernel's
//! outcome record says, in words, with the address and the raw numbers.
//! x86-64 records an exception vector, its error code, and CR2 for a page
//! fault or the instruction's address otherwise; AArch64 records the
//! exception class, ESR_EL1, and FAR_EL1 for an abort or the instruction's
//! address otherwise (kernel `abi/src/syscall.rs` `Outcome::Faulted`).

/// How a child faulted. `address` and `error` are `None` when only the
/// vector reached the shell (a child started through init's broker).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fault {
    pub vector: u64,
    pub address: Option<u64>,
    pub error: Option<u64>,
    /// The faulting instruction's address (kernel `wait_outcome_pc`, #231);
    /// `None` from an older kernel or a brokered child. Printed for a page
    /// fault or abort, where `address` is the data, not the instruction.
    pub pc: Option<u64>,
}

/// Whose exception numbering a fault uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub const NATIVE: Arch = if cfg!(target_arch = "aarch64") {
        Arch::Aarch64
    } else {
        Arch::X86_64
    };
}

/// x86 traps: the recorded address is the instruction after the one that
/// trapped (RIP has moved on), not the faulting one.
const X86_TRAP: [u64; 3] = [1, 3, 4];

/// x86 vectors that push an error code.
const X86_ERROR_CODE: [u64; 10] = [8, 10, 11, 12, 13, 14, 17, 21, 29, 30];

fn x86_name(vector: u64) -> &'static str {
    match vector {
        0 => "divide error",
        1 => "debug exception",
        3 => "breakpoint",
        4 => "overflow",
        5 => "bound range exceeded",
        6 => "invalid opcode",
        7 => "device not available",
        8 => "double fault",
        10 => "invalid TSS",
        11 => "segment not present",
        12 => "stack-segment fault",
        13 => "general protection fault",
        14 => "page fault",
        16 => "x87 floating-point exception",
        17 => "alignment check",
        18 => "machine check",
        19 => "SIMD floating-point exception",
        20 => "virtualization exception",
        21 => "control protection exception",
        _ => "exception",
    }
}

fn arm_name(class: u64) -> &'static str {
    match class {
        0x00 => "undefined instruction",
        0x20 => "instruction abort",
        0x22 => "PC alignment fault",
        0x24 => "data abort",
        0x26 => "SP alignment fault",
        0x2c => "floating-point exception",
        0x3c => "breakpoint",
        _ => "exception",
    }
}

/// The access a page fault (x86 error code) or abort (AArch64 ESR) made.
fn access(arch: Arch, vector: u64, error: u64) -> &'static str {
    match arch {
        Arch::X86_64 if error & 0x10 != 0 => "executing",
        Arch::X86_64 if error & 0x2 != 0 => "writing",
        Arch::X86_64 => "reading",
        Arch::Aarch64 if vector == 0x20 => "executing",
        Arch::Aarch64 if error & (1 << 6) != 0 => "writing",
        Arch::Aarch64 => "reading",
    }
}

/// Whether the page was missing or the access was not allowed.
fn cause(arch: Arch, error: u64) -> &'static str {
    match arch {
        Arch::X86_64 if error & 0x8 != 0 => "reserved bit set",
        Arch::X86_64 if error & 0x1 == 0 => "not mapped",
        Arch::X86_64 => "not permitted",
        Arch::Aarch64 => match error & 0x3f {
            4..=7 => "not mapped",
            12..=15 => "not permitted",
            0x21 => "misaligned",
            _ => "abort",
        },
    }
}

/// The description after `fault: `, for example `page fault writing
/// 0x10000000010 (not mapped, error 0x6), vector 14` or `invalid opcode at pc
/// 0x401234, vector 6`.
pub fn describe(arch: Arch, fault: &Fault) -> String {
    let vector = fault.vector;
    let (name, memory, number) = match arch {
        Arch::X86_64 => (x86_name(vector), vector == 14, format!("vector {vector}")),
        Arch::Aarch64 => (
            arm_name(vector),
            matches!(vector, 0x20 | 0x24),
            format!("class {vector:#x}"),
        ),
    };
    let (Some(address), Some(error)) = (fault.address, fault.error) else {
        return format!("{name}, {number}");
    };
    if memory {
        let access = access(arch, vector, error);
        let cause = cause(arch, error);
        let at = fault.pc.map_or(String::new(), |pc| format!(" at pc {pc:#x}"));
        return match arch {
            Arch::X86_64 => {
                format!("{name} {access} {address:#x} ({cause}, error {error:#x}){at}, {number}")
            }
            Arch::Aarch64 => {
                format!("{name} {access} {address:#x} ({cause}, ESR {error:#x}){at}, {number}")
            }
        };
    }
    match arch {
        Arch::X86_64 if X86_ERROR_CODE.contains(&vector) => {
            format!("{name} at pc {address:#x} (error {error:#x}), {number}")
        }
        Arch::X86_64 if X86_TRAP.contains(&vector) => {
            format!("{name}, next pc {address:#x}, {number}")
        }
        Arch::X86_64 => format!("{name} at pc {address:#x}, {number}"),
        Arch::Aarch64 => format!("{name} at pc {address:#x} (ESR {error:#x}), {number}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(vector: u64, address: u64, error: u64) -> Fault {
        Fault {
            vector,
            address: Some(address),
            error: Some(error),
            pc: None,
        }
    }

    #[test]
    fn x86_page_faults_name_access_cause_and_address() {
        let x = Arch::X86_64;
        // User write to an unmapped page (error U|W).
        assert_eq!(
            describe(x, &full(14, 0x100_0000_0010, 0x6)),
            "page fault writing 0x10000000010 (not mapped, error 0x6), vector 14"
        );
        // User read of a present page it may not read (U|P).
        assert_eq!(
            describe(x, &full(14, 0x1000, 0x5)),
            "page fault reading 0x1000 (not permitted, error 0x5), vector 14"
        );
        // Instruction fetch from a no-execute page (U|P|I).
        assert_eq!(
            describe(x, &full(14, 0x8000_0000, 0x15)),
            "page fault executing 0x80000000 (not permitted, error 0x15), vector 14"
        );
        // The stack guard page: the c-kit `stack overflow` case.
        assert_eq!(
            describe(x, &full(14, 0x8007ffff40, 0x6)),
            "page fault writing 0x8007ffff40 (not mapped, error 0x6), vector 14"
        );
        assert_eq!(
            describe(x, &full(14, 0x2000, 0xd)),
            "page fault reading 0x2000 (reserved bit set, error 0xd), vector 14"
        );
    }

    #[test]
    fn x86_other_faults_give_the_instruction_address() {
        let x = Arch::X86_64;
        assert_eq!(
            describe(x, &full(6, 0x401234, 0)),
            "invalid opcode at pc 0x401234, vector 6"
        );
        assert_eq!(
            describe(x, &full(0, 0x401000, 0)),
            "divide error at pc 0x401000, vector 0"
        );
        assert_eq!(
            describe(x, &full(13, 0x401010, 0)),
            "general protection fault at pc 0x401010 (error 0x0), vector 13"
        );
        assert_eq!(
            describe(x, &full(19, 0x401020, 0)),
            "SIMD floating-point exception at pc 0x401020, vector 19"
        );
        assert_eq!(
            describe(x, &full(3, 0x401030, 0)),
            "breakpoint, next pc 0x401030, vector 3"
        );
        assert_eq!(
            describe(x, &full(31, 0x401040, 0)),
            "exception at pc 0x401040, vector 31"
        );
    }

    #[test]
    fn a_vector_alone_is_named_without_an_address() {
        let only = |vector| Fault {
            vector,
            address: None,
            error: None,
            pc: None,
        };
        assert_eq!(describe(Arch::X86_64, &only(14)), "page fault, vector 14");
        assert_eq!(describe(Arch::X86_64, &only(6)), "invalid opcode, vector 6");
        assert_eq!(
            describe(Arch::Aarch64, &only(0x24)),
            "data abort, class 0x24"
        );
        // Half a detail is no detail.
        assert_eq!(
            describe(
                Arch::X86_64,
                &Fault {
                    vector: 14,
                    address: Some(1),
                    error: None,
                    pc: Some(0x40_1000),
                }
            ),
            "page fault, vector 14"
        );
    }

    #[test]
    fn aarch64_uses_exception_classes_and_the_syndrome() {
        let a = Arch::Aarch64;
        // Data abort from EL0, translation fault level 2, write (WnR).
        let esr = (0x24 << 26) | (1 << 25) | (1 << 6) | 0x6;
        assert_eq!(
            describe(a, &full(0x24, 0x10, esr)),
            format!("data abort writing 0x10 (not mapped, ESR {esr:#x}), class 0x24")
        );
        // Permission fault on a read.
        let esr = (0x24 << 26) | 0xf;
        assert_eq!(
            describe(a, &full(0x24, 0x10, esr)),
            format!("data abort reading 0x10 (not permitted, ESR {esr:#x}), class 0x24")
        );
        let esr = (0x20 << 26) | 0x7;
        assert_eq!(
            describe(a, &full(0x20, 0x40_0000, esr)),
            format!("instruction abort executing 0x400000 (not mapped, ESR {esr:#x}), class 0x20")
        );
        assert_eq!(
            describe(a, &full(0, 0x40_1000, 0x200_0000)),
            "undefined instruction at pc 0x401000 (ESR 0x2000000), class 0x0"
        );
        assert_eq!(
            describe(a, &full(0x3c, 0x40_1004, 0xf200_0000)),
            "breakpoint at pc 0x401004 (ESR 0xf2000000), class 0x3c"
        );
    }

    #[test]
    fn a_memory_fault_names_the_instruction_that_made_the_access() {
        let with_pc = |vector, address, error, pc| Fault {
            pc: Some(pc),
            ..full(vector, address, error)
        };
        assert_eq!(
            describe(Arch::X86_64, &with_pc(14, 0x100_0000_0010, 0x6, 0x80_0040_1a2b)),
            "page fault writing 0x10000000010 (not mapped, error 0x6) at pc 0x8000401a2b, vector 14"
        );
        let esr = (0x24 << 26) | (1 << 6) | 0x6;
        assert_eq!(
            describe(Arch::Aarch64, &with_pc(0x24, 0x10, esr, 0x40_1000)),
            format!("data abort writing 0x10 (not mapped, ESR {esr:#x}) at pc 0x401000, class 0x24")
        );
        // Elsewhere the address already is the instruction: the PC adds nothing.
        assert_eq!(
            describe(Arch::X86_64, &with_pc(6, 0x40_1234, 0, 0x40_1234)),
            "invalid opcode at pc 0x401234, vector 6"
        );
        // No address, no detail: a PC alone is not printed.
        assert_eq!(
            describe(Arch::X86_64, &Fault { vector: 14, address: None, error: None, pc: Some(1) }),
            "page fault, vector 14"
        );
    }

    #[test]
    fn native_arch_follows_the_target() {
        assert_eq!(Arch::NATIVE == Arch::Aarch64, cfg!(target_arch = "aarch64"));
    }
}
