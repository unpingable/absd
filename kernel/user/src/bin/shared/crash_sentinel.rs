//! #231 crash-record sentinels, shared by the portability (BSP, ARM64) and
//! smp_user (AP) binaries. A role loads a distinct value into every
//! general-purpose register (and sets DF on x86), then faults; the parent
//! checks each word of its crash record. Kept under bin/ so init's source
//! binding (build.rs) does not cover it.
#![allow(dead_code)]
use absd_abi::syscall::{CrashRegs, Outcome};

/// Roles: an undefined instruction, a write to an unmapped page, and (x86
/// only) a non-canonical access through the generic #GP stub.
pub const UNDEFINED: u64 = 20;
pub const PAGE: u64 = 21;
pub const GENERAL: u64 = 22;
#[cfg(target_arch = "x86_64")]
pub const ROLES: &[u64] = &[UNDEFINED, PAGE, GENERAL];
#[cfg(target_arch = "aarch64")]
pub const ROLES: &[u64] = &[UNDEFINED, PAGE];

const BASE: u64 = 0x5e00_0000_0000_0000;
/// The page-fault target, as fault_qualification role 16 uses.
const UNMAPPED: u64 = 0x10_0000;
const NON_CANONICAL: u64 = 0x8000_0000_0000_0000;

/// Runs the role's fault; never returns.
pub fn run(role: u64) -> ! {
    match role {
        UNDEFINED => undefined(),
        PAGE => page(),
        #[cfg(target_arch = "x86_64")]
        GENERAL => general(),
        _ => panic!("crash sentinel role"),
    }
}

/// The value the role leaves in register `index` (crash-record order), or
/// `None` where the kernel or CPU decides it (PC, selectors, flags, status).
#[cfg(target_arch = "x86_64")]
pub fn expected(role: u64, index: usize) -> Option<u64> {
    match index {
        // rbx (frame word 5) holds the address the faulting access uses.
        5 if role == PAGE => Some(UNMAPPED),
        5 if role == GENERAL => Some(NON_CANONICAL),
        0..=14 => Some(BASE | index as u64),
        18 => Some(BASE | 18),
        _ => None,
    }
}
#[cfg(target_arch = "aarch64")]
pub fn expected(role: u64, index: usize) -> Option<u64> {
    match index {
        1 if role == PAGE => Some(UNMAPPED),
        0..=30 => Some(BASE | index as u64),
        31 => Some(BASE | 0x1f0),
        _ => None,
    }
}

/// Checks a crash record's registers against the role's sentinels; `pc` is
/// the record's faulting PC. Returns a description of the first mismatch.
pub fn check(role: u64, outcome: Outcome, pc: u64, regs: &CrashRegs) -> Result<(), &'static str> {
    if !matches!(outcome, Outcome::Faulted { .. }) {
        return Err("sentinel did not fault");
    }
    #[cfg(target_arch = "x86_64")]
    let (arch, pc_index) = (absd_abi::syscall::CRASH_ARCH_X86_64, 15);
    #[cfg(target_arch = "aarch64")]
    let (arch, pc_index) = (absd_abi::syscall::CRASH_ARCH_AARCH64, 32);
    if regs.arch() != arch {
        return Err("crash record architecture");
    }
    let words = regs.registers();
    for (index, &word) in words.iter().enumerate() {
        if let Some(value) = expected(role, index)
            && word != value
        {
            return Err("crash register is not the sentinel");
        }
    }
    if words[pc_index] != pc || pc == 0 {
        return Err("crash register PC is not the record's PC");
    }
    #[cfg(target_arch = "x86_64")]
    {
        let (cs, rflags, ss) = (words[16], words[17], words[19]);
        if cs & 3 != 3 || ss & 3 != 3 {
            return Err("crash selectors are not user");
        }
        if rflags & 0x400 == 0 || rflags & 0x200 == 0 {
            return Err("crash RFLAGS lost DF or IF");
        }
    }
    #[cfg(target_arch = "aarch64")]
    if words[33] & 0xf != 0 {
        return Err("crash SPSR is not EL0");
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn undefined() -> ! {
    unsafe {
        core::arch::asm!(
            "std",
            "movabs rax, 0x5e0000000000000e",
            "movabs rcx, 0x5e0000000000000d",
            "movabs rdx, 0x5e0000000000000c",
            "movabs rsi, 0x5e0000000000000b",
            "movabs rdi, 0x5e0000000000000a",
            "movabs r8, 0x5e00000000000009",
            "movabs r9, 0x5e00000000000008",
            "movabs r10, 0x5e00000000000007",
            "movabs r11, 0x5e00000000000006",
            "movabs rbx, 0x5e00000000000005",
            "movabs rbp, 0x5e00000000000004",
            "movabs r12, 0x5e00000000000003",
            "movabs r13, 0x5e00000000000002",
            "movabs r14, 0x5e00000000000001",
            "movabs r15, 0x5e00000000000000",
            "movabs rsp, 0x5e00000000000012",
            "ud2",
            options(noreturn)
        )
    }
}
#[cfg(target_arch = "x86_64")]
fn page() -> ! {
    unsafe {
        core::arch::asm!(
            "std",
            "movabs rax, 0x5e0000000000000e",
            "movabs rcx, 0x5e0000000000000d",
            "movabs rdx, 0x5e0000000000000c",
            "movabs rsi, 0x5e0000000000000b",
            "movabs rdi, 0x5e0000000000000a",
            "movabs r8, 0x5e00000000000009",
            "movabs r9, 0x5e00000000000008",
            "movabs r10, 0x5e00000000000007",
            "movabs r11, 0x5e00000000000006",
            "mov rbx, 0x100000",
            "movabs rbp, 0x5e00000000000004",
            "movabs r12, 0x5e00000000000003",
            "movabs r13, 0x5e00000000000002",
            "movabs r14, 0x5e00000000000001",
            "movabs r15, 0x5e00000000000000",
            "movabs rsp, 0x5e00000000000012",
            "mov qword ptr [rbx], rax",
            options(noreturn)
        )
    }
}
#[cfg(target_arch = "x86_64")]
fn general() -> ! {
    unsafe {
        core::arch::asm!(
            "std",
            "movabs rax, 0x5e0000000000000e",
            "movabs rcx, 0x5e0000000000000d",
            "movabs rdx, 0x5e0000000000000c",
            "movabs rsi, 0x5e0000000000000b",
            "movabs rdi, 0x5e0000000000000a",
            "movabs r8, 0x5e00000000000009",
            "movabs r9, 0x5e00000000000008",
            "movabs r10, 0x5e00000000000007",
            "movabs r11, 0x5e00000000000006",
            "movabs rbx, 0x8000000000000000",
            "movabs rbp, 0x5e00000000000004",
            "movabs r12, 0x5e00000000000003",
            "movabs r13, 0x5e00000000000002",
            "movabs r14, 0x5e00000000000001",
            "movabs r15, 0x5e00000000000000",
            "movabs rsp, 0x5e00000000000012",
            "mov qword ptr [rbx], rax",
            options(noreturn)
        )
    }
}

/// x0..x30 = BASE | n (x1 = the unmapped address for PAGE), sp = BASE | 0x1f0.
#[cfg(target_arch = "aarch64")]
macro_rules! arm_sentinel {
    ($x1:literal, $fault:literal) => {
        unsafe {
            core::arch::asm!(
                "movz x0, #0x5e00, lsl #48",
                "add x2, x0, #2",
                "add x3, x0, #3",
                "add x4, x0, #4",
                "add x5, x0, #5",
                "add x6, x0, #6",
                "add x7, x0, #7",
                "add x8, x0, #8",
                "add x9, x0, #9",
                "add x10, x0, #10",
                "add x11, x0, #11",
                "add x12, x0, #12",
                "add x13, x0, #13",
                "add x14, x0, #14",
                "add x15, x0, #15",
                "add x16, x0, #16",
                "add x17, x0, #17",
                "add x18, x0, #18",
                "add x19, x0, #19",
                "add x20, x0, #20",
                "add x21, x0, #21",
                "add x22, x0, #22",
                "add x23, x0, #23",
                "add x24, x0, #24",
                "add x25, x0, #25",
                "add x26, x0, #26",
                "add x27, x0, #27",
                "add x28, x0, #28",
                "add x29, x0, #29",
                "add x30, x0, #30",
                "add x1, x0, #0x1f0",
                "mov sp, x1",
                $x1,
                $fault,
                options(noreturn)
            )
        }
    };
}
#[cfg(target_arch = "aarch64")]
fn undefined() -> ! {
    arm_sentinel!("add x1, x0, #1", "udf #0")
}
#[cfg(target_arch = "aarch64")]
fn page() -> ! {
    arm_sentinel!("mov x1, #0x100000", "str x0, [x1]")
}
