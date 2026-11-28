//! #231 crash records (kernel docs/PROCESS-STARTUP.md "Crash records"). A
//! child spawned with `SPAWN_CRASH_RECORD` that faults gives its original
//! parent its general-purpose registers through `wait_crash_record`. Capture
//! is an explicit per-process policy (`process::crash_record_children`); this
//! module never prints or logs a register. Self-contained: the runtime wait
//! fixture (scripts/test-process-wait.py) includes it verbatim.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Kernel `SPAWN_CRASH_RECORD` (abi/src/syscall.rs); paired by
/// scripts/check-wait-outcome-pc-contract.py.
pub const SPAWN_CRASH_RECORD: u64 = 1 << 38;
/// `spawn_construct(0, 0, PROBE)` answers `V1` on a kernel that takes the
/// flag; anything else (an older kernel refuses or misreads the nonzero
/// third argument) means it does not, and the flag is never sent.
pub const PROBE: u64 = 0x4352_5348;
pub const V1: i64 = 0x4352_5348_0001;
/// Kernel `SPAWN_CRASH_RECORD_INHERIT`: the kernel gives the child the flag
/// iff this process's own flag is still set when the child is published
/// (adoption by init clears it under the same lock). Never sent together
/// with `SPAWN_CRASH_RECORD`; the kernel refuses both at once.
pub const SPAWN_CRASH_RECORD_INHERIT: u64 = 1 << 39;
/// `spawn_construct(0, 0, INHERIT_PROBE)` answers `INHERIT_V1` on a kernel
/// that takes `SPAWN_CRASH_RECORD_INHERIT`; on any other answer INHERIT
/// spawns without it (nothing was requested at this level: not a refusal).
pub const INHERIT_PROBE: u64 = 0x4352_5349;
pub const INHERIT_V1: i64 = 0x4352_5349_0001;
/// Kernel `SYS_WAIT_CRASH_RECORD` and `CRASH_RECORD_BYTES`: the 40-byte
/// `wait_outcome_pc` record, a header word, then 34 register words.
pub const SYS_WAIT_CRASH_RECORD: u64 = 0x7fab;
pub const RECORD_BYTES: usize = 320;
pub const WORDS: usize = RECORD_BYTES / 8;
pub const MAX_REGISTERS: usize = 34;
pub const ARCH_X86_64: u64 = 1;
pub const ARCH_AARCH64: u64 = 2;
const VERSION: u64 = 1;
const OUTCOME_FAULTED: u64 = 2;
const HEADER: usize = 5;

/// Register names in crash-record order: x86-64 is the kernel's saved user
/// context (15 GPRs in its push order, then the iret frame); AArch64 is
/// x0..x30, SP_EL0, ELR_EL1, SPSR_EL1.
pub const X86_64_NAMES: [&str; 20] = [
    "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rdi", "rsi", "rdx",
    "rcx", "rax", "rip", "cs", "rflags", "rsp", "ss",
];
pub const AARCH64_NAMES: [&str; 34] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
    "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
    "x27", "x28", "x29", "x30", "sp", "pc", "pstate",
];

pub fn names(arch: u64) -> &'static [&'static str] {
    match arch {
        ARCH_X86_64 => &X86_64_NAMES,
        ARCH_AARCH64 => &AARCH64_NAMES,
        _ => &[],
    }
}

/// A faulted child's crash record: its outcome words, PC and registers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrashRecord {
    pub pid: u64,
    pub vector: u64,
    pub address: u64,
    pub error: u64,
    pub pc: u64,
    pub arch: u64,
    registers: [u64; MAX_REGISTERS],
    count: usize,
}

impl CrashRecord {
    /// The registers, in crash-record order (see [`names`]).
    pub fn registers(&self) -> &[u64] {
        &self.registers[..self.count]
    }

    /// The record `wait_crash_record` wrote for child `pid`, if it carries
    /// registers: a fault with a canonical header (known architecture,
    /// version 1, that architecture's count) and zeros past the count.
    pub fn decode(pid: u64, words: &[u64; WORDS]) -> Option<Self> {
        let header = words[HEADER];
        let count = ((header >> 16) & 0xff) as usize;
        let arch = header & 0xff;
        if words[0] != OUTCOME_FAULTED
            || header >> 24 != 0
            || (header >> 8) & 0xff != VERSION
            || names(arch).len() != count
            || count == 0
            || words[HEADER + 1 + count..].iter().any(|&word| word != 0)
        {
            return None;
        }
        let mut registers = [0; MAX_REGISTERS];
        registers[..count].copy_from_slice(&words[HEADER + 1..HEADER + 1 + count]);
        Some(Self {
            pid,
            vector: words[1],
            address: words[2],
            error: words[3],
            pc: words[4],
            arch,
            registers,
            count,
        })
    }
}

/// Whether the kernel takes a flag: 0 not asked, 1 yes, 2 no. A kernel's
/// capabilities do not change while a process runs, so the answer is kept.
/// Yes is exactly `yes`; anything else is no.
pub struct Support {
    state: AtomicU8,
    yes: i64,
}

impl Support {
    /// Whether the kernel takes `SPAWN_CRASH_RECORD` (`PROBE` answers `V1`).
    pub const fn new() -> Self {
        Self::answering(V1)
    }
    /// A capability latch whose only yes is `yes`.
    pub const fn answering(yes: i64) -> Self {
        Self {
            state: AtomicU8::new(0),
            yes,
        }
    }
    /// Ask through `probe` unless already answered, then remember the answer.
    pub fn get(&self, probe: impl FnOnce() -> i64) -> bool {
        match self.state.load(Ordering::Relaxed) {
            1 => true,
            2 => false,
            _ => {
                let yes = probe() == self.yes;
                self.state.store(if yes { 1 } else { 2 }, Ordering::Relaxed);
                yes
            }
        }
    }
    /// True only once a probe has said yes; never probes.
    pub fn known(&self) -> bool {
        self.state.load(Ordering::Relaxed) == 1
    }
    pub fn reset(&self) {
        self.state.store(0, Ordering::Relaxed);
    }
}

impl Default for Support {
    fn default() -> Self {
        Self::new()
    }
}

/// The most recent crash record this process collected. Bounded to one: a
/// developer asks about the crash that just happened.
pub struct Last {
    busy: AtomicBool,
    record: UnsafeCell<Option<CrashRecord>>,
}

// Guarded by `busy`; ABSD runs the process single-threaded in any case.
unsafe impl Sync for Last {}

impl Last {
    pub const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            record: UnsafeCell::new(None),
        }
    }
    fn with<R>(&self, f: impl FnOnce(&mut Option<CrashRecord>) -> R) -> R {
        while self.busy.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        let result = f(unsafe { &mut *self.record.get() });
        self.busy.store(false, Ordering::Release);
        result
    }
    /// Keeps the record of child `pid` if it carries registers; a record
    /// without them leaves the previous one in place.
    pub fn keep(&self, pid: u64, words: &[u64; WORDS]) {
        if let Some(record) = CrashRecord::decode(pid, words) {
            self.with(|last| *last = Some(record));
        }
    }
    pub fn get(&self) -> Option<CrashRecord> {
        self.with(|last| *last)
    }
    pub fn clear(&self) {
        self.with(|last| *last = None);
    }
}

impl Default for Last {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) static SUPPORT: Support = Support::new();
/// Whether `std::process` children get `SPAWN_CRASH_RECORD` from now on.
pub(crate) static CHILDREN: AtomicBool = AtomicBool::new(false);
/// Whether the kernel takes `SPAWN_CRASH_RECORD_INHERIT`.
pub(crate) static INHERIT_SUPPORT: Support = Support::answering(INHERIT_V1);
/// A one-shot request: the next child alone is spawned with INHERIT.
pub(crate) static NEXT_INHERIT: AtomicBool = AtomicBool::new(false);
pub(crate) static LAST: Last = Last::new();

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u64, header: u64, count: usize) -> [u64; WORDS] {
        let mut words = [0u64; WORDS];
        words[..5].copy_from_slice(&[kind, 14, 0x10_0000, 6, 0x40_1234]);
        words[HEADER] = header;
        for (index, word) in words[HEADER + 1..HEADER + 1 + count].iter_mut().enumerate() {
            *word = 0x5e00 + index as u64;
        }
        words
    }

    #[test]
    fn a_fault_with_a_canonical_header_decodes_its_registers() {
        let x86 = CrashRecord::decode(9, &record(2, 1 | 1 << 8 | 20 << 16, 20)).unwrap();
        assert_eq!((x86.pid, x86.vector, x86.address, x86.error, x86.pc), (9, 14, 0x10_0000, 6, 0x40_1234));
        assert_eq!(x86.arch, ARCH_X86_64);
        assert_eq!(x86.registers().len(), 20);
        assert_eq!(x86.registers()[15], 0x5e00 + 15);
        assert_eq!(names(x86.arch)[15], "rip");
        let arm = CrashRecord::decode(9, &record(2, 2 | 1 << 8 | 34 << 16, 34)).unwrap();
        assert_eq!(arm.registers().len(), 34);
        assert_eq!(names(arm.arch)[32], "pc");
    }

    #[test]
    fn anything_else_carries_no_registers() {
        let x86 = 1 | 1 << 8 | 20 << 16;
        assert_eq!(CrashRecord::decode(1, &record(2, 0, 0)), None, "no capture");
        assert_eq!(CrashRecord::decode(1, &record(3, x86, 20)), None, "killed");
        assert_eq!(CrashRecord::decode(1, &record(1, x86, 20)), None, "exited");
        for bad in [1 | 2 << 8 | 20 << 16, 1 | 1 << 8 | 34 << 16, 3 | 1 << 8 | 20 << 16, x86 | 1 << 24] {
            assert_eq!(CrashRecord::decode(1, &record(2, bad, 20)), None, "{bad:#x}");
        }
        let mut long = record(2, x86, 20);
        long[HEADER + 21] = 1;
        assert_eq!(CrashRecord::decode(1, &long), None, "word past the count");
    }

    #[test]
    fn the_last_record_is_replaced_only_by_one_with_registers() {
        let last = Last::new();
        assert_eq!(last.get(), None);
        last.keep(4, &record(2, 1 | 1 << 8 | 20 << 16, 20));
        assert_eq!(last.get().unwrap().pid, 4);
        last.keep(5, &record(2, 0, 0));
        assert_eq!(last.get().unwrap().pid, 4);
        last.clear();
        assert_eq!(last.get(), None);
    }

    #[test]
    fn support_is_asked_once_and_only_v1_is_yes() {
        let support = Support::new();
        assert!(!support.known());
        assert!(!support.get(|| -22));
        assert!(!support.get(|| panic!("asked again")));
        support.reset();
        assert!(support.get(|| V1));
        assert!(support.known());
        for other in [-14, 0, SPAWN_CRASH_RECORD as i64, 0x4c41_424c_0001] {
            let support = Support::new();
            assert!(!support.get(|| other));
        }
    }

    #[test]
    fn inherit_support_is_yes_only_for_its_own_answer() {
        assert!(Support::answering(INHERIT_V1).get(|| INHERIT_V1));
        for other in [-22, -14, 0, V1, 0x4352_5349_0002] {
            assert!(!Support::answering(INHERIT_V1).get(|| other), "{other:#x}");
        }
        // The crash-record probe's yes is not the inherit probe's.
        assert!(!Support::new().get(|| INHERIT_V1));
        assert_eq!(SPAWN_CRASH_RECORD_INHERIT & SPAWN_CRASH_RECORD, 0);
    }
}
