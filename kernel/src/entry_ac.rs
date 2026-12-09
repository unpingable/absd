//! Run-time side of the entry rule "ring 3 cannot suspend SMAP for a kernel
//! entry" (docs/KERNEL-MAP.md), in a kernel built with `entry-ac-check`
//! (implied by `test-init` and `smp-user-test`): at each entry from ring 3
//! by `int 0x80`, SYSCALL, timer interrupt, page fault (first call of that
//! entry, before any branch leaves it) or any fatal exception, on the
//! bootstrap processor and on an application processor, the kernel's own
//! RFLAGS.AC must be clear, and entries whose interrupted RFLAGS had AC set
//! are counted, by processor class and, in a `low-region` kernel, again for
//! entries taken while a low-base (split) root was the current process's.
//! The fixtures that hold AC set: `hello_a` and `fault` (test-init suite),
//! `smp_user` (every process, both CPUs), `low_region` and its child.
//! `scripts/test-entry-ac.py` is the source check over every gate.

use core::sync::atomic::{AtomicU64, Ordering};

const AC: u64 = 1 << 18;
const PATHS: usize = 5;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Path {
    Int80,
    Timer,
    Exception,
    /// The page-fault entry, before the lock, a pending stop or a resume.
    PageFault,
    /// The SYSCALL instruction; IA32_FMASK clears AC.
    Syscall,
}

#[derive(Clone, Copy)]
enum Class {
    Bootstrap,
    Application,
    /// Bootstrap processor, current process on a low-base root.
    LowRoot,
}

static SEEN: [[AtomicU64; PATHS]; 3] = [const { [const { AtomicU64::new(0) }; PATHS] }; 3];

/// `user_flags` is the RFLAGS the entry interrupted. `locked` says the
/// caller holds the kernel lock, so the current process may be read.
pub fn observe(path: Path, user_flags: u64, locked: bool) {
    let flags: u64;
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
    assert!(
        flags & AC == 0,
        "ENTRY AC SET path={} cpu={} user-flags={user_flags:#x}",
        path as usize,
        crate::cpu::id()
    );
    if user_flags & AC == 0 {
        return;
    }
    let class = if crate::cpu::id() == 0 {
        Class::Bootstrap
    } else {
        Class::Application
    };
    SEEN[class as usize][path as usize].fetch_add(1, Ordering::Relaxed);
    if cfg!(feature = "low-region") && locked && crate::cpu::id() == 0 {
        let low = unsafe {
            crate::vm::low_base(&crate::sched::table().entries[crate::cpu::current()].address_space)
        };
        if low {
            SEEN[Class::LowRoot as usize][path as usize].fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Application-processor timer interrupts that found ring 3 without AC,
/// and where the first one was: a fixture process before its first
/// statement has set AC (user/src/bin/smp_user.rs, `main`).
static AP_TIMER_WITHOUT_AC: AtomicU64 = AtomicU64::new(0);
static AP_TIMER_WITHOUT_AC_RIP: AtomicU64 = AtomicU64::new(0);

/// `observe` for an application processor's timer entry from ring 3, which
/// also accounts for the entries that arrived without AC.
pub fn observe_ap_timer(user_rip: u64, user_flags: u64) {
    observe(Path::Timer, user_flags, false);
    if user_flags & AC == 0 && AP_TIMER_WITHOUT_AC.fetch_add(1, Ordering::Relaxed) == 0 {
        AP_TIMER_WITHOUT_AC_RIP.store(user_rip, Ordering::Relaxed);
    }
}

fn seen(class: Class, path: Path) -> u64 {
    SEEN[class as usize][path as usize].load(Ordering::Relaxed)
}

fn line(label: &str, class: Class) {
    crate::serial::write("ENTRY AC CHECK OK ");
    crate::serial::write(label);
    for (name, path) in [
        (" syscall=", Path::Int80),
        (" timer=", Path::Timer),
        (" exception=", Path::Exception),
        (" page-fault=", Path::PageFault),
    ] {
        crate::serial::write(name);
        crate::serial::decimal(seen(class, path));
    }
    if cfg!(feature = "linux-l1") {
        crate::serial::write(" fast-syscall=");
        crate::serial::decimal(seen(class, Path::Syscall));
    }
    crate::serial::write(" kernel-ac=clear\n");
}

/// The test-init suite: `hello_a` and `fault` ran on the bootstrap processor.
#[cfg(feature = "test-init")]
pub fn report() {
    let class = Class::Bootstrap;
    assert!(
        [Path::Int80, Path::Timer, Path::Exception, Path::PageFault]
            .iter()
            .all(|path| seen(class, *path) != 0),
        "ENTRY AC UNEXERCISED on the bootstrap processor"
    );
    line("user-ac-entries", class);
}

/// The SMP user fixture: every fixture process holds AC, on both CPUs.
/// The timer path is required only when application processors take timer
/// interrupts.
pub fn report_smp(ap_timer: bool) {
    let class = Class::Application;
    assert!(
        [Path::Int80, Path::Exception, Path::PageFault]
            .iter()
            .all(|path| seen(class, *path) != 0)
            && (!ap_timer || seen(class, Path::Timer) != 0),
        "ENTRY AC UNEXERCISED on an application processor"
    );
    line("user-ac-entries", Class::Bootstrap);
    line("ap-user-ac-entries", class);
    let without = AP_TIMER_WITHOUT_AC.load(Ordering::Relaxed);
    if without != 0 {
        use core::fmt::Write as _;
        let _ = writeln!(
            crate::serial::Serial,
            "ENTRY AC NOTE ap-timer-entries-without-user-ac={without} first-rip={:#x}",
            AP_TIMER_WITHOUT_AC_RIP.load(Ordering::Relaxed)
        );
    }
}

/// A low-base address space is going away: what has entered the kernel
/// with AC set while such a root was current, through the split-root thunks.
#[cfg(feature = "low-region")]
pub fn report_low_root() {
    line("low-root-user-ac-entries", Class::LowRoot);
}
