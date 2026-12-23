//! CPU-owned execution storage. Installed private GDT geometry locates the
//! immutable logical identity; bootstrap alone derives it from hardware.
//! Ring-3 may reload GS, so identity does not depend on a GS/SWAPGS contract.

use absd_kernel::arch::{TSS_SELECTOR, TSS_SIZE, tss_descriptor};
use absd_kernel::process::{FpuState, SAVED_FRAME_WORDS};
use core::arch::asm;
use core::mem::offset_of;

pub const MAX_CPUS: usize = absd_kernel::run_queue::MAX_CPUS;
#[unsafe(no_mangle)]
pub static AP_CPU_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(2);
pub fn count() -> usize {
    AP_CPU_COUNT.load(core::sync::atomic::Ordering::Acquire) as usize
}
pub fn mask() -> u8 {
    absd_kernel::run_queue::online_mask(count())
}
static COUNT_CONFIGURED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
pub fn configure_count(count: usize) {
    assert!(
        crate::smp_user::enabled()
            && (cfg!(feature = "smp-scheduler-test") || crate::smp_operator::enabled())
            && raw_is_bootstrap_processor()
    );
    assert!((2..=MAX_CPUS).contains(&count));
    assert!(!COUNT_CONFIGURED.swap(true, core::sync::atomic::Ordering::AcqRel));
    AP_CPU_COUNT.store(count as u32, core::sync::atomic::Ordering::Release);
}
/// Logical CPU index to xAPIC ID (index 0 is the BSP). Identity unless an
/// operator boot published the MADT plan; every site that addresses or
/// recognises a processor by APIC ID goes through this table, and
/// `ap_operator_park` (src/ap_user.S) indexes it as bytes.
#[unsafe(no_mangle)]
pub static CPU_APIC_IDS: absd_kernel::smp_plan::ApicMap<MAX_CPUS> =
    absd_kernel::smp_plan::ApicMap::identity();
static APIC_IDS_PUBLISHED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// BSP only, once, before any AP is started: one ID per configured CPU.
pub fn publish_apic_ids(ids: &[u8]) {
    assert!(crate::smp_operator::enabled() && raw_is_bootstrap_processor());
    assert_eq!(ids.len(), count());
    assert!(!APIC_IDS_PUBLISHED.swap(true, core::sync::atomic::Ordering::AcqRel));
    assert!(CPU_APIC_IDS.publish(ids), "invalid APIC ID plan");
}
/// The xAPIC ID that addresses logical CPU `index`.
pub fn apic_id(index: u8) -> u8 {
    CPU_APIC_IDS.apic(index as usize)
}
/// The logical index of the executing processor from its hardware xAPIC
/// ID alone, or `None` when it is not one of the configured CPUs.
pub fn raw_index() -> Option<u8> {
    CPU_APIC_IDS.index((core::arch::x86_64::__cpuid(1).ebx >> 24) as u8, count())
}
pub const LOCAL_BYTES: usize = core::mem::size_of::<CpuLocal>();
pub const NO_TASK: usize = usize::MAX;
const ENTRY_STACK_BYTES: usize = 16 * 1024;
const REPORT_STACK_BYTES: usize = 8 * 1024;
const DOUBLE_FAULT_STACK_BYTES: usize = 16 * 1024;
const TRANSITION_STACK_BYTES: usize = 16 * 1024;
/// The handlers on these leave at once: a ring-3 arrival is copied to the
/// entry stack and a ring-0 arrival to the report stack.
const FAULT_IST_STACK_BYTES: usize = 8 * 1024;

/// The BSP's NMI and machine-check stacks. Only the BSP loads the IDT whose
/// gates name them; the AP-user IDT uses its common entry's nesting guard.
static mut BSP_NMI_STACK: Stack<FAULT_IST_STACK_BYTES> = Stack([0; FAULT_IST_STACK_BYTES]);
static mut BSP_MACHINE_CHECK_STACK: Stack<FAULT_IST_STACK_BYTES> =
    Stack([0; FAULT_IST_STACK_BYTES]);

#[repr(C, align(16))]
struct Stack<const N: usize>([u8; N]);

#[repr(C, packed)]
struct TaskStateSegment {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    io_map_base: u16,
}

impl TaskStateSegment {
    const EMPTY: Self = Self {
        reserved0: 0,
        rsp: [0; 3],
        reserved1: 0,
        ist: [0; 7],
        reserved2: 0,
        reserved3: 0,
        io_map_base: TSS_SIZE as u16,
    };
}

#[repr(C, align(16))]
pub struct CpuLocal {
    logical_cpu_id: u8,
    identity_ready: core::sync::atomic::AtomicBool,
    current: usize,
    pending_preempt: u64,
    user_fpu: FpuState,
    serial_fpu: FpuState,
    tss: TaskStateSegment,
    gdt: [u64; 7],
    breakpoint_seen: u8,
    page_fault_seen: u8,
    double_fault_seen: u8,
    kernel_fault_expected: u8,
    reporting: u8,
    /// Armed by the boot-time fault-stack probe: the NMI and machine-check
    /// stubs then record their stack and return instead of reporting.
    fault_stack_probe: u8,
    fault_stack_probe_rsp: u64,
    entry_stack: Stack<ENTRY_STACK_BYTES>,
    report_stack: Stack<REPORT_STACK_BYTES>,
    double_fault_stack: Stack<DOUBLE_FAULT_STACK_BYTES>,
    transition_stack: Stack<TRANSITION_STACK_BYTES>,
    return_frame: [u64; SAVED_FRAME_WORDS],
    /// SYSCALL does not switch stacks; preserve user RSP before loading RSP0.
    linux_user_rsp: u64,
    active_thread_pointer: u64,
    /// The user context of this CPU's latest ring-3 exception, in
    /// `ExecutionContext` order, spilled by the exception stub before it
    /// clobbers anything (boot.S / ap_user.S). Zeroed when consumed.
    crash_frame: [u64; absd_kernel::syscall::CRASH_REGS_X86_64_WORDS],
}

#[unsafe(no_mangle)]
pub static mut BSP_CPU_LOCAL: CpuLocal = CpuLocal::empty();
#[unsafe(no_mangle)]
pub static mut AP_USER_CPU_LOCAL: [CpuLocal; MAX_CPUS - 1] =
    [const { CpuLocal::empty() }; MAX_CPUS - 1];

impl CpuLocal {
    const fn empty() -> Self {
        Self {
            logical_cpu_id: u8::MAX,
            identity_ready: core::sync::atomic::AtomicBool::new(false),
            current: NO_TASK,
            pending_preempt: 0,
            user_fpu: FpuState([0; 512]),
            serial_fpu: FpuState([0; 512]),
            tss: TaskStateSegment::EMPTY,
            gdt: [
                0,
                0x00af9a000000ffff,
                0x00af92000000ffff,
                0,
                0,
                0x00affa000000ffff,
                0x00aff2000000ffff,
            ],
            breakpoint_seen: 0,
            page_fault_seen: 0,
            double_fault_seen: 0,
            kernel_fault_expected: 0,
            reporting: 0,
            fault_stack_probe: 0,
            fault_stack_probe_rsp: 0,
            entry_stack: Stack([0; ENTRY_STACK_BYTES]),
            report_stack: Stack([0; REPORT_STACK_BYTES]),
            double_fault_stack: Stack([0; DOUBLE_FAULT_STACK_BYTES]),
            transition_stack: Stack([0; TRANSITION_STACK_BYTES]),
            return_frame: [0; SAVED_FRAME_WORDS],
            linux_user_rsp: 0,
            active_thread_pointer: 0,
            crash_frame: [0; absd_kernel::syscall::CRASH_REGS_X86_64_WORDS],
        }
    }
}

pub const ID_OFFSET: usize = offset_of!(CpuLocal, logical_cpu_id);
pub const ID_READY_OFFSET: usize = offset_of!(CpuLocal, identity_ready);
pub const GDT_OFFSET: usize = offset_of!(CpuLocal, gdt);
pub const USER_FPU_OFFSET: usize = offset_of!(CpuLocal, user_fpu);
pub const SERIAL_FPU_OFFSET: usize = offset_of!(CpuLocal, serial_fpu);
pub const BREAKPOINT_SEEN_OFFSET: usize = offset_of!(CpuLocal, breakpoint_seen);
pub const PAGE_FAULT_SEEN_OFFSET: usize = offset_of!(CpuLocal, page_fault_seen);
pub const DOUBLE_FAULT_SEEN_OFFSET: usize = offset_of!(CpuLocal, double_fault_seen);
pub const KERNEL_FAULT_EXPECTED_OFFSET: usize = offset_of!(CpuLocal, kernel_fault_expected);
pub const FAULT_STACK_PROBE_OFFSET: usize = offset_of!(CpuLocal, fault_stack_probe);
pub const FAULT_STACK_PROBE_RSP_OFFSET: usize = offset_of!(CpuLocal, fault_stack_probe_rsp);
pub const TSS_RSP0_OFFSET: usize = offset_of!(CpuLocal, tss) + offset_of!(TaskStateSegment, rsp);
pub const ENTRY_STACK_TOP_OFFSET: usize = offset_of!(CpuLocal, entry_stack) + ENTRY_STACK_BYTES;
pub const REPORT_STACK_TOP_OFFSET: usize = offset_of!(CpuLocal, report_stack) + REPORT_STACK_BYTES;
pub const TRANSITION_STACK_TOP_OFFSET: usize =
    offset_of!(CpuLocal, transition_stack) + TRANSITION_STACK_BYTES;
pub const RETURN_FRAME_OFFSET: usize = offset_of!(CpuLocal, return_frame);
pub const LINUX_USER_RSP_OFFSET: usize = offset_of!(CpuLocal, linux_user_rsp);
pub const CRASH_FRAME_OFFSET: usize = offset_of!(CpuLocal, crash_frame);

#[repr(C, packed)]
struct DescriptorPointer {
    limit: u16,
    base: u64,
}

/// Exact CPU storage pointer; identity-only access does not authorize AP user
/// storage. Callers of `local()` retain the qualification-mode refusal.
fn storage(id: u8) -> *mut CpuLocal {
    if id == 0 {
        core::ptr::addr_of_mut!(BSP_CPU_LOCAL)
    } else {
        unsafe {
            core::ptr::addr_of_mut!(AP_USER_CPU_LOCAL)
                .cast::<CpuLocal>()
                .add(id as usize - 1)
        }
    }
}

fn descriptor() -> DescriptorPointer {
    let mut pointer = DescriptorPointer { limit: 0, base: 0 };
    unsafe {
        asm!("sgdt [{}]", in(reg) &raw mut pointer, options(nostack, preserves_flags));
    }
    // A low-region BSP names its GDT through the kernel alias; identity is
    // anchored on the storage the table lives in, so compare that address.
    if cfg!(feature = "low-region") && pointer.base >= absd_kernel::layout::KERNEL_ALIAS_BASE {
        pointer.base -= absd_kernel::layout::KERNEL_ALIAS_BASE;
    }
    pointer
}

fn anchor(pointer: DescriptorPointer) -> absd_kernel::arch::CpuAnchor {
    absd_kernel::arch::cpu_anchor(
        pointer.base,
        pointer.limit,
        unsafe { core::ptr::addr_of!((*storage(0)).gdt) as u64 },
        unsafe { core::ptr::addr_of!((*storage(1)).gdt) as u64 },
        LOCAL_BYTES as u64,
        crate::ap::legacy_gdt_base(),
        count(),
        MAX_CPUS,
    )
}

/// Cannot use console/panic: their ownership assertions need this identity.
fn invalid_identity() -> ! {
    if crate::smp_operator::enabled() {
        crate::smp_operator::raw_backstop();
    }
    // Separate direct diagnostic channel; never invokes console/lock identity.
    unsafe {
        asm!("cli", "out dx, al", in("dx") 0xe9u16, in("al") b'I', options(nostack));
    }
    unsafe {
        asm!("cli", "out dx, eax", in("dx") 0xf4u16, in("eax") 3u32, options(nostack));
    }
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}

pub fn raw_id() -> u8 {
    if raw_is_bootstrap_processor() {
        0
    } else {
        match raw_index() {
            Some(id) if id != 0 => id,
            _ => invalid_identity(),
        }
    }
}

fn logical_id() -> u8 {
    use absd_kernel::arch::CpuAnchor;
    use core::sync::atomic::Ordering;
    match anchor(descriptor()) {
        CpuAnchor::Cpu(id) => unsafe {
            let cpu = storage(id);
            if !(*cpu).identity_ready.load(Ordering::Acquire)
                || core::ptr::read_volatile(core::ptr::addr_of!((*cpu).logical_cpu_id)) != id
            {
                invalid_identity();
            }
            id
        },
        CpuAnchor::Invalid => invalid_identity(),
        CpuAnchor::Unknown => {
            let id = raw_id();
            // Only before this CPU's first private descriptor installation.
            if unsafe { (*storage(id)).identity_ready.load(Ordering::Acquire) } {
                invalid_identity();
            }
            id
        }
    }
}

pub fn id() -> u8 {
    logical_id()
}

fn local() -> *mut CpuLocal {
    let id = id();
    assert!(
        id == 0 || crate::smp_user::enabled(),
        "AP CPU-local user state outside test boot"
    );
    storage(id)
}

#[cfg(feature = "smp-scheduler-test")]
static IDENTITY_CONTROL: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[cfg(feature = "smp-scheduler-test")]
pub fn configure_identity_control(value: u8) {
    assert!(crate::smp_user::enabled() && value <= 3 && value != 0);
    assert_eq!(
        IDENTITY_CONTROL.swap(value, core::sync::atomic::Ordering::AcqRel),
        0
    );
}

/// Initialization is the sole identity writer. A later private5 -> private7
/// rebind preserves the same immutable metadata and readiness publication.
pub fn prepare_identity(id: u8) {
    if raw_id() != id {
        invalid_identity();
    }
    unsafe {
        let field = core::ptr::addr_of_mut!((*storage(id)).logical_cpu_id);
        let previous = core::ptr::read_volatile(field);
        if previous == u8::MAX {
            core::ptr::write_volatile(field, id);
        } else if previous != id {
            invalid_identity();
        }
    }
}

pub fn publish_identity(id: u8) {
    #[cfg(feature = "smp-scheduler-test")]
    if id == 1 {
        match IDENTITY_CONTROL.load(core::sync::atomic::Ordering::Acquire) {
            1 => unsafe {
                core::ptr::write_volatile(
                    core::ptr::addr_of_mut!((*storage(id)).logical_cpu_id),
                    0,
                );
            },
            2 => unsafe {
                // Cross-wire the AP's staged installation to the valid BSP anchor.
                // Independent raw identity + expected anchor must reject it before admission.
                let pointer = DescriptorPointer {
                    limit: 55,
                    base: core::ptr::addr_of!((*storage(0)).gdt) as u64,
                };
                asm!("lgdt [{}]", in(reg) &raw const pointer, options(readonly, nostack, preserves_flags));
            },
            3 => return, // Subsequent private-anchor consumption must reject not-ready.
            _ => {}
        }
    }
    if raw_id() != id || anchor(descriptor()) != absd_kernel::arch::CpuAnchor::Cpu(id) {
        invalid_identity();
    }
    unsafe {
        let cpu = storage(id);
        if core::ptr::read_volatile(core::ptr::addr_of!((*cpu).logical_cpu_id)) != id {
            invalid_identity();
        }
        (*cpu)
            .identity_ready
            .store(true, core::sync::atomic::Ordering::Release);
    }
}

pub fn install_ipi_stack(top: u64) {
    unsafe {
        core::ptr::write_unaligned(
            core::ptr::addr_of_mut!((*local()).tss.ist)
                .cast::<u64>()
                .add(1),
            top,
        );
    }
}

pub fn current() -> usize {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*local()).current)) }
}

pub fn set_current(index: usize) {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!((*local()).current), index) }
}

pub fn set_pending_preempt(value: bool) {
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*local()).pending_preempt),
            u64::from(value),
        )
    }
}

pub fn take_pending_preempt() -> bool {
    unsafe {
        let field = core::ptr::addr_of_mut!((*local()).pending_preempt);
        let value = core::ptr::read_volatile(field) != 0;
        core::ptr::write_volatile(field, 0);
        value
    }
}

/// The RFLAGS a ring-3 fault interrupted, from the exception stub's spill
/// (fifteen general registers, then RIP, CS, RFLAGS), left in place.
#[cfg(feature = "entry-ac-check")]
pub fn crash_frame_flags() -> u64 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*local()).crash_frame[17])) }
}

/// The registers the exception stub spilled for this CPU's ring-3 fault,
/// zeroing the staging copy so nothing outlives its consumer (#231).
pub fn take_crash_regs() -> absd_kernel::syscall::CrashRegs {
    unsafe {
        let frame = core::ptr::addr_of_mut!((*local()).crash_frame);
        let words = core::ptr::replace(frame, [0; absd_kernel::syscall::CRASH_REGS_X86_64_WORDS]);
        absd_kernel::syscall::CrashRegs::new(absd_kernel::syscall::CRASH_ARCH_X86_64, &words)
            .expect("x86-64 crash frame width")
    }
}
pub fn user_fpu() -> *mut FpuState {
    unsafe { core::ptr::addr_of_mut!((*local()).user_fpu) }
}

pub fn restore_thread_pointer(value: u64) {
    unsafe {
        let active = core::ptr::addr_of_mut!((*local()).active_thread_pointer);
        if core::ptr::read_volatile(active) != value {
            asm!(
                "wrmsr",
                in("ecx") absd_kernel::thread_pointer::IA32_FS_BASE,
                in("eax") value as u32,
                in("edx") (value >> 32) as u32,
                options(nostack, preserves_flags),
            );
            core::ptr::write_volatile(active, value);
        }
    }
}

pub fn entry_stack_top() -> u64 {
    unsafe { core::ptr::addr_of!((*local()).entry_stack) as u64 + ENTRY_STACK_BYTES as u64 }
}

pub fn tss_rsp0() -> u64 {
    unsafe { core::ptr::read_unaligned(core::ptr::addr_of!((*local()).tss.rsp).cast::<u64>()) }
}

pub fn set_tss_rsp0(value: u64) {
    unsafe {
        core::ptr::write_unaligned(
            core::ptr::addr_of_mut!((*local()).tss.rsp).cast::<u64>(),
            value,
        )
    }
}

pub fn on_cpu_stack(rsp: u64) -> bool {
    let local = local();
    unsafe {
        for (base, size) in [
            (
                core::ptr::addr_of!((*local).entry_stack) as u64,
                ENTRY_STACK_BYTES,
            ),
            (
                core::ptr::addr_of!((*local).transition_stack) as u64,
                TRANSITION_STACK_BYTES,
            ),
        ] {
            if rsp >= base && rsp < base + size as u64 {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Copy)]
pub enum FaultStack {
    Nmi,
    MachineCheck,
}

/// The BSP stack an NMI or machine check runs on: (bottom, top).
fn bsp_fault_stack(which: FaultStack) -> (u64, u64) {
    let bottom = match which {
        FaultStack::Nmi => core::ptr::addr_of!(BSP_NMI_STACK) as u64,
        FaultStack::MachineCheck => core::ptr::addr_of!(BSP_MACHINE_CHECK_STACK) as u64,
    };
    (bottom, bottom + FAULT_IST_STACK_BYTES as u64)
}

/// Boot-time proof, on the BSP, that an NMI or machine check arriving in
/// ring 0 does not use the interrupted stack pointer. Raises the vector as a
/// software interrupt (same gate, same stack switch) with RSP pointing at an
/// unmapped address, as it may after SYSCALL. Without a dedicated stack the
/// frame push faults and the boot ends in a double fault; with one, the stub
/// records where it ran. True when that was the vector's own stack.
pub fn probe_fault_stack(which: FaultStack) -> bool {
    unsafe extern "C" {
        fn fault_stack_probe(machine_check: u64);
    }
    assert!(is_bootstrap_processor());
    let (bottom, top) = bsp_fault_stack(which);
    unsafe {
        let local = local();
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*local).fault_stack_probe_rsp), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*local).fault_stack_probe), 1);
        fault_stack_probe(matches!(which, FaultStack::MachineCheck) as u64);
        let armed = core::ptr::read_volatile(core::ptr::addr_of!((*local).fault_stack_probe));
        let rsp = core::ptr::read_volatile(core::ptr::addr_of!((*local).fault_stack_probe_rsp));
        // The frame is five words below the top the TSS names.
        armed == 0 && rsp == top - 40 && rsp >= bottom
    }
}

pub fn arm_kernel_fault() {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*local()).kernel_fault_expected), 1)
    }
}

/// An armed fault that did not happen is withdrawn, so a later real fault
/// is never mistaken for it.
#[cfg(feature = "test-init")]
pub fn disarm_kernel_fault() {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*local()).kernel_fault_expected), 0)
    }
}

#[cfg(feature = "test-init")]
pub fn clear_page_fault_seen() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!((*local()).page_fault_seen), 0) }
}

/// The error code of the last armed kernel page fault (`page_fault_stub`).
#[unsafe(no_mangle)]
static mut KERNEL_FAULT_ERROR: u64 = 0;

/// What the last armed kernel page fault was: its error code and address.
#[cfg(feature = "test-init")]
pub fn kernel_fault_cause() -> (u64, u64) {
    let address: u64;
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) address, options(nostack, preserves_flags));
        (
            core::ptr::read_volatile(core::ptr::addr_of!(KERNEL_FAULT_ERROR)),
            address,
        )
    }
}

pub fn page_fault_seen() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*local()).page_fault_seen)) != 0 }
}

pub fn clear_breakpoint_seen() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!((*local()).breakpoint_seen), 0) }
}

pub fn breakpoint_seen() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*local()).breakpoint_seen)) != 0 }
}

pub fn begin_fault_report() -> bool {
    unsafe {
        let field = core::ptr::addr_of_mut!((*local()).reporting);
        if core::ptr::read_volatile(field) != 0 {
            return false;
        }
        core::ptr::write_volatile(field, 1);
        true
    }
}

/// Bit 8 of IA32_APIC_BASE identifies the BSP. The controlled kernel-only AP
/// has separate CPL0 entry state and no ordinary user-return path.
pub fn is_bootstrap_processor() -> bool {
    let id = id();
    id == 0
}

pub fn raw_is_bootstrap_processor() -> bool {
    if core::arch::x86_64::__cpuid(1).edx & (1 << 9) == 0 {
        return true;
    }
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") 0x1bu32,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
    }
    let _ = high;
    absd_kernel::arch::apic_base_is_bsp(low)
}

pub fn refuse_application_processor() -> ! {
    if crate::smp_operator::enabled() {
        crate::smp_operator::raw_backstop();
    }
    unsafe {
        asm!("cli", "out dx, eax", in("dx") 0xf4u16, in("eax") 5u32, options(nostack));
    }
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}

pub fn install_tss_and_gdt() {
    let id = raw_id();
    assert!(
        id == 0 || crate::smp_user::enabled(),
        "AP user descriptors outside test boot"
    );
    prepare_identity(id);
    unsafe {
        let cpu = storage(id);
        let tss = core::ptr::addr_of_mut!((*cpu).tss);
        core::ptr::write_unaligned(
            core::ptr::addr_of_mut!((*tss).rsp).cast::<u64>(),
            core::ptr::addr_of!((*cpu).entry_stack) as u64 + ENTRY_STACK_BYTES as u64,
        );
        core::ptr::write_unaligned(
            core::ptr::addr_of_mut!((*tss).ist).cast::<u64>(),
            core::ptr::addr_of!((*cpu).double_fault_stack) as u64 + DOUBLE_FAULT_STACK_BYTES as u64,
        );
        if id == 0 {
            for (ist, top) in [
                (
                    absd_kernel::arch::NMI_IST,
                    bsp_fault_stack(FaultStack::Nmi).1,
                ),
                (
                    absd_kernel::arch::MACHINE_CHECK_IST,
                    bsp_fault_stack(FaultStack::MachineCheck).1,
                ),
            ] {
                core::ptr::write_unaligned(
                    core::ptr::addr_of_mut!((*tss).ist)
                        .cast::<u64>()
                        .add(usize::from(ist) - 1),
                    top,
                );
            }
        }
        (*tss).io_map_base = TSS_SIZE as u16;
        // On a low-region kernel the BSP's descriptor tables and its
        // double-fault stack are named through the kernel alias, which every
        // root maps, including a split root that has no kernel identity map.
        // RSP0 stays an identity value here; the return to a split root
        // raises it (split_root.S).
        let alias = if cfg!(feature = "low-region") && id == 0 {
            absd_kernel::layout::KERNEL_ALIAS_BASE
        } else {
            0
        };
        if alias != 0 {
            core::ptr::write_unaligned(
                core::ptr::addr_of_mut!((*tss).ist).cast::<u64>(),
                core::ptr::addr_of!((*cpu).double_fault_stack) as u64
                    + DOUBLE_FAULT_STACK_BYTES as u64
                    + alias,
            );
            // So are the NMI and machine-check stacks: either can arrive
            // under a split root.
            for (ist, which) in [
                (absd_kernel::arch::NMI_IST, FaultStack::Nmi),
                (
                    absd_kernel::arch::MACHINE_CHECK_IST,
                    FaultStack::MachineCheck,
                ),
            ] {
                core::ptr::write_unaligned(
                    core::ptr::addr_of_mut!((*tss).ist)
                        .cast::<u64>()
                        .add(usize::from(ist) - 1),
                    bsp_fault_stack(which).1 + alias,
                );
            }
        }
        let [low, high] = tss_descriptor(tss as u64 + alias, TSS_SIZE - 1);
        (*cpu).gdt[3] = low;
        (*cpu).gdt[4] = high;
        let pointer = DescriptorPointer {
            limit: (core::mem::size_of::<[u64; 7]>() - 1) as u16,
            base: core::ptr::addr_of!((*cpu).gdt) as u64 + alias,
        };
        asm!("lgdt [{}]", in(reg) &raw const pointer, options(readonly, nostack, preserves_flags));
        asm!("ltr ax", in("ax") TSS_SELECTOR, options(nostack, preserves_flags));
    }
    publish_identity(id);
}
