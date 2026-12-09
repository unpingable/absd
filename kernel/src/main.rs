#![no_std]
#![no_main]

#[cfg(feature = "ap-startup")]
compile_error!("SMP_SERIALIZATION_LIFECYCLE refuses generic AP startup");

#[cfg(feature = "ap-userspace")]
compile_error!("SMP_SERIALIZATION_LIFECYCLE refuses AP userspace");

// B2-F3: the kernel claims processes only with a CreationRight.
#[cfg(feature = "host-fixture")]
compile_error!("host-fixture (bare-parent process claims) is for host fixtures only");

mod acpi_boot;
mod ahci;
mod ahci_block;
mod ahci_check;
mod amdvi_hw;
use amdvi_hw::contain;
mod ap;
#[path = "arch/x86_64/runtime.rs"]
mod arch_runtime;
mod ata;
mod block;
#[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
mod console_retry_fixture;
mod cpu;
mod device_wait;
mod dma;
mod e1000;
mod early_boot;
#[cfg(feature = "entry-ac-check")]
mod entry_ac;
mod framebuffer;
mod i219_device;
mod kernel_lock;
mod kernel_map;
mod mmio;
mod modern_smp;
mod native_install;
mod nic_device;
mod nvme;
mod nvme_check;
mod partition_check;
mod pci;
#[cfg(feature = "regions-measurement")]
mod region_measurement;
mod rtl8125_device;
mod sched;
mod serial;
mod smp_app_pressure;
mod smp_app_scale;
mod smp_bench;
mod smp_fixture;
mod smp_fpu;
mod smp_leaf_measure;
mod smp_measure;
mod smp_nway;
mod smp_operator;
mod smp_startup;
mod smp_timer;
mod smp_user;
mod stack_growth_audit;
mod suite;
mod survey;
mod syscalls;
mod user_frames;
mod virtio_blk_pci;
#[cfg(feature = "native-pcm-experiment")]
mod virtio_sound;
mod vm;
mod whole_ram;
mod xhci;
mod xhci_interrupt;

use absd_kernel::interrupt_vector as vectors;

use absd_kernel::arch::{DOUBLE_FAULT_IST, MACHINE_CHECK_IST, NMI_IST, interrupt_gate_options};
use absd_kernel::memory::{
    ENTRY_PRESENT, ENTRY_WRITABLE, Frame, FrameAllocator, FrameError, FrameOwner, FrameState, Page,
    PageTableEntry, TinyHeap,
};
use absd_kernel::survey_facts as facts;
use core::arch::asm;
use core::ffi::c_void;
use core::fmt::Write;
use core::panic::PanicInfo;
use serial::{Serial, write as serial_write};

// The return-path macros boot.S uses: a direct root load and `iretq`, or the
// split-root forms on a low-region kernel (split_root.S).
#[cfg(feature = "low-region")]
macro_rules! split_root_prelude {
    () => {
        include_str!("split_root.S")
    };
}
#[cfg(not(feature = "low-region"))]
macro_rules! split_root_prelude {
    () => {
        include_str!("split_root_off.S")
    };
}
#[cfg(all(feature = "low-region", feature = "udev-experiment"))]
compile_error!("low-region: the udev interrupt stub has no split-root return");
#[cfg(all(feature = "low-region", not(target_arch = "x86_64")))]
compile_error!("low-region is x86_64 only");

core::arch::global_asm!(
    include_str!("cpu_identity.S"),
    include_str!("smp_epoch.S"),
    include_str!("boot_nx.S"),
    split_root_prelude!(),
    include_str!("boot.S"),
    cpu_local_bytes = const crate::cpu::LOCAL_BYTES,
    cpu_gdt = const crate::cpu::GDT_OFFSET,
    cpu_identity_id = const crate::cpu::ID_OFFSET,
    cpu_identity_ready = const crate::cpu::ID_READY_OFFSET,
    cpu_user_fpu = const cpu::USER_FPU_OFFSET,
    cpu_serial_fpu = const cpu::SERIAL_FPU_OFFSET,
    cpu_breakpoint_seen = const cpu::BREAKPOINT_SEEN_OFFSET,
    cpu_page_fault_seen = const cpu::PAGE_FAULT_SEEN_OFFSET,
    cpu_double_fault_seen = const cpu::DOUBLE_FAULT_SEEN_OFFSET,
    cpu_kernel_fault_expected = const cpu::KERNEL_FAULT_EXPECTED_OFFSET,
    cpu_fault_stack_probe = const cpu::FAULT_STACK_PROBE_OFFSET,
    cpu_fault_stack_probe_rsp = const cpu::FAULT_STACK_PROBE_RSP_OFFSET,
    cpu_tss_rsp0 = const cpu::TSS_RSP0_OFFSET,
    cpu_entry_stack_top = const cpu::ENTRY_STACK_TOP_OFFSET,
    cpu_report_stack_top = const cpu::REPORT_STACK_TOP_OFFSET,
    cpu_transition_stack_top = const cpu::TRANSITION_STACK_TOP_OFFSET,
    cpu_return_frame = const cpu::RETURN_FRAME_OFFSET,
    cpu_linux_user_rsp = const cpu::LINUX_USER_RSP_OFFSET,
    cpu_crash_frame = const cpu::CRASH_FRAME_OFFSET,
    options(att_syntax)
);

const DEBUG_EXIT: u16 = 0xf4;
/// Program catalog index of the kernel-started init process.
const INIT_PROGRAM: usize = 0;

#[unsafe(no_mangle)]
static timer_ticks: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    contain::fatal();
    smp_operator::fatal_guard();
    serial::enter_fatal();
    serial::emergency_presentation();
    absd_kernel::kernel_log::LOG.flush();
    serial::fatal_raw(b"ABSD PANIC emergency path\n");
    framebuffer::fault_colors();
    serial_write("ABSD PANIC: ");
    let _ = write!(Serial, "{info}");
    serial_write("\n");
    exit_qemu(1)
}

// The host Rust target's `core` archive retains this landing-pad symbol even
// with `panic = abort`; a freestanding kernel deliberately has no unwinder.
#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

// The fixed-capacity allocator initializes arrays. With no libc in this
// freestanding binary, provide the compiler's ordinary byte-copy helpers.
// Safety for these helpers: the compiler only emits calls with valid, correctly
// sized pointers, exactly as it would for a C library implementation.
#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn memcpy(
    destination: *mut c_void,
    source: *const c_void,
    count: usize,
) -> *mut c_void {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // Integer-only string instructions avoid a checked Rust helper call
        // for every byte in Cranelift builds. REP with RCX=0 touches neither
        // pointer. The C ABI requires DF clear on return.
        core::arch::asm!(
            "cld",
            "rep movsb",
            inout("rdi") destination => _,
            inout("rsi") source => _,
            inout("rcx") count => _,
            options(nostack),
        );
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut index = 0;
        while index < count {
            unsafe {
                core::ptr::write_volatile(
                    destination.cast::<u8>().add(index),
                    core::ptr::read_volatile(source.cast::<u8>().add(index)),
                );
            }
            index += 1;
        }
    }
    destination
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn memmove(
    destination: *mut c_void,
    source: *const c_void,
    count: usize,
) -> *mut c_void {
    unsafe { absd_kernel::byte_move::move_bytes(destination.cast(), source.cast(), count).cast() }
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn memset(destination: *mut c_void, value: i32, count: usize) -> *mut c_void {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "cld",
            "rep stosb",
            inout("rdi") destination => _,
            inout("rcx") count => _,
            in("al") value as u8,
            options(nostack),
        );
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut index = 0;
        while index < count {
            unsafe {
                core::ptr::write_volatile(destination.cast::<u8>().add(index), value as u8);
            }
            index += 1;
        }
    }
    destination
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn memcmp(left: *const c_void, right: *const c_void, count: usize) -> i32 {
    let mut index = 0;
    while index < count {
        let a = unsafe { core::ptr::read_volatile(left.cast::<u8>().add(index)) };
        let b = unsafe { core::ptr::read_volatile(right.cast::<u8>().add(index)) };
        if a != b {
            return a as i32 - b as i32;
        }
        index += 1;
    }
    0
}

/// Equality-only comparison; optimized code (the rasterizer crate) emits it
/// for slice equality.
#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn bcmp(left: *const c_void, right: *const c_void, count: usize) -> i32 {
    unsafe { memcmp(left, right, count) }
}

#[cfg(debug_assertions)]
#[inline(always)]
pub fn debug_assert_interrupts_disabled() {
    let rflags: u64;
    unsafe {
        asm!("pushfq", "pop {}", out(reg) rflags, options(preserves_flags));
    }
    debug_assert_eq!(rflags & (1 << 9), 0, "user kernel entry left IF set");
}

#[cfg(not(debug_assertions))]
#[inline(always)]
pub const fn debug_assert_interrupts_disabled() {}

fn enable_write_protect() {
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nostack, preserves_flags));
        // Keep supervisor writes subject to page-table permissions too.
        cr0 |= 1 << 16;
        asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_main(multiboot_info: *const u8) -> ! {
    // Kernel entry, for the pre-enable window the AMD-Vi boots report
    // (#111 increment 6).
    ENTRY_TSC.store(
        unsafe { core::arch::x86_64::_rdtsc() },
        core::sync::atomic::Ordering::Relaxed,
    );
    if !cpu::is_bootstrap_processor() {
        cpu::refuse_application_processor();
    }
    // B2-F3: the one authority to create kernel children, taken once on the
    // bootstrap processor and lent only to the boot code below that creates
    // them; no syscall path can obtain it.
    let kernel_creator = absd_kernel::process::KernelCreator::take()
        .expect("the kernel creator is taken once per boot");
    // Final permissions for the kernel's own map, then the CPU protections,
    // before anything is allocated or any other CPU runs.
    // Write protection first, so read-only binds the moment `protect`
    // loads the final permissions.
    kernel_map::protect_cpu();
    kernel_map::protect();
    serial::init();
    serial::write("KLOG early retention active (Rust console start; boot scoped)\n");
    let total_size = match early_boot::map_info(multiboot_info) {
        Ok(size) => size,
        Err(size) => refuse_boot_info(multiboot_info, size, "extent"),
    };
    // Mapping is established; now actually read and validate the complete tag
    // list (including the command line) before claiming it was consumed.
    if boot_line(multiboot_info, total_size as usize) == absd_kernel::boot_line::BootLine::Malformed
    {
        refuse_boot_info(multiboot_info, Some(total_size), "tags");
    }
    let _ = write!(
        Serial,
        "MULTIBOOT INFO at={:#018x} bytes={} ",
        multiboot_info as u64, total_size
    );
    let pages = absd_kernel::boot_info::page_range(multiboot_info as u64, total_size).unwrap();
    if pages.end <= 1 << 30 {
        serial_write("map=first-gib ");
    } else {
        let _ = write!(
            Serial,
            "map=first-gib+boot-huge high-pages={:#018x}..{:#018x} ",
            pages.start.max(1 << 30),
            pages.end
        );
    }
    // byte_out records this in early KLOG. It is deliberately bounded FIFO
    // retention: 128 later records can evict it, even before userspace/dmesg.
    let _ = writeln!(
        Serial,
        "tags=read-validated klog=last-{}-records",
        absd_kernel::kernel_log::CAPACITY
    );
    // #188: refuse every fault word this build lacks before any device, PCI
    // configuration read included, is touched.
    refuse_unavailable_fixture_words(multiboot_info, total_size as usize);
    // Bus masters firmware left on, recorded before anything else touches
    // PCI (configuration reads only; nothing changes). Every boot reports
    // them; the AMD-Vi boots only after the unit is enabled, so no output
    // that depends on device state precedes the deny-by-default sweep.
    dma::snapshot_inherited();
    // Nothing is drawn but the framebuffer's own clear until the unit is up, or
    // the boot ends: see serial::defer_screen.
    if contain_value(multiboot_info, total_size as usize).is_some() {
        serial::defer_screen();
    }
    let amdvi_boot = has_command_line(multiboot_info, total_size as usize, b"amdvi-enforce-test")
        || has_command_line(multiboot_info, total_size as usize, b"amdvi-oracle=1");
    // `dma-contain` reports them after the unit is enabled, like these boots.
    if !amdvi_boot && contain_value(multiboot_info, total_size as usize).is_none() {
        dma::report_inherited();
    }
    let bench = has_command_line(multiboot_info, total_size as usize, b"smp-user-bench");
    let app_scale = has_option(multiboot_info, total_size as usize, b"smp-real-app-scale");
    let app_leaf = has_option(multiboot_info, total_size as usize, b"smp-app-leaf-meter");
    assert!(
        !app_leaf || app_scale,
        "leaf meter requires closed application gate"
    );
    let app_bad_output = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-app-scale-bad-output",
    );
    let app_no_timer = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-app-scale-no-timer",
    );
    assert!(
        !app_scale || bench,
        "real application scale requires benchmark test mode"
    );
    assert!(
        !(app_bad_output || app_no_timer) || app_scale,
        "application controls require closed gate"
    );
    assert!(
        !(app_bad_output && app_no_timer),
        "conflicting application controls"
    );
    if app_scale {
        let allowed: [&[u8]; 10] = [
            b"smp-real-app-scale",
            b"smp-bench-up",
            b"smp-user-preempt",
            b"smp-scheduler-test",
            b"smp-cpus=2",
            b"smp-cpus=4",
            b"smp-cpus=6",
            b"smp-app-scale-bad-output",
            b"smp-app-scale-no-timer",
            b"smp-app-leaf-meter",
        ];
        for word in options(multiboot_info, total_size as usize) {
            assert!(
                allowed.contains(&word),
                "real application scale refuses unrelated option"
            );
            assert_eq!(
                options(multiboot_info, total_size as usize)
                    .filter(|other| *other == word)
                    .count(),
                1,
                "real application scale refuses duplicate option"
            );
        }
    }
    let scale = has_option(multiboot_info, total_size as usize, b"smp-scale-test");
    let meter_off = has_option(multiboot_info, total_size as usize, b"smp-scale-meter-off");
    let meter_omit = has_option(multiboot_info, total_size as usize, b"smp-scale-omit-path");
    let wrong_path = has_option(multiboot_info, total_size as usize, b"smp-scale-wrong-path");
    let short_work = has_option(multiboot_info, total_size as usize, b"smp-scale-short-work");
    assert!(!scale || bench, "scale requires benchmark qualification");
    assert!(
        !(meter_off || meter_omit || short_work || wrong_path) || scale,
        "scale controls require closed gate"
    );
    assert!(
        u8::from(meter_omit) + u8::from(short_work) + u8::from(wrong_path) <= 1
            && !(meter_off && (meter_omit || wrong_path)),
        "conflicting scale controls"
    );
    let bench_up = has_option(multiboot_info, total_size as usize, b"smp-bench-up");
    if scale {
        let allowed: [&[u8]; 10] = [
            b"smp-scale-test",
            b"smp-bench-up",
            b"smp-scale-meter-off",
            b"smp-scale-omit-path",
            b"smp-scale-short-work",
            b"smp-scale-wrong-path",
            b"smp-user-preempt",
            b"smp-scheduler-test",
            b"smp-cpus=4",
            b"smp-cpus=6",
        ];
        for word in options(multiboot_info, total_size as usize) {
            assert!(
                allowed.contains(&word) || word == b"smp-cpus=2",
                "scale refuses unrelated boot option"
            );
            assert_eq!(
                options(multiboot_info, total_size as usize)
                    .filter(|other| *other == word)
                    .count(),
                1,
                "scale refuses duplicate boot option"
            );
            assert!(
                !bench_up || !word.starts_with(b"smp-cpus="),
                "scale UP refuses CPU admission option"
            );
        }
    }
    assert!(
        !bench_up || bench,
        "benchmark UP requires qualification mode"
    );
    smp_operator::configure(command_line(multiboot_info, total_size as usize).unwrap_or(&[]));
    let user_test =
        has_command_line(multiboot_info, total_size as usize, b"smp-user-test") || bench;
    let user_pressure = has_command_line(multiboot_info, total_size as usize, b"smp-user-pressure")
        || has_option(multiboot_info, total_size as usize, b"smp-user-pressure");
    assert!(
        !has_option(multiboot_info, total_size as usize, b"smp-user-test"),
        "smp-user-test must be the qualification mode word"
    );
    if user_test || user_pressure {
        assert!(!(user_test && user_pressure), "conflicting SMP user modes");
        for mode in [
            b"smp-lifecycle".as_slice(),
            b"smp-created-stop",
            b"smp-ap-user-refuse",
            b"smp-ap-rt-refuse",
        ] {
            assert!(
                !has_command_line(multiboot_info, total_size as usize, mode)
                    && !has_option(multiboot_info, total_size as usize, mode),
                "conflicting SMP fixture"
            );
        }
        smp_user::configure();
        if bench {
            smp_bench::configure(
                bench_up,
                scale,
                meter_off,
                if meter_omit {
                    1
                } else if wrong_path {
                    3
                } else if short_work {
                    2
                } else {
                    0
                },
            );
        }
        if user_pressure {
            smp_user::pressure_mode();
        }
    }
    let ap_preempt = has_option(multiboot_info, total_size as usize, b"smp-user-preempt");
    assert!(
        !bench || bench_up || ap_preempt,
        "SMP benchmark requires AP preemption"
    );
    if ap_preempt {
        assert!(!bench_up, "UP benchmark cannot arm an AP timer");
        assert!(
            user_test || user_pressure,
            "AP timer requires qualification boot"
        );
        smp_timer::configure();
    }
    let modern = has_option(multiboot_info, total_size as usize, b"smp-scheduler-test");
    let rt_policy = has_option(multiboot_info, total_size as usize, b"smp-rt-core-policy");
    let nway = has_option(multiboot_info, total_size as usize, b"smp-nway-test");
    let multicore_startup = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-startup-nway-test",
    );
    let multicore_pressure = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-multicore-pressure",
    );
    let skip_app_timer = has_option(multiboot_info, total_size as usize, b"smp-app-skip-timer");
    assert!(
        !skip_app_timer || multicore_pressure,
        "app timer control requires multicore pressure"
    );
    if multicore_pressure || multicore_startup || scale || app_scale {
        let counts: [&[u8]; 3] = [b"2", b"4", b"6"];
        let mut seen = false;
        for value in options(multiboot_info, total_size as usize)
            .filter_map(|word| word.strip_prefix(b"smp-cpus="))
        {
            assert!(
                !seen && counts.contains(&value),
                "invalid or duplicate multicore CPU count"
            );
            seen = true;
        }
    }
    let four = has_option(multiboot_info, total_size as usize, b"smp-cpus=4");
    let six = has_option(multiboot_info, total_size as usize, b"smp-cpus=6");
    if four || six {
        assert!(
            modern
                && ap_preempt
                && ((user_test && (nway || scale || app_scale))
                    || (user_pressure && (multicore_pressure || multicore_startup)))
                && !(four && six),
            "N-way CPUs require closed scheduler qualification"
        );
        cpu::configure_count(if four { 4 } else { 6 });
    }

    assert!(
        !scale || (!user_pressure && !nway && !rt_policy && (bench_up || modern)),
        "scale requires closed placement mode"
    );
    assert!(
        !(meter_omit || wrong_path) || (!bench_up && !meter_off),
        "meter control requires active serialization"
    );
    let mut scheduler_mutant = 0;
    for (number, option) in [
        (1, b"smp-queue-duplicate".as_slice()),
        (2, b"smp-queue-lost"),
        (3, b"smp-migrate-early"),
    ] {
        if has_option(multiboot_info, total_size as usize, option) {
            assert!(
                modern && scheduler_mutant == 0,
                "scheduler mutant requires unique test gate"
            );
            scheduler_mutant = number;
        }
    }
    assert!(
        !scale || scheduler_mutant == 0,
        "scale refuses scheduler mutant"
    );
    assert!(
        !rt_policy || modern,
        "RT topology test requires scheduler test"
    );
    if modern {
        assert!(
            (user_test || user_pressure) && !bench_up && ap_preempt,
            "scheduler requires preemptive qualification"
        );
        let rt_active = has_command_line(multiboot_info, total_size as usize, b"rt-class")
            || has_command_line(multiboot_info, total_size as usize, b"rt-test");
        modern_smp::configure(rt_policy, rt_active, scheduler_mutant);
    }
    for (control, option) in [
        (1, b"cpu-identity-wrong-id".as_slice()),
        (2, b"cpu-identity-alias"),
        (3, b"cpu-identity-uninitialized"),
    ] {
        if has_option(multiboot_info, total_size as usize, option) {
            assert!(modern, "identity control requires scheduler qualification");
            #[cfg(feature = "smp-scheduler-test")]
            cpu::configure_identity_control(control);
            #[cfg(not(feature = "smp-scheduler-test"))]
            {
                let _ = control;
                panic!("identity control requires qualification build");
            }
        }
    }
    if app_scale {
        assert!(
            bench_up || modern,
            "real application SMP requires scheduler gate"
        );
        assert!(
            !bench_up
                || !modern
                    && !four
                    && !six
                    && !has_option(multiboot_info, total_size as usize, b"smp-cpus=2"),
            "real application UP refuses multicore placement"
        );
        assert!(
            !app_no_timer || !bench_up,
            "native timer control requires SMP"
        );
        smp_app_scale::configure(if app_bad_output {
            1
        } else if app_no_timer {
            2
        } else {
            0
        });
        if app_leaf {
            smp_leaf_measure::configure();
        }
    }
    let fpu_migration = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-fpu-migration-test",
    );
    let mut fpu_mutant = 0;
    for (number, option) in [
        (1, b"smp-fpu-skip-restore".as_slice()),
        (2, b"smp-fpu-crosswire".as_slice()),
    ] {
        if has_option(multiboot_info, total_size as usize, option) {
            assert!(
                fpu_migration && fpu_mutant == 0,
                "FPU migration mutant requires closed unique gate"
            );
            fpu_mutant = number;
        }
    }
    if fpu_migration {
        assert!(
            user_test && modern && !bench && !rt_policy && scheduler_mutant == 0,
            "FPU migration requires closed preemptive scheduler test"
        );
        assert!(
            !has_option(
                multiboot_info,
                total_size as usize,
                b"handoff-negative-test"
            ),
            "FPU migration refuses unrelated handoff mutant"
        );
        smp_fpu::configure(fpu_mutant);
    }
    let nway_restore = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-nway-restore-sentinel",
    );
    let nway_cancel = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-nway-retained-cancel",
    );
    let nway_terminal = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-nway-terminal-cpu",
    );
    assert!(
        !(nway_restore || nway_cancel || nway_terminal) || nway,
        "N-way mutant requires closed fixture"
    );
    assert!(
        u8::from(nway_restore) + u8::from(nway_cancel) + u8::from(nway_terminal) <= 1,
        "N-way requires one substitution control"
    );
    if nway {
        assert!(
            user_test && modern && !bench && !rt_policy && !fpu_migration,
            "N-way fixture requires closed preemptive scheduler test"
        );
        smp_nway::configure(nway_restore, nway_cancel, nway_terminal);
    }
    let ap_app = has_option(multiboot_info, total_size as usize, b"smp-ap-app");
    let bsp_app = has_option(multiboot_info, total_size as usize, b"smp-bsp-app");
    let frame_mutant = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-bsp-frame-budget-mutant",
    );
    assert!(
        !frame_mutant || bsp_app,
        "frame budget control requires BSP application gate"
    );
    let refusal_mutant = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-bsp-refusal-mutant",
    );
    assert!(
        !refusal_mutant || bsp_app,
        "refusal control requires BSP application gate"
    );
    assert!(
        !(frame_mutant && refusal_mutant),
        "conflicting BSP accounting controls"
    );
    assert!(
        !bsp_app || (multicore_pressure && !ap_app && !skip_app_timer),
        "BSP application observation requires its exclusive multicore gate"
    );
    let app_targets: [&[u8]; 5] = [b"1", b"2", b"3", b"4", b"5"];
    let targets = options(multiboot_info, total_size as usize)
        .filter_map(|word| word.strip_prefix(b"smp-app-cpu="));
    let mut app_cpu = 1;
    let mut target_count = 0;
    for value in targets {
        assert!(
            multicore_pressure && ap_app,
            "application CPU requires closed multicore app mode"
        );
        target_count += 1;
        assert_eq!(target_count, 1, "duplicate application CPU option");
        app_cpu = app_targets
            .iter()
            .position(|target| *target == value)
            .expect("invalid application CPU") as u8
            + 1;
    }
    if multicore_pressure {
        let ordinary_bsp_mode =
            has_command_line(multiboot_info, total_size as usize, b"smp-user-pressure")
                || has_command_line(multiboot_info, total_size as usize, b"external")
                || has_command_line(multiboot_info, total_size as usize, b"block-probe")
                || has_command_line(multiboot_info, total_size as usize, b"net-probe")
                || command_line_number(multiboot_info, total_size as usize, b"durable=").is_some();
        assert!(
            modern
                && user_pressure
                && ap_preempt
                && ((ap_app && has_command_line(multiboot_info, total_size as usize, b"external"))
                    || (bsp_app && ordinary_bsp_mode))
                && !user_test
                && !nway
                && !fpu_migration
                && !bench
                && !rt_policy
                && scheduler_mutant == 0
                && !has_option(multiboot_info, total_size as usize, b"smp-user-startup")
                && !has_option(multiboot_info, total_size as usize, b"served")
                && !has_option(multiboot_info, total_size as usize, b"served-fsd-exit-test")
                && !has_option(multiboot_info, total_size as usize, b"served-fsd-hang-test"),
            "multicore pressure requires closed external AP app mode"
        );
        if bsp_app {
            smp_app_pressure::configure_bsp();
            if frame_mutant {
                smp_app_pressure::frame_mutant();
            }
            if refusal_mutant {
                smp_app_pressure::refusal_mutant();
            }
        } else {
            smp_app_pressure::configure(app_cpu, skip_app_timer);
        }
    }
    if ap_app {
        assert!(
            user_pressure
                && ap_preempt
                && has_command_line(multiboot_info, total_size as usize, b"external"),
            "native AP app requires external preemptive qualification"
        );
        smp_user::native_app_mode(app_cpu);
    }
    let startup_pressure = has_option(multiboot_info, total_size as usize, b"smp-user-startup");
    if multicore_startup {
        assert!(
            startup_pressure
                && user_pressure
                && modern
                && ap_preempt
                && (four || six)
                && !multicore_pressure
                && !ap_app
                && !bsp_app
                && !rt_policy
                && !user_test
                && !bench
                && !fpu_migration
                && !nway
                && scheduler_mutant == 0
                && (has_command_line(multiboot_info, total_size as usize, b"block-probe")
                    || has_command_line(multiboot_info, total_size as usize, b"net-probe")),
            "N-way startup requires closed pre-device qualification"
        );
        smp_app_pressure::configure_startup();
    }
    let skip_startup_map = has_option(multiboot_info, total_size as usize, b"smp-startup-skip-map");
    let fail_startup_actor = has_option(
        multiboot_info,
        total_size as usize,
        b"smp-startup-fail-actor",
    );
    if startup_pressure {
        assert!(
            user_pressure && ap_preempt,
            "startup pressure requires preemptive qualification"
        );
        assert!(
            !has_option(
                multiboot_info,
                total_size as usize,
                b"smp-device-first-poll"
            ),
            "conflicting startup fixtures"
        );
        smp_startup::configure(skip_startup_map, fail_startup_actor);
    } else {
        assert!(
            !skip_startup_map && !fail_startup_actor,
            "startup mutant requires qualification boot"
        );
    }
    if has_option(
        multiboot_info,
        total_size as usize,
        b"smp-startup-last-window-omit",
    ) {
        assert!(
            multicore_startup,
            "startup window control requires closed N-way gate"
        );
        smp_startup::omit_last_window();
    }
    if has_option(
        multiboot_info,
        total_size as usize,
        b"smp-nvme-skip-first-poll",
    ) {
        assert!(
            user_pressure
                && ap_preempt
                && !startup_pressure
                && !multicore_pressure
                && has_command_line(multiboot_info, total_size as usize, b"block-probe"),
            "NVMe first-poll control requires legacy preemptive block qualification"
        );
        smp_user::skip_nvme_first_poll();
    }
    if has_option(
        multiboot_info,
        total_size as usize,
        b"smp-capacity-ignore-reservation",
    ) {
        assert!(
            user_pressure,
            "capacity mutant requires pressure qualification"
        );
        smp_user::ignore_reservation();
    }
    for (id, name) in [
        (1, b"smp-timer-disabled".as_slice()),
        (2, b"smp-timer-no-schedule"),
        (3, b"smp-timer-no-eoi"),
        (4, b"smp-timer-rt-owner"),
        (5, b"smp-timer-fpu-restore"),
        (6, b"smp-timer-return-reset"),
    ] {
        if has_option(multiboot_info, total_size as usize, name) {
            assert!(
                ap_preempt && user_test && !fpu_migration,
                "timer mutant requires qualification boot"
            );
            smp_timer::set_mutant(id);
        }
    }
    for (id, name) in [
        (1, b"smp-user-double-claim".as_slice()),
        (2, b"smp-user-lost-wake"),
        (3, b"smp-user-early-ack"),
        (4, b"smp-user-early-finish"),
        (5, b"smp-user-serialized"),
    ] {
        if has_command_line(multiboot_info, total_size as usize, name)
            || has_option(multiboot_info, total_size as usize, name)
        {
            assert!(
                user_test && !fpu_migration,
                "SMP mutant requires qualification boot"
            );
            smp_user::set_mutant(id);
        }
    }
    #[cfg(any(feature = "test-init", feature = "smp-user-test"))]
    if user_test
        && has_option(
            multiboot_info,
            total_size as usize,
            b"handoff-negative-test",
        )
    {
        sched::arm_handoff_negative();
    }
    let kernel_only_ap = smp_operator::enabled()
        || (user_test && !bench_up)
        || user_pressure
        || has_option(multiboot_info, total_size as usize, b"smp-kernel-only")
        || has_command_line(multiboot_info, total_size as usize, b"smp-lifecycle")
        || has_command_line(multiboot_info, total_size as usize, b"smp-created-stop")
        || (cfg!(any(feature = "test-init", feature = "smp-user-test"))
            && (has_command_line(multiboot_info, total_size as usize, b"smp-ap-user-refuse")
                || has_command_line(multiboot_info, total_size as usize, b"smp-ap-rt-refuse")));
    let usb_keyboard = has_command_line(multiboot_info, total_size as usize, b"usb-keyboard")
        || has_option(multiboot_info, total_size as usize, b"usb-keyboard");
    let usb_console_test = has_option(multiboot_info, total_size as usize, b"usb-keyboard-test");
    let usb_recover = has_option(multiboot_info, total_size as usize, b"usb-keyboard-recover");
    if usb_recover && !usb_keyboard {
        serial_write("USB KEYBOARD REFUSED recovery-requires-keyboard\n");
        exit_qemu(1);
    }
    let usb_recovery_test = match option_value(
        multiboot_info,
        total_size as usize,
        b"usb-keyboard-recovery-test=",
    ) {
        None => xhci::KeyboardRecoveryTest::None,
        Some(value) => {
            if !(usb_keyboard
                && usb_recover
                && has_command_line(multiboot_info, total_size as usize, b"shell"))
            {
                serial_write("USB KEYBOARD REFUSED recovery-test-requires-shell-recovery\n");
                exit_qemu(1);
            }
            match value {
                b"late-entry" => xhci::KeyboardRecoveryTest::LateEntry,
                b"reset-timeout" => xhci::KeyboardRecoveryTest::ResetTimeout,
                b"enumeration-hold" => xhci::KeyboardRecoveryTest::EnumerationHold,
                _ => {
                    serial_write("USB KEYBOARD RECOVERY TEST UNKNOWN\n");
                    exit_qemu(1);
                }
            }
        }
    };
    if usb_console_test
        && !(usb_keyboard && has_command_line(multiboot_info, total_size as usize, b"shell"))
    {
        serial_write("USB KEYBOARD REFUSED test-requires-shell-keyboard\n");
        exit_qemu(1);
    }
    let usb_other_mode = [b"xhci-probe".as_slice(), b"xhci-controller".as_slice()]
        .iter()
        .any(|name| {
            has_command_line(multiboot_info, total_size as usize, name)
                || has_option(multiboot_info, total_size as usize, name)
        });
    if usb_keyboard
        && (kernel_only_ap || startup_pressure || user_test || user_pressure || usb_other_mode)
    {
        serial_write("USB KEYBOARD REFUSED combination=ap-or-probe\n");
        exit_qemu(1);
    }
    assert!(
        !bench_up || !kernel_only_ap,
        "UP benchmark refuses AP startup options"
    );
    // Served failure recovery is qualified as a UP whole-machine reset.
    // Do not start an AP in this composition until an AP quiescence/reset
    // boundary has its own qualification.
    if kernel_only_ap
        && !smp_operator::enabled()
        && has_option(multiboot_info, total_size as usize, b"served")
    {
        serial_write("SERVED KERNEL-ONLY AP REFUSED\n");
        exit_qemu(1);
    }
    // #188 C1: qualification-only trigger for the mandatory AP refusal.
    #[cfg(any(feature = "test-init", feature = "smp-user-test"))]
    if has_command_line(multiboot_info, total_size as usize, b"bsp-refusal-test") {
        serial_write("BSP REFUSAL FIXTURE\n");
        cpu::refuse_application_processor();
    }
    unsafe {
        HALT_ON_EXIT = has_option(multiboot_info, total_size as usize, b"halt-on-exit");
    }
    // Establish the framebuffer before the first marker so the screen
    // carries the same stream as serial from its first line.
    let framebuffer = framebuffer::init(multiboot_info, total_size as usize);
    let survey = has_command_line(multiboot_info, total_size as usize, b"survey");
    serial_write("ABSD KERNEL BOOT\n");
    #[cfg(absd_igner_identity)]
    serial_write(concat!(
        "ABSD KERNEL IDENTITY ",
        env!("ABSD_KERNEL_IDENTITY"),
        "\n"
    ));
    serial_write("boot protocol: multiboot2\n");
    serial_write("multiboot info: ");
    serial_hex(multiboot_info as usize as u64);
    serial_write("\n");
    serial_write("multiboot bytes: ");
    serial_hex(total_size as u64);
    serial_write("\n");
    let readback = match framebuffer {
        // The AMD-Vi boots print nothing that depends on device state before
        // the unit is enabled (#111 increment 6): no framebuffer probe.
        Ok(()) if amdvi_boot || contain_value(multiboot_info, total_size as usize).is_some() => {
            false
        }
        Ok(()) => framebuffer_probe(),
        Err(reason) => {
            serial_write("framebuffer: unavailable ");
            let _ = write!(Serial, "{reason:?}");
            serial_write("\n");
            false
        }
    };
    // A refused `dma-contain` word halts here: no unit, no BME change, no driver.
    let contain_word = contain_value(multiboot_info, total_size as usize).map(|value| {
        let line = (multiboot_info, total_size as usize);
        match absd_kernel::dma_contain::parse(value).and_then(|word| {
            absd_kernel::dma_contain::check_boot(
                &word,
                |name| boot_word_present(line.0, line.1, name),
                |name| boot_word_selected(line.0, line.1, name),
                boot_words(line.0, line.1)
                    .filter(|word| word.starts_with(b"ahci-write="))
                    .count(),
            )
            .map(|()| word)
        }) {
            Ok(word) => word,
            Err(refusal) => {
                let _ = writeln!(
                    serial::Serial,
                    "DMA CONTAIN WORD REFUSED reason={} firmware-masters=as-found qualification=none",
                    refusal.word()
                );
                exit_qemu(1)
            }
        }
    });
    // Before any descriptor table is named through the alias.
    #[cfg(feature = "low-region")]
    install_kernel_alias();
    cpu::install_tss_and_gdt();
    #[cfg(feature = "linux-l1")]
    unsafe {
        absd_kernel::arch::linux_syscall::configure();
    }
    if !exercise_idt() {
        serial_write("IDT TEST FAILED\n");
        exit_qemu(1);
    }
    serial_write("IDT BREAKPOINT OK\n");
    serial_write("IDT FAULT STACKS OK nmi=ist3 machine-check=ist4 probe=hostile-rsp\n");
    if survey {
        survey::cpu();
    }
    // Single core with interrupts disabled: this is the only live reference
    // until the process runtime starts and takes over allocator access.
    let frames = unsafe { vm::frames() };
    let whole_ram_test = has_command_line(multiboot_info, total_size as usize, b"whole-ram-test");
    let mut whole_ram = whole_ram::install_table(multiboot_info, total_size as usize, frames);
    let usable_bytes = load_memory_map(multiboot_info, total_size as usize, frames);
    if usable_bytes.is_none() {
        serial_write("memory-map: malformed or unavailable\n");
        exit_qemu(1);
    }
    let admitted = frames.free_frames();
    if !whole_ram::map_direct(frames, &mut whole_ram) {
        serial_write("memory-map: direct map refused\n");
        exit_qemu(1);
    }
    if !reserve_boot_owned_memory(multiboot_info, total_size as usize, frames)
        || !whole_ram::reserve(multiboot_info, total_size as usize, frames, &whole_ram)
    {
        serial_write("memory-map: boot reservation overlaps an allocation\n");
        exit_qemu(1);
    }
    whole_ram::disclose(frames, &whole_ram, admitted);
    if whole_ram_test {
        whole_ram::disclose_inputs(multiboot_info, total_size as usize, &whole_ram);
    }
    serial_write("usable memory regions: ");
    serial_hex(frames.usable_regions() as u64);
    serial_write("\n");
    serial_write("free frames: ");
    serial_decimal(frames.free_frames() as u64);
    serial_write("\n");
    let page_test_window = whole_ram::hold_page_test_window(frames);
    let first = match frames.allocate(FrameOwner::Kernel) {
        Some(frame) => frame,
        None => {
            serial_write("frame allocation: unavailable\n");
            exit_qemu(1);
        }
    };
    let second = match frames.allocate(FrameOwner::Kernel) {
        Some(frame) => frame,
        None => {
            serial_write("frame allocation: exhausted\n");
            exit_qemu(1);
        }
    };
    serial_write("allocated frame 0: ");
    serial_hex(first.start_address());
    serial_write("\n");
    serial_write("allocated frame 1: ");
    serial_hex(second.start_address());
    serial_write("\n");
    let free_before = frames.free_frames();
    let allocated_before = frames.allocated_frames();
    if frames.free(first, FrameOwner::UserPage(1))
        != Err(FrameError::WrongOwner(FrameOwner::Kernel))
        || frames.state(first) != FrameState::Allocated(FrameOwner::Kernel)
        || frames.free_frames() != free_before
        || frames.allocated_frames() != allocated_before
    {
        serial_write("FRAME OWNER CHECK FAILED\n");
        exit_qemu(1);
    }
    serial_write("FRAME OWNER CHECK OK\n");
    inspect_paging_primitives(first);
    if !page_map_roundtrip(frames, second) {
        serial_write("PAGE MAP FAILED\n");
        exit_qemu(1);
    }
    if frames.free(first, FrameOwner::Kernel).is_err()
        || frames.free(second, FrameOwner::Kernel).is_err()
        || frames.allocated_frames() != 0
    {
        serial_write("FRAME RELEASE FAILED\n");
        exit_qemu(1);
    }
    serial_write("PAGE MAP OK\n");
    // The allocator and paging work: check the kernel's mappings against
    // the allocator before any boot mode branches away.
    kernel_map::report(frames);
    user_frames::init(boot_info_bytes(multiboot_info, total_size as usize));
    if amdvi_boot {
        whole_ram::release_page_test_window(frames, page_test_window);
        // #111 increment 6: the AMD-Vi boots go straight to discovery and
        // the deny-by-default sweep once memory and paging work: no PIT,
        // timer calibration, heap or RAM tests, and no driver, run first.
        amdvi_boot_entry(multiboot_info, total_size as usize, kernel_only_ap);
    }
    if let Some(word) = contain_word {
        contain::enter(
            word,
            acpi_boot::SmpView {
                active: kernel_only_ap,
                assumed_cpus: cpu::count(),
            },
            multiboot_info,
            total_size as usize,
            contain::Options {
                poweroff: has_option(multiboot_info, total_size as usize, b"acpi-poweroff"),
                reset: cfg!(feature = "acpi-reset-qemu")
                    && has_option(multiboot_info, total_size as usize, b"acpi-reset-qemu"),
            },
        );
    }
    let ticks = timer_test();
    if ticks < 5 {
        serial_write("TIMER FAILED ticks=");
        serial_decimal(ticks);
        serial_write(" (no PIT interrupts through the 8259 within the TSC bound)\n");
        exit_qemu(1);
    }
    serial_write("TIMER OK ticks=");
    serial_decimal(ticks);
    serial_write("\n");
    // Clock 6a: the TSC against the PIT, a separate diagnostic step that
    // prints one line; the tick stays the time base and nothing reads it.
    let stall = has_command_line(
        multiboot_info,
        total_size as usize,
        b"tsc-calibration-stall",
    ) || has_option(
        multiboot_info,
        total_size as usize,
        b"tsc-calibration-stall",
    );
    let calibration = timer_calibration(stall);
    print_timer_calibration(&calibration);

    if !heap_roundtrip(frames) || frames.allocated_frames() != contain::frame_baseline() {
        serial_write("HEAP FAILED\n");
        exit_qemu(1);
    }
    serial_write("HEAP OK\n");
    // After the boot self-tests, which hold the allocator to a baseline.
    smp_user::allocate_shared(frames);
    whole_ram::release_page_test_window(frames, page_test_window);
    if contain::census() {
        contain::run_census(census_seconds(multiboot_info, total_size as usize));
    }
    if whole_ram_test {
        if !whole_ram::self_test(frames) {
            serial_write("WHOLE RAM TEST FAILED\n");
            exit_qemu(1);
        }
        let Some((pinned, next)) = whole_ram::pin_below_four_gib(frames) else {
            serial_write("WHOLE RAM TEST FAILED no frame above 4 GiB\n");
            exit_qemu(1);
        };
        serial_write("WHOLE RAM USER PLACEMENT pinned=");
        serial_decimal(pinned as u64);
        serial_write(" next=");
        serial_hex(next);
        serial_write("\n");
        serial_write("WHOLE RAM TEST OK\n");
    }
    // Again after the heap, direct-map and whole-RAM diagnostics.
    kernel_map::verify(frames);
    #[cfg(feature = "test-init")]
    kernel_map::probe(frames, arch_runtime::kernel_table());
    if has_option(multiboot_info, total_size as usize, b"dma-report") {
        dma::report_arms();
    }
    #[cfg(feature = "udev-experiment")]
    syscalls::udev::configure(
        option_value(multiboot_info, total_size as usize, b"udev="),
        calibration.as_ref().ok().map(|c| c.tsc_per_tick),
        frames,
        boot_info_bytes(multiboot_info, total_size as usize),
    );
    // ACPI is read only when asked for (docs/x86-acpi-20261015/RESULT.md),
    // on the BSP, before any AP start or `mmio::freeze`.
    let acpi_test = has_command_line(multiboot_info, total_size as usize, b"acpi-test");
    let acpi_poweroff = has_option(multiboot_info, total_size as usize, b"acpi-poweroff");
    let acpi_reset = cfg!(feature = "acpi-reset-qemu")
        && has_option(multiboot_info, total_size as usize, b"acpi-reset-qemu");
    // A `dma-contain` boot already read ACPI, with these options, on entry.
    if !contain::active()
        && (smp_operator::enabled()
            || acpi_test
            || acpi_poweroff
            || acpi_reset
            || has_option(multiboot_info, total_size as usize, b"acpi"))
    {
        let ok = acpi_boot::report(
            multiboot_info,
            total_size as usize,
            acpi_boot::SmpView {
                active: kernel_only_ap,
                assumed_cpus: cpu::count(),
            },
            acpi_poweroff,
            acpi_reset,
        );
        if smp_operator::enabled() && !ok {
            smp_operator::refuse("acpi-topology");
        }
        report_boot_stack();
        if acpi_test {
            exit_qemu(if ok { 0 } else { 1 });
        }
    }
    let mwm_demo = has_command_line(multiboot_info, total_size as usize, b"mwm-demo");
    let mwm_fault = has_option(multiboot_info, total_size as usize, b"mwm-fault");
    #[cfg(feature = "mwm-experiment")]
    let mwm_init =
        match absd_kernel::display::boot_init_word(true, mwm_demo, mwm_fault, kernel_only_ap) {
            Ok(word) => {
                syscalls::display::set_fault_allowed(mwm_fault);
                word
            }
            Err(error) => {
                serial_write("MWM BOOT REFUSED error=");
                serial::signed(error.try_into().unwrap_or(-1));
                serial_write("\n");
                exit_qemu(1);
            }
        };
    #[cfg(not(feature = "mwm-experiment"))]
    let mwm_init = {
        if mwm_demo || mwm_fault {
            serial_write("MWM BOOT REFUSED error=-38\n");
            exit_qemu(1);
        }
        None
    };
    if kernel_only_ap {
        kernel_lock::activate_on_bsp();
    }
    if survey {
        // Identity by reads only; diverges before any device is started.
        let tsc = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(TIMER_TSC_CYCLES)) };
        survey::finish(
            multiboot_info,
            total_size as usize,
            readback,
            ticks,
            tsc,
            &calibration,
        );
    }
    if has_command_line(multiboot_info, total_size as usize, b"ahci-census") {
        // absd-coord #45 slice 1: a separate census entry, before storage or
        // userspace. IDENTIFY DEVICE only; RAID-class controllers refused.
        let totals = ahci::census(
            has_option(
                multiboot_info,
                total_size as usize,
                b"ahci-census-pretend-raid",
            ),
            has_option(
                multiboot_info,
                total_size as usize,
                b"ahci-census-pretend-stuck-stop",
            ),
        );
        exit_qemu(if totals.refused == 0 { 0 } else { 1 });
    }
    if has_command_line(multiboot_info, total_size as usize, b"i219-init") {
        // A separate A1.1 qualification entry, before storage or userspace.
        // It installs no DMA rings and cannot become a frame-serving boot.
        match i219_device::initialize_only() {
            Ok((identity, phy_id, link)) => {
                serial_write("I219 INITIALIZED device=15b7 phy=");
                serial::hex_digits(u64::from(phy_id), 8);
                serial_write(" mac=");
                for (index, byte) in identity.mac.iter().enumerate() {
                    if index != 0 {
                        serial_write(":");
                    }
                    serial::hex_digits(u64::from(*byte), 2);
                }
                serial_write(if link {
                    " link=1000-full\n"
                } else {
                    " link=down\n"
                });
                serial_write("I219 DMA NOT ENABLED rings=uninstalled storage=uninitialized\n");
                serial_write("I219 INIT COMPLETE\n");
                exit_qemu(0);
            }
            Err(error) => {
                let _ = writeln!(Serial, "I219 INIT REFUSED {error:?}");
                exit_qemu(1);
            }
        }
    }
    if [
        b"rtl8125-probe".as_slice(),
        b"rtl8125-phy",
        b"rtl8125-loopback",
        b"rtl8125-wire",
        b"rtl8125-linkdiag",
    ]
    .iter()
    .any(|mode| has_command_line(multiboot_info, total_size as usize, mode))
        || has_option(multiboot_info, total_size as usize, b"net-rtl8125")
    {
        // #109 lane 2: options shared by the RTL8125 entries below.
        let number = |prefix: &[u8], default: u32| {
            option_value(multiboot_info, total_size as usize, prefix)
                .map(|digits| decimal_u32(digits).expect("RTL8125 option needs a number"))
                .unwrap_or(default)
        };
        let hold_s = number(b"rtl8125-hold=", 45);
        let wire_passes = number(b"rtl8125-wire-passes=", 0);
        assert!(
            hold_s <= 3600 && wire_passes <= 1_000_000,
            "RTL8125 option out of range"
        );
        rtl8125_device::set_options(rtl8125_device::Options {
            phy_tuning: !has_option(
                multiboot_info,
                total_size as usize,
                b"rtl8125-no-phy-tuning",
            ),
            hold_s,
            wire_passes,
        });
    }
    if has_command_line(multiboot_info, total_size as usize, b"rtl8125-probe") {
        // absd-coord #109 S1 (docs/RTL8125.md): identity by reads only,
        // bus mastering fenced off, before storage or userspace.
        exit_qemu(if rtl8125_device::probe() { 0 } else { 1 });
    }
    if has_command_line(multiboot_info, total_size as usize, b"rtl8125-phy") {
        // #109 S2: firmware-free chip and PHY init, explicit advertisement.
        exit_qemu(if rtl8125_device::phy_link() { 0 } else { 1 });
    }
    if has_command_line(multiboot_info, total_size as usize, b"rtl8125-loopback") {
        // #109 S3: TX to RX through the MAC loopback, then a custody release.
        // The option words select one negative control each.
        let control = match (
            has_option(multiboot_info, total_size as usize, b"rtl8125-hole"),
            has_option(multiboot_info, total_size as usize, b"rtl8125-short-rx"),
            has_option(multiboot_info, total_size as usize, b"rtl8125-no-loopback"),
        ) {
            (false, false, false) => rtl8125_device::Control::None,
            (true, false, false) => rtl8125_device::Control::Hole,
            (false, true, false) => rtl8125_device::Control::ShortRx,
            (false, false, true) => rtl8125_device::Control::NoLoopback,
            _ => panic!("conflicting RTL8125 loopback controls"),
        };
        exit_qemu(if rtl8125_device::loopback(control) {
            0
        } else {
            1
        });
    }
    if has_command_line(multiboot_info, total_size as usize, b"rtl8125-linkdiag") {
        // #109 lane 2 disposable diagnostic: raw link registers for 30 s.
        exit_qemu(if rtl8125_device::link_diagnostic() {
            0
        } else {
            1
        });
    }
    if has_command_line(multiboot_info, total_size as usize, b"rtl8125-wire") {
        // #109 optional stage: the S3 frames onto the cable, then listen.
        exit_qemu(if rtl8125_device::wire() { 0 } else { 1 });
    }
    if !block::WRITES_BUILT {
        serial_write("BLOCK WRITES DISABLED: read-only build\n");
    }
    let startup = if startup_pressure {
        smp_startup::prepare_mapping(
            has_command_line(multiboot_info, total_size as usize, b"net-probe")
                || has_option(multiboot_info, total_size as usize, b"net"),
        );
        unsafe {
            sched::init();
            assert!(sched::exhaustion_test(&kernel_creator, INIT_PROGRAM));
        }
        if multicore_startup {
            serial_write(
                "SMP STARTUP MODEL exhaustion=passed real-init=uncreated phase=before-sipi\n",
            );
        }
        start_kernel_only_ap(multiboot_info, total_size as usize);
        Some((smp_startup::begin(&kernel_creator), mmio::snapshot()))
    } else {
        None
    };
    let fence_declaration = absd_kernel::storage_fence::Declaration::parse(option_value(
        multiboot_info,
        total_size as usize,
        b"storage-fence=",
    ));
    // A boot structure `boot_line::find` calls malformed reads as an empty
    // option list, which would leave `block-module` and containment
    // unselected and fall through to storage probing. Refused before any
    // controller is touched, as the RAM-module refusals below are.
    if matches!(
        boot_line(multiboot_info, total_size as usize),
        absd_kernel::boot_line::BootLine::Malformed
    ) {
        serial_write("BOOT INFO REFUSED reason=malformed-boot-info\n");
        exit_qemu(1);
    }
    // Experimental served-from-RAM profile (src/ram_block.rs): the boot
    // module named `absd-block` is the device. The word without the module,
    // or a malformed one, is a refused boot, not a fallback to a controller.
    let block_module = if has_option(multiboot_info, total_size as usize, b"block-module") {
        let info = boot_info_bytes(multiboot_info, total_size as usize);
        // Defence in depth: the frame reservation above treated frames that
        // were already unavailable as fine, so a module tag over the kernel,
        // this block, the table block or non-usable memory is refused here.
        let owned = absd_kernel::ram_block::BootOwned {
            kernel: kernel_image_range(),
            boot_info: (
                multiboot_info as u64,
                (multiboot_info as u64).saturating_add(u64::from(total_size)),
            ),
            table: whole_ram.block,
        };
        match absd_kernel::ram_block::find(info, |page| {
            // find supplies one aligned 2 MiB page: overlap here proves the
            // entire page was installed, including module ends and any holes.
            whole_ram::overlaps_direct_map(page, page + absd_kernel::ram_plan::TWO_MIB)
        })
        .and_then(|module| absd_kernel::ram_block::admit(module, info, &owned).map(|()| module))
        {
            Ok(mut module) => {
                // find/admit proved every byte is mapped, usable, reserved RAM
                // disjoint from kernel/boot state. No controller or fsd yet.
                let image = unsafe {
                    core::slice::from_raw_parts(
                        module.start as *const u8,
                        (module.end - module.start) as usize,
                    )
                };
                let observation = absd_kernel::ram_module::inspect(
                    module.end - module.start,
                    image[..512].try_into().unwrap(),
                    |offset| {
                        image[offset as usize..offset as usize + 512]
                            .try_into()
                            .unwrap()
                    },
                );
                // serial's byte path retains this single line in early KLOG.
                let _ = writeln!(Serial, "{observation}");
                let Some(bytes) = observation.payload_bytes() else {
                    exit_qemu(1);
                };
                module.end = module.start + bytes;
                Some(module)
            }
            Err(refusal) => {
                serial_write("BLOCK MODULE REFUSED reason=");
                serial_write(refusal.name());
                serial_write("\n");
                exit_qemu(1);
            }
        }
    } else {
        None
    };
    let maintenance_serial =
        option_value(multiboot_info, total_size as usize, b"maintenance-target=");
    let maintenance_partition = option_value(
        multiboot_info,
        total_size as usize,
        b"maintenance-partition=",
    );
    // The ordinary device first, exactly as without the maintenance options
    // (the RAM module in the served profile); the one read-only target is
    // added afterwards and refused on its own.
    match block::probe(
        option_value(multiboot_info, total_size as usize, b"nvme-write="),
        block::AhciOptions {
            disk: option_value(multiboot_info, total_size as usize, b"ahci-disk="),
            write: option_value(multiboot_info, total_size as usize, b"ahci-write="),
            pretend_pending: option_value(
                multiboot_info,
                total_size as usize,
                b"ahci-pretend-pending=",
            )
            .and_then(decimal_u32),
            pretend_decode_off: has_option(
                multiboot_info,
                total_size as usize,
                b"ahci-pretend-decode-off",
            ),
        },
        block::VirtioOptions {
            disk: option_value(multiboot_info, total_size as usize, b"virtio-blk="),
            write: option_value(multiboot_info, total_size as usize, b"virtio-blk-write="),
        },
        fence_declaration,
        // docs/hardware/GPT-PARTITION.md: the device becomes one GPT
        // partition of whichever disk the options above select.
        option_value(multiboot_info, total_size as usize, b"block-partition="),
        block_module,
    ) {
        Ok(sectors) => {
            serial_write("BLOCK DEVICE OK sectors=");
            serial_decimal(sectors);
            serial_write("\n");
            serial_write(match block::backend() {
                Some(block::Backend::Nvme) => "BLOCK BACKEND nvme",
                Some(block::Backend::Ahci) => "BLOCK BACKEND ahci",
                Some(block::Backend::Ram) => "BLOCK BACKEND ram",
                Some(block::Backend::Virtio) => "BLOCK BACKEND virtio",
                _ => "BLOCK BACKEND ata",
            });
            serial_write(if block::writable() {
                " access=read-write\n"
            } else {
                " access=read-only\n"
            });
            // docs/STORAGE-STALE-WRITE-FENCE.md: what, if anything, fences
            // an earlier generation's device effects from this boot's writes.
            let fence = block::fence();
            serial_write("STORAGE FENCE fence=");
            serial_write(fence.name());
            match fence {
                absd_kernel::storage_fence::Fence::NotEstablished(reason) => {
                    serial_write(" reason=");
                    serial_write(reason.name());
                }
            }
            serial_write("\n");
        }
        Err(block::BlockError::Absent) => serial_write("block: no device\n"),
        Err(error) => {
            serial_write("BLOCK DEVICE FAILED: ");
            let _ = write!(Serial, "{error:?}");
            serial_write("\n");
            exit_qemu(1);
        }
    }
    // docs/hardware/IGNER-CONTAINMENT.md, "Read-only maintenance target":
    // an additional identity, never the boot's device. A refused or failed
    // target leaves the ordinary device and the boot exactly as above.
    if maintenance_serial.is_some() || maintenance_partition.is_some() {
        let target = match (maintenance_serial, maintenance_partition) {
            (Some(serial), Some(partition)) => block::probe_maintenance(serial, partition),
            _ => {
                serial_write("MAINTENANCE TARGET REFUSED target-and-partition-required\n");
                Err(block::BlockError::Absent)
            }
        };
        match target {
            Ok(sectors) => {
                serial_write("MAINTENANCE TARGET OK sectors=");
                serial_decimal(sectors);
                serial_write(" access=read-only\n");
            }
            Err(block::BlockError::Absent) => serial_write("maintenance target: none\n"),
            Err(error) => {
                serial_write("MAINTENANCE TARGET FAILED: ");
                let _ = write!(Serial, "{error:?}");
                serial_write("\n");
            }
        }
    }
    // The network interface exists for a boot only when asked for: `net` as
    // an option, or the NIC qualification boot `net-probe`.
    let net_probe = has_command_line(multiboot_info, total_size as usize, b"net-probe");
    let net = has_option(multiboot_info, total_size as usize, b"net");
    // Qualification only: the ring fault is injected in any boot that probes
    // the NIC, so a `net` worker (the platform matrix) can be run over a
    // device that disables itself at its first ring access.
    if contain::active()
        && let Some(kind) =
            boot_word_value(multiboot_info, total_size as usize, b"dma-contain-inject=")
    {
        contain::run_inject(kind);
    }
    if contain::active()
        && boot_word_present(multiboot_info, total_size as usize, b"dma-contain-check")
    {
        contain::run_check(false);
    }
    contain::poll();
    let ring_fault = cfg!(feature = "fault-qualification")
        && has_option(multiboot_info, total_size as usize, b"nic-ring-fault");
    // Qualification only (docs/NETWORK.md, "Verification"): hold a transmit
    // descriptor posted without carrier, so the §10 link outcome can be
    // reached on QEMU's device, which never holds one. Never on by default;
    // refused outside a NIC boot, beside the ring fault, and in the
    // physical profile, like the startup controls above.
    let tx_hold = match (
        has_option(multiboot_info, total_size as usize, b"nic-tx-hold"),
        has_option(multiboot_info, total_size as usize, b"nic-tx-hold-stuck"),
    ) {
        (false, false) => None,
        (true, false) => Some(e1000::TxHold::Release),
        (false, true) => Some(e1000::TxHold::Stuck),
        (true, true) => panic!("conflicting transmit-hold fixtures"),
    };
    if tx_hold.is_some() {
        assert!(
            net_probe || net,
            "transmit-hold fixture requires a NIC boot"
        );
        assert!(!ring_fault, "conflicting NIC fixtures");
        // A runtime refusal (not `const { assert!(..) }`): the physical
        // profile must still build, and refuse only when the option is given.
        if cfg!(feature = "block-read-only") {
            panic!("transmit-hold fixture is QEMU qualification only");
        }
        // The fixture pauses the 82540's transmitter (`e1000::MmioTx`); it
        // has no I219 form. Refuse it under `net-i219` here, before any NIC
        // is probed (`nic_device::arm_tx_hold` refuses it again at arming).
        if has_option(multiboot_info, total_size as usize, b"net-i219")
            || has_option(multiboot_info, total_size as usize, b"net-rtl8125")
        {
            panic!("transmit-hold fixture is QEMU e1000 only");
        }
    }
    // Native backends are opt-in words; the 82540 stays the default.
    nic_device::select(
        match (
            has_option(multiboot_info, total_size as usize, b"net-i219"),
            has_option(multiboot_info, total_size as usize, b"net-rtl8125"),
        ) {
            (false, false) => nic_device::Backend::Legacy,
            (true, false) => nic_device::Backend::I219,
            (false, true) => nic_device::Backend::Rtl8125,
            (true, true) => panic!("conflicting native NIC backends"),
        },
    );
    if net_probe || net {
        probe_nic(ring_fault, tx_hold);
    }
    // The bounded xHCI bring-up (docs/xhci-20261010/RECORD.md): BSP-only,
    // before any AP or process; it reports and returns whatever happens.
    let xhci_controller = has_command_line(multiboot_info, total_size as usize, b"xhci-controller");
    if xhci_controller || has_command_line(multiboot_info, total_size as usize, b"xhci-probe") {
        if kernel_only_ap || startup.is_some() {
            serial_write("XHCI PROBE REFUSED: bootstrap-CPU-only boot\n");
            exit_qemu(1);
        }
        let fault = match option_value(multiboot_info, total_size as usize, b"xhci-fault=") {
            None => xhci::Fault::None,
            Some(name) => xhci::Fault::parse(name).unwrap_or_else(|| {
                serial_write("XHCI FAULT UNKNOWN\n");
                exit_qemu(1)
            }),
        };
        if !xhci_controller
            && (fault == xhci::Fault::MaskedVector || {
                #[cfg(feature = "test-init")]
                {
                    matches!(fault, xhci::Fault::InterruptStorm | xhci::Fault::LateMsi)
                }
                #[cfg(not(feature = "test-init"))]
                {
                    false
                }
            })
        {
            serial_write("XHCI FAULT REFUSED: requires xhci-controller\n");
            exit_qemu(1);
        }
        let rounds = match option_value(multiboot_info, total_size as usize, b"xhci-rounds=") {
            None => 1,
            Some(b"2") => 2,
            Some(b"3") => 3,
            Some(_) => {
                serial_write("XHCI ROUNDS UNSUPPORTED\n");
                exit_qemu(1)
            }
        };
        // Qualification only (docs/xhci-hw-readiness-20261010/RECORD.md):
        // a modeled firmware owner, and substituted capability values.
        #[cfg(feature = "test-init")]
        let firmware =
            option_value(multiboot_info, total_size as usize, b"xhci-firmware=").map(|name| {
                xhci::Behaviour::parse(name).unwrap_or_else(|| {
                    serial_write("XHCI FIRMWARE MODEL UNKNOWN\n");
                    exit_qemu(1)
                })
            });
        #[cfg(feature = "test-init")]
        let number = |prefix: &[u8]| {
            option_value(multiboot_info, total_size as usize, prefix).map(|digits| {
                decimal_u32(digits).unwrap_or_else(|| {
                    serial_write("XHCI OPTION VALUE INVALID\n");
                    exit_qemu(1)
                })
            })
        };
        xhci::qualify(xhci::Plan {
            controller: absd_kernel::pci_selection::option(options(
                multiboot_info,
                total_size as usize,
            )),
            interrupts: xhci_controller,
            rounds,
            fault,
            hotplug: has_option(multiboot_info, total_size as usize, b"xhci-hotplug"),
            #[cfg(feature = "test-init")]
            firmware,
            #[cfg(feature = "test-init")]
            scratchpads: number(b"xhci-scratchpads="),
            #[cfg(feature = "test-init")]
            pagesize: number(b"xhci-pagesize="),
            observe: has_option(multiboot_info, total_size as usize, b"xhci-observe"),
        });
    }
    if usb_keyboard {
        let masked = match option_value(multiboot_info, total_size as usize, b"usb-keyboard-fault=")
        {
            None => false,
            Some(b"masked-vector") => true,
            Some(_) => {
                serial_write("USB KEYBOARD FAULT UNKNOWN\n");
                exit_qemu(1);
            }
        };
        xhci::initialize_keyboard(
            absd_kernel::pci_selection::option(options(multiboot_info, total_size as usize)),
            has_option(multiboot_info, total_size as usize, b"usb-keyboard-observe"),
            masked,
            usb_console_test,
            usb_recover,
            usb_recovery_test,
        );
        kernel_lock::activate_on_bsp();
    }
    if has_option(multiboot_info, total_size as usize, b"batch-import") {
        let info = boot_info_bytes(multiboot_info, total_size as usize);
        let owned = absd_kernel::ram_block::BootOwned {
            kernel: kernel_image_range(),
            boot_info: (
                multiboot_info as u64,
                (multiboot_info as u64).saturating_add(u64::from(total_size)),
            ),
            table: whole_ram.block,
        };
        if !matches!(
            mode_word(multiboot_info, total_size as usize),
            Some(b"durable=1" | b"durable=2" | b"durable=3" | b"durable=6")
        ) || options(multiboot_info, total_size as usize).any(|word| {
            word != b"batch-import"
                && !word.starts_with(b"nvme-write=")
                && !word.starts_with(b"ahci-write=")
        }) {
            serial_write("BATCH INPUT REFUSED boot options\n");
            exit_qemu(1);
        }
        let payload = absd_kernel::ram_block::find_named(
            info,
            absd_kernel::ram_block::BATCH_INPUT_MODULE_NAME,
            false,
            |page| whole_ram::overlaps_direct_map(page, page + absd_kernel::ram_plan::TWO_MIB),
        )
        .and_then(|module| absd_kernel::ram_block::admit(module, info, &owned).map(|()| module));
        match payload {
            Ok(module) if module.end - module.start <= 256 << 20 => unsafe {
                // Validated, reserved boot memory. Only root init reads it.
                syscalls::install_batch_input(core::slice::from_raw_parts(
                    module.start as *const u8,
                    (module.end - module.start) as usize,
                ));
            },
            _ => {
                serial_write("BATCH INPUT REFUSED boot module\n");
                exit_qemu(1);
            }
        }
    }
    if has_command_line(multiboot_info, total_size as usize, b"native-install") {
        // The payload is the Multiboot2 module `absd-install-payload`
        // (Igner install plan S3), checked like the RAM block module.
        let info = boot_info_bytes(multiboot_info, total_size as usize);
        let owned = absd_kernel::ram_block::BootOwned {
            kernel: kernel_image_range(),
            boot_info: (
                multiboot_info as u64,
                (multiboot_info as u64).saturating_add(u64::from(total_size)),
            ),
            table: whole_ram.block,
        };
        let payload = absd_kernel::ram_block::find_named(
            info,
            native_install::PAYLOAD_MODULE,
            false,
            |page| whole_ram::overlaps_direct_map(page, page + absd_kernel::ram_plan::TWO_MIB),
        )
        .and_then(|module| absd_kernel::ram_block::admit(module, info, &owned).map(|()| module))
        .map(|module| unsafe {
            // find/admit proved every byte is mapped, usable, reserved RAM
            // disjoint from kernel and boot state; nothing writes it.
            core::slice::from_raw_parts(
                module.start as *const u8,
                (module.end - module.start) as usize,
            )
        })
        .map_err(|refusal| refusal.name());
        native_install::run(
            payload,
            native_install::Words {
                consent: option_value(multiboot_info, total_size as usize, b"install-consent="),
                overwrite: option_value(multiboot_info, total_size as usize, b"install-overwrite="),
                write: option_value(multiboot_info, total_size as usize, b"ahci-write="),
                payload: option_value(multiboot_info, total_size as usize, b"install-payload="),
            },
        );
    }
    if has_command_line(multiboot_info, total_size as usize, b"nvme-qualify-write") {
        nvme_check::run(nvme_check::Phase::Write);
    }
    if has_command_line(multiboot_info, total_size as usize, b"nvme-qualify-verify") {
        nvme_check::run(nvme_check::Phase::Verify);
    }
    for (word, phase) in ahci_check::PHASES {
        if has_command_line(multiboot_info, total_size as usize, word) {
            ahci_check::run(phase);
        }
    }
    if has_command_line(
        multiboot_info,
        total_size as usize,
        b"block-partition-qualify",
    ) {
        partition_check::run();
    }
    if let Some((pid, mapping)) = startup {
        if multicore_startup {
            assert!(
                if net_probe {
                    nic_device::present()
                } else {
                    block::backend().is_some()
                },
                "N-way startup selected device unavailable"
            );
        }
        smp_startup::finish(pid, mapping);
    }
    if kernel_only_ap && !startup_pressure {
        start_kernel_only_ap(multiboot_info, total_size as usize);
        if has_option(
            multiboot_info,
            total_size as usize,
            b"smp-device-first-poll",
        ) {
            smp_fixture::arm_device_first_polls();
        }
    }
    #[cfg(any(feature = "test-init", feature = "smp-user-test"))]
    let ap_return_probe =
        if has_command_line(multiboot_info, total_size as usize, b"smp-ap-user-refuse") {
            Some(ap::UserReturnKind::Ordinary)
        } else if has_command_line(multiboot_info, total_size as usize, b"smp-ap-rt-refuse") {
            Some(ap::UserReturnKind::RealTime)
        } else {
            None
        };
    #[cfg(any(feature = "test-init", feature = "smp-user-test"))]
    if let Some(kind) = ap_return_probe {
        serial_write(match kind {
            ap::UserReturnKind::Ordinary => "SMP AP ORDINARY RETURN REFUSAL\n",
            ap::UserReturnKind::RealTime => "SMP AP RT RETURN REFUSAL\n",
        });
        ap::trigger_user_return_refusal(kind);
        let start = unsafe { core::arch::x86_64::_rdtsc() };
        while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start)
            < ap::FIXTURE_STOP_TSC_BOUND
        {
            core::hint::spin_loop();
        }
        serial_write("SMP AP USER RETURN WAS NOT REFUSED\n");
        exit_qemu(1);
    }
    if has_command_line(multiboot_info, total_size as usize, b"kernel-fault-test") {
        // Negative control: an unarmed kernel-mode page fault must be
        // reported as a kernel fault, never recovered from or retried.
        serial_write("KERNEL FAULT TEST\n");
        unsafe {
            trigger_page_fault();
        }
        serial_write("KERNEL FAULT NOT REPORTED\n");
        exit_qemu(1);
    }
    let fault_test = has_command_line(multiboot_info, total_size as usize, b"fault-test");
    if fault_test {
        unsafe {
            cpu::arm_kernel_fault();
            trigger_page_fault();
        }
        if !cpu::page_fault_seen() {
            serial_write("PAGE FAULT FAILED\n");
            exit_qemu(1);
        }
        serial_write("PAGE FAULT OK\n");
    }
    #[cfg(any(feature = "test-init", feature = "smp-user-test"))]
    if has_command_line(
        multiboot_info,
        total_size as usize,
        b"handoff-negative-test",
    ) {
        serial_write("HANDOFF NEGATIVE FIXTURE\n");
        sched::arm_handoff_negative();
    }
    // Qualification of the kernel-stack red zone. Only a test-init kernel
    // acts on the word; a production kernel has no fixture to arm.
    #[cfg(feature = "test-init")]
    if has_command_line(
        multiboot_info,
        total_size as usize,
        b"kernel-stack-overflow-test",
    ) {
        serial_write("KERNEL STACK OVERFLOW FIXTURE armed\n");
        sched::arm_kernel_stack_overflow_test();
    }
    #[cfg(feature = "runtime-memory-smp-test")]
    if has_option(
        multiboot_info,
        total_size as usize,
        b"runtime-memory-missing-ack",
    ) {
        serial_write("RUNTIME MEMORY TEST missing-ack=once\n");
        crate::syscalls::memory_object::induce_missing_ack_once();
    }
    let pcm_mode = if cfg!(feature = "native-pcm-experiment") {
        [
            (b"pcm-tone".as_slice(), 0x50434d),
            (b"pcm-underrun".as_slice(), 0x50434e),
            (b"pcm-stop".as_slice(), 0x50434f),
            (b"pcm-death".as_slice(), 0x504350),
        ]
        .iter()
        .find(|(name, _)| has_command_line(multiboot_info, total_size as usize, name))
        .map_or(0, |(_, mode)| *mode)
    } else {
        0
    };
    #[cfg(feature = "native-pcm-experiment")]
    let pcm_optional = has_option(multiboot_info, total_size as usize, b"pcm-enable");
    #[cfg(feature = "native-pcm-experiment")]
    if pcm_mode != 0
        || pcm_optional
        || has_command_line(multiboot_info, total_size as usize, b"pcm-probe")
    {
        match virtio_sound::init() {
            Ok(()) => serial_write("PCM DEVICE READY s16 stereo 48000\n"),
            Err(error) => {
                let _ = writeln!(Serial, "PCM DEVICE REFUSED {error:?}");
                if !pcm_optional {
                    exit_qemu(1);
                }
            }
        }
        if has_command_line(multiboot_info, total_size as usize, b"pcm-probe") {
            match virtio_sound::stop() {
                Ok(()) => {
                    serial_write("PCM PROBE STOPPED\n");
                    exit_qemu(0);
                }
                Err(error) => {
                    let _ = writeln!(Serial, "PCM PROBE STOP FAILED {error:?}");
                    exit_qemu(1);
                }
            }
        }
    }
    // The kernel chooses validation policy and passes the matching word to
    // userspace init. Init remains PID 1 and starts shell/fuzz itself.
    let shell = has_command_line(multiboot_info, total_size as usize, b"shell");
    let fuzz = has_command_line(multiboot_info, total_size as usize, b"fuzz");
    let hostile = has_command_line(multiboot_info, total_size as usize, b"hostile");
    let fpu_test = has_command_line(multiboot_info, total_size as usize, b"fpu-test");
    let external = has_command_line(multiboot_info, total_size as usize, b"external");
    let external_live = has_command_line(multiboot_info, total_size as usize, b"external-live");
    let block_probe = has_command_line(multiboot_info, total_size as usize, b"block-probe");
    let durable_step = command_line_number(multiboot_info, total_size as usize, b"durable=");
    let init_mode = if let Some(word) = mwm_init {
        sched::set_boot_mode(sched::BootMode::External);
        word
    } else if pcm_mode != 0 {
        sched::set_boot_mode(sched::BootMode::External);
        pcm_mode
    } else if let Some(step) = durable_step {
        // The step rides above init's mode byte; a step that would lose its
        // high bits there would silently run a different step.
        if step > absd_kernel::program::INIT_STEP_MAX {
            serial_write("DURABLE STEP OUT OF RANGE\n");
            exit_qemu(1);
        }
        sched::set_boot_mode(sched::BootMode::Durable);
        // `fsd`: the file server holds the block handle and the worker gets
        // channels to it instead (docs/PROCESS-STARTUP.md, "File server").
        // `served`: the same composition with a lifecycle of its own (no
        // worker deadline; init ends the boot when the worker asks). Init
        // owns that policy; the kernel only forwards the word.
        let fsd = has_option(multiboot_info, total_size as usize, b"fsd");
        let served = has_option(multiboot_info, total_size as usize, b"served");
        let fsd_exit_test =
            has_option(multiboot_info, total_size as usize, b"served-fsd-exit-test");
        // The hang fixture is the exit fixture's sibling: the file server
        // gets one fixed control argument and init's liveness judgment, not
        // an exit, must end the generation (docs/service-lifecycle-20261008/
        // LIVENESS.md). Both are local VM qualification modes.
        let fsd_hang_test =
            has_option(multiboot_info, total_size as usize, b"served-fsd-hang-test");
        if (fsd_exit_test || fsd_hang_test) && !served {
            serial_write("FSD FIXTURE NEEDS served\n");
            exit_qemu(1);
        }
        if fsd_exit_test && fsd_hang_test {
            serial_write("FSD FIXTURES ARE EXCLUSIVE\n");
            exit_qemu(1);
        }
        if served && !fsd {
            serial_write("SERVED BOOT NEEDS fsd\n");
            exit_qemu(1);
        }
        let mode = if served {
            if fsd_exit_test {
                absd_kernel::program::INIT_MODE_SERVED_FSD_EXIT_TEST
            } else if fsd_hang_test {
                absd_kernel::program::INIT_MODE_SERVED_FSD_HANG_TEST
            } else {
                absd_kernel::program::INIT_MODE_SERVED_FSD
            }
        } else if fsd {
            absd_kernel::program::INIT_MODE_DURABLE_FSD
        } else {
            absd_kernel::program::INIT_MODE_DURABLE
        };
        // A served boot's file server decides writable recovery from the
        // fence (docs/STORAGE-STALE-WRITE-FENCE.md); init forwards it.
        let fence = if served {
            block::fence().word()
        } else {
            absd_kernel::program::INIT_FENCE_NONE
        };
        absd_kernel::program::init_with_fence(absd_kernel::program::init_arg(mode, step), fence)
    } else if block_probe {
        sched::set_boot_mode(sched::BootMode::Durable);
        absd_kernel::program::INIT_MODE_BLOCK_PROBE
    } else if net_probe {
        sched::set_boot_mode(sched::BootMode::NetProbe);
        absd_kernel::program::init_arg(
            absd_kernel::program::INIT_MODE_NET_PROBE,
            match (ring_fault, tx_hold) {
                (true, _) => 1,
                (false, Some(e1000::TxHold::Release)) => 2,
                (false, Some(e1000::TxHold::Stuck)) => 3,
                (false, None) => 0,
            },
        )
    } else if external_live {
        sched::set_boot_mode(sched::BootMode::External);
        absd_kernel::program::INIT_MODE_EXTERNAL_LIVE
    } else if external {
        sched::set_boot_mode(sched::BootMode::External);
        absd_kernel::program::INIT_MODE_EXTERNAL
    } else if shell {
        sched::set_boot_mode(sched::BootMode::Shell);
        absd_kernel::program::init_arg(
            absd_kernel::program::INIT_MODE_SHELL,
            u64::from(usb_console_test),
        )
    } else if fuzz {
        #[cfg(feature = "test-init")]
        {
            sched::set_boot_mode(sched::BootMode::Fuzz);
            absd_kernel::program::INIT_MODE_FUZZ
        }
        #[cfg(not(feature = "test-init"))]
        {
            serial_write("INIT PROFILE REFUSED startup mode\n");
            exit_qemu(1);
        }
    } else if has_command_line(multiboot_info, total_size as usize, b"rt-class") {
        #[cfg(feature = "test-init")]
        {
            sched::set_boot_mode(sched::BootMode::RtClass);
            absd_kernel::program::INIT_MODE_RT_CLASS
        }
        #[cfg(not(feature = "test-init"))]
        {
            serial_write("INIT PROFILE REFUSED startup mode\n");
            exit_qemu(1);
        }
    } else if has_command_line(multiboot_info, total_size as usize, b"rt-test") {
        #[cfg(feature = "test-init")]
        {
            sched::set_boot_mode(sched::BootMode::RtTest);
            absd_kernel::program::INIT_MODE_RT_TEST
        }
        #[cfg(not(feature = "test-init"))]
        {
            serial_write("INIT PROFILE REFUSED startup mode\n");
            exit_qemu(1);
        }
    } else if has_command_line(multiboot_info, total_size as usize, b"smp-lifecycle") {
        #[cfg(feature = "test-init")]
        {
            if !kernel_only_ap {
                serial_write("SMP LIFECYCLE REQUIRES KERNEL-ONLY AP\n");
                exit_qemu(1);
            }
            #[cfg(feature = "test-init")]
            smp_fixture::install();
            sched::set_boot_mode(sched::BootMode::SmpLifecycle);
            absd_kernel::program::INIT_MODE_SMP_LIFECYCLE
        }
        #[cfg(not(feature = "test-init"))]
        {
            serial_write("INIT PROFILE REFUSED startup mode\n");
            exit_qemu(1);
        }
    } else if has_command_line(multiboot_info, total_size as usize, b"smp-created-stop") {
        #[cfg(feature = "test-init")]
        {
            if !kernel_only_ap {
                serial_write("SMP CREATED STOP REQUIRES KERNEL-ONLY AP\n");
                exit_qemu(1);
            }
            #[cfg(feature = "test-init")]
            smp_fixture::install_created_stop();
            sched::set_boot_mode(sched::BootMode::SmpCreatedStop);
            absd_kernel::program::INIT_MODE_SMP_CREATED_STOP
        }
        #[cfg(not(feature = "test-init"))]
        {
            serial_write("INIT PROFILE REFUSED startup mode\n");
            exit_qemu(1);
        }
    } else if fpu_test {
        #[cfg(feature = "test-init")]
        {
            sched::set_boot_mode(sched::BootMode::FpuTest);
            absd_kernel::program::INIT_MODE_FPU_TEST
        }
        #[cfg(not(feature = "test-init"))]
        {
            // Recognize the option only to refuse it, never fall back to suite.
            serial_write("INIT PROFILE REFUSED startup mode\n");
            exit_qemu(1);
        }
    } else if hostile {
        #[cfg(feature = "test-init")]
        {
            sched::set_boot_mode(sched::BootMode::Hostile);
            absd_kernel::program::INIT_MODE_HOSTILE
        }
        #[cfg(not(feature = "test-init"))]
        {
            serial_write("INIT PROFILE REFUSED startup mode\n");
            exit_qemu(1);
        }
    } else if has_command_line(multiboot_info, total_size as usize, b"machine-recover-test") {
        absd_kernel::program::INIT_MODE_MACHINE_RECOVER_TEST
    } else if user_test {
        // SMP_USER replaces init below; this word is never passed or admitted.
        absd_kernel::program::INIT_MODE_SUITE
    } else {
        // No explicit startup mode: test-init keeps the suite for every such
        // line; production starts the authority-free console shell only for
        // an exactly empty line and refuses unknown, fall-through, explicit
        // `suite`, absent and malformed lines (docs/INIT-TEST-SEPARATION.md).
        use absd_kernel::boot_line::{DefaultStart, default_start};
        match default_start(
            boot_line(multiboot_info, total_size as usize),
            cfg!(feature = "test-init"),
        ) {
            DefaultStart::Suite => absd_kernel::program::INIT_MODE_SUITE,
            DefaultStart::Shell => {
                sched::set_boot_mode(sched::BootMode::Shell);
                absd_kernel::program::init_arg(absd_kernel::program::INIT_MODE_SHELL, 0)
            }
            DefaultStart::Refuse => {
                serial_write("INIT PROFILE REFUSED startup mode\n");
                exit_qemu(1);
            }
        }
    };
    if !user_test && !absd_kernel::init_profile::accepts(init_mode, cfg!(feature = "test-init")) {
        serial_write("INIT PROFILE REFUSED startup mode\n");
        exit_qemu(1);
    }
    unsafe {
        if !startup_pressure {
            sched::init();
        }
        let target_before_probe = block::maintenance_target_live();
        if !startup_pressure && !sched::exhaustion_test(&kernel_creator, INIT_PROGRAM) {
            exit_qemu(1);
        }
        serial_write("SPAWN EXHAUSTION OK\n");
        // The construction probe receives no root grant, so a published
        // target is still init's to receive: the same identity, and the
        // registry still resolving it (not retired). A boot that lost it
        // here would start init without the inspection it was booted for.
        if target_before_probe.is_some() {
            if block::maintenance_target_live() == target_before_probe {
                serial_write("MAINTENANCE TARGET HELD stage=self-tests\n");
            } else {
                serial_write("MAINTENANCE TARGET LOST stage=self-tests\n");
                exit_qemu(1);
            }
        }
        smp_operator::begin_users();
        #[cfg(feature = "frame-admission-v0")]
        if !user_test
            && matches!(
                absd_kernel::program::init_mode(init_mode),
                absd_kernel::program::INIT_MODE_SERVED_FSD
                    | absd_kernel::program::INIT_MODE_SERVED_FSD_EXIT_TEST
                    | absd_kernel::program::INIT_MODE_SERVED_FSD_HANG_TEST
            )
        {
            let usable = usable_bytes.expect("validated memory map");
            let total: u64 = env!("ABSD_SERVED_TOTAL_FRAMES")
                .parse()
                .expect("build budget");
            let minimum =
                absd_kernel::frame_admission::served_boot_minimum(vm::frames(), usable, total)
                    .expect("bounded physical memory and service budgets");
            if usable < minimum {
                serial_write("SERVED FRAME BOOT REFUSED reason=ram_below_minimum usable_bytes=");
                serial_decimal(usable);
                serial_write(" minimum_bytes=");
                serial_decimal(minimum);
                serial_write("\n");
                exit_qemu(1);
            }
        }
        // The one spawn the kernel's root grants go to: init, or the
        // controller that stands in for it in the SMP user test.
        let init_result = sched::spawn_with(
            if user_test {
                absd_kernel::program::SMP_USER as usize
            } else {
                INIT_PROGRAM
            },
            kernel_creator.child_right(),
            None,
            if user_test {
                smp_user::controller_role()
            } else {
                init_mode
            },
            absd_kernel::init_entry::RootGrants::Granted,
            absd_kernel::process::SpawnBinding::Inherit,
        );
        let init_pid = match init_result {
            Ok(pid) => pid,
            Err(error) => {
                serial_write("INIT SPAWN FAILED: ");
                let _ = write!(Serial, "{error:?}");
                serial_write("\n");
                exit_qemu(1);
            }
        };
        #[cfg(feature = "frame-admission-v0")]
        if !user_test
            && matches!(
                absd_kernel::program::init_mode(init_mode),
                absd_kernel::program::INIT_MODE_SERVED_FSD
                    | absd_kernel::program::INIT_MODE_SERVED_FSD_EXIT_TEST
                    | absd_kernel::program::INIT_MODE_SERVED_FSD_HANG_TEST
            )
        {
            syscalls::designate_frame_bootstrap(init_pid);
        }
        if !user_test {
            sched::table().register_keyboard_init(init_pid);
        }
        let init_index = sched::table().slot_of(init_pid).expect("constructed init");
        sched::table().grant_bootstrap_execute_memory(init_index);
        sched::activate_spawn(init_pid);
        #[cfg(feature = "test-init")]
        if sched::boot_mode() == sched::BootMode::SmpLifecycle {
            smp_fixture::stopped_pipe_wake_control(&kernel_creator);
        }
        serial_write("PROCESS MODEL OK\n");
        if user_pressure {
            if smp_app_pressure::enabled() {
                for role in 200..200 + smp_app_pressure::reservation() {
                    sched::spawn_with_arg(
                        absd_kernel::program::SMP_USER as usize,
                        kernel_creator.child_right(),
                        role,
                        absd_kernel::init_entry::RootGrants::Withheld,
                    )
                    .expect("multicore AP pressure fixture");
                }
            } else {
                sched::spawn_with_arg(
                    absd_kernel::program::SMP_USER as usize,
                    kernel_creator.child_right(),
                    31,
                    absd_kernel::init_entry::RootGrants::Withheld,
                )
                .expect("AP pressure fixture");
                if ap_preempt {
                    sched::spawn_with_arg(
                        absd_kernel::program::SMP_USER as usize,
                        kernel_creator.child_right(),
                        45,
                        absd_kernel::init_entry::RootGrants::Withheld,
                    )
                    .expect("AP preemptible pressure fixture");
                }
            }
        }
        if (smp_operator::enabled() || user_test || user_pressure) && !startup_pressure && !bench_up
        {
            ap::start_user_scheduler();
            smp_operator::wait_ready();
            smp_app_pressure::calibrate_before_users();
        }
        sched::start()
    }
}

/// Probes the e1000 and reports it. A NIC that is absent or refused is
/// reported by name and the boot goes on without one: nothing is granted.
/// A NIC whose link is down is granted all the same and reported as such.
#[cfg_attr(not(feature = "fault-qualification"), allow(unused_variables))]
fn probe_nic(inject_ring_fault: bool, tx_hold: Option<e1000::TxHold>) {
    match nic_device::probe() {
        Ok(identity) => {
            let function = identity.pci;
            serial_write("NIC CONTROLLER pci=");
            serial::hex_digits(u64::from(function.bus), 2);
            serial_write(":");
            serial::hex_digits(u64::from(function.device), 2);
            serial_write(".");
            serial::hex_digits(u64::from(function.function), 1);
            serial_write(" vendor=");
            serial::hex_digits(u64::from(pci::ids(function).0), 4);
            serial_write(" device=");
            serial::hex_digits(u64::from(pci::ids(function).1), 4);
            serial_write(" mac=");
            for (index, byte) in identity.mac.iter().enumerate() {
                if index > 0 {
                    serial_write(":");
                }
                serial::hex_digits(u64::from(*byte), 2);
            }
            serial_write("\n");
            serial_write(if nic_device::link_up() {
                "NETWORK LINK OK rx_descriptors="
            } else {
                "NIC LINK DOWN AT PROBE rx_descriptors="
            });
            let (rx_descriptors, tx_descriptors, buffer_bytes) = nic_device::geometry();
            serial_decimal(rx_descriptors as u64);
            serial_write(" tx_descriptors=");
            serial_decimal(tx_descriptors as u64);
            serial_write(" buffer_bytes=");
            serial_decimal(buffer_bytes as u64);
            serial_write("\n");
            #[cfg(feature = "fault-qualification")]
            if inject_ring_fault && let Some(head) = nic_device::inject_rx_head_fault() {
                serial_write("NIC RING FAULT INJECTED rdh=");
                serial_decimal(u64::from(head));
                serial_write("\n");
            }
            #[cfg(feature = "fault-qualification")]
            if let Some(mode) = tx_hold
                && nic_device::arm_tx_hold(mode)
            {
                serial_write(match mode {
                    e1000::TxHold::Release => "NIC TX HOLD FIXTURE ARMED mode=release kind=tctl\n",
                    e1000::TxHold::Stuck => "NIC TX HOLD FIXTURE ARMED mode=stuck kind=tctl\n",
                });
            }
        }
        Err(error) => {
            serial_write("NIC UNAVAILABLE ");
            let _ = write!(Serial, "{error:?}");
            serial_write("\n");
        }
    }
}

fn load_memory_map(info: *const u8, total_size: usize, frames: &mut FrameAllocator) -> Option<u64> {
    let mut usable_bytes = 0u64;
    // Multiboot2 tags begin after the 8-byte fixed header and are eight-byte
    // aligned. Map tag type 6 carries available physical regions (type 1).
    let mut offset = 8usize;
    while offset.checked_add(8).is_some_and(|end| end <= total_size) {
        let tag = unsafe { info.add(offset) };
        let kind = unsafe { core::ptr::read_unaligned(tag.cast::<u32>()) };
        let size = unsafe { core::ptr::read_unaligned(tag.add(4).cast::<u32>()) } as usize;
        if kind == 0 {
            return (frames.free_frames() != 0).then_some(usable_bytes);
        }
        if size < 8 || offset.checked_add(size).is_none_or(|end| end > total_size) {
            return None;
        }
        if kind == 6 && size >= 16 {
            let entry_size =
                unsafe { core::ptr::read_unaligned(tag.add(8).cast::<u32>()) } as usize;
            if entry_size < 24 || !(size - 16).is_multiple_of(entry_size) {
                return None;
            }
            let mut entry = 16usize;
            while entry < size {
                let row = unsafe { tag.add(entry) };
                let base = unsafe { core::ptr::read_unaligned(row.cast::<u64>()) };
                let length = unsafe { core::ptr::read_unaligned(row.add(8).cast::<u64>()) };
                let entry_kind = unsafe { core::ptr::read_unaligned(row.add(16).cast::<u32>()) };
                if entry_kind == 1 {
                    let end = base.checked_add(length)?;
                    usable_bytes = usable_bytes.checked_add(length)?;
                    whole_ram::add_usable(frames, base, end);
                }
                entry += entry_size;
            }
        }
        offset += (size + 7) & !7;
    }
    None
}

/// Admit only the fixed SIPI page after host-tested handoff/range checks.
/// The allocator reserves the entire first MiB independently of this RAM proof.
fn validated_ap_page(info: *const u8, total_size: usize) -> Option<ap::ValidatedLowPage> {
    unsafe extern "C" {
        static __kernel_start: u8;
        static __kernel_end: u8;
    }
    let ebda = unsafe { core::ptr::read_unaligned(0x40eu64 as *const u16) };
    let bytes = unsafe { core::slice::from_raw_parts(info, total_size) };
    match absd_kernel::ap_page::validate(
        bytes,
        info as u64,
        (
            core::ptr::addr_of!(__kernel_start) as u64,
            core::ptr::addr_of!(__kernel_end) as u64,
        ),
        ebda,
    ) {
        Ok(page) => Some(unsafe { ap::ValidatedLowPage::from_verified_multiboot_page(page) }),
        Err(reason) => {
            serial_write("SMP AP LOW PAGE DETAIL reason=");
            serial_write(reason);
            serial_write("\n");
            None
        }
    }
}

/// All device and framebuffer MMIO mappings precede this boundary. AP code
/// shares the boot PDPT, so this gate adds only the LAPIC mapping before SIPI
/// and admits no later shared page-table edit in the controlled VM.
fn start_kernel_only_ap(info: *const u8, total_size: usize) {
    kernel_lock::assert_held(kernel_lock::BSP);
    #[cfg(feature = "memory-object-experiment")]
    crate::syscalls::memory_object::application_processor_admitted();
    let Some(page) = validated_ap_page(info, total_size) else {
        serial_write("SMP AP LOW PAGE REFUSED\n");
        exit_qemu(1);
    };
    if core::arch::x86_64::__cpuid(1).edx & (1 << 9) == 0 {
        serial_write("SMP APIC ABSENT\n");
        exit_qemu(1);
    }
    let (low, high): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") 0x1bu32, out("eax") low, out("edx") high, options(nomem, nostack));
    }
    let apic_base = (u64::from(high) << 32) | u64::from(low);
    if apic_base & (1 << 11) == 0 || apic_base & (1 << 10) != 0 {
        serial_write("SMP XAPIC REFUSED\n");
        exit_qemu(1);
    }
    let physical = apic_base & 0x000f_ffff_ffff_f000;
    let virt = match mmio::map(physical, 4096, mmio::Cache::Uncached) {
        Ok(virt) => virt,
        Err(_) => {
            serial_write("SMP LAPIC MAP REFUSED\n");
            exit_qemu(1);
        }
    };
    for id in 1..cpu::count() {
        kernel_lock::register_kernel_only_ap(id as u8);
    }
    mmio::freeze();
    ap::configure(page, virt);
    ap::start_kernel_only();
    // Every AP is online and has retired the trampoline page.
    kernel_map::after_ap_start(unsafe { vm::frames() });
    modern_smp::topology_online();
    serial_write("SMP AP KERNEL ONLY ONLINE\n");
    if !smp_operator::enabled() {
        smp_fixture::qualify_wait_sites();
    }
}

fn reserve_boot_owned_memory(
    info: *const u8,
    total_size: usize,
    frames: &mut FrameAllocator,
) -> bool {
    unsafe extern "C" {
        static __kernel_start: u8;
        static __kernel_end: u8;
    }
    let kernel_start = core::ptr::addr_of!(__kernel_start) as u64;
    let kernel_end = core::ptr::addr_of!(__kernel_end) as u64;
    frames.reserve(0, 0x10_0000)
        && frames.reserve(kernel_start, kernel_end)
        && frames.reserve(info as u64, (info as u64).saturating_add(total_size as u64))
}

fn inspect_paging_primitives(frame: Frame) {
    // Construct and inspect a PML4-style entry only; the Multiboot trampoline
    // continues to own the active identity mapping until a later milestone.
    let entry = PageTableEntry::new(frame, ENTRY_PRESENT | ENTRY_WRITABLE);
    let probe = Page::containing(0xffff_8000_0000_0000);
    serial_write("paging probe pml4 index: ");
    serial_hex(probe.pml4_index() as u64);
    serial_write("\n");
    serial_write("paging entry frame: ");
    serial_hex(entry.frame().start_address());
    serial_write("\n");
}

use vm::{ADDRESS_MASK, PAGE_TABLE_ENTRIES};
const HUGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
const HUGE_PAGE: u64 = 1 << 7;
const HUGE_ADDRESS_MASK: u64 = 0x000f_ffff_ffe0_0000;
/// A page of the two boot paging diagnostics: writable data, never
/// executable, like the leaf it temporarily replaces.
const DIAGNOSTIC_PAGE: u64 = ENTRY_PRESENT | ENTRY_WRITABLE | (1 << 63);
const PAGE_TEST_ADDRESS: u64 = 0x2000_0000;
const PAGE_TEST_VALUE: u64 = 0x4153_4244_5041_4745;
const HEAP_TEST_ADDRESS: u64 = 0x2020_0000;

fn page_map_roundtrip(frames: &mut FrameAllocator, backing: Frame) -> bool {
    let Some(table_frame) = frames.allocate(FrameOwner::Kernel) else {
        return false;
    };
    unsafe extern "C" {
        static boot_pml4: u8;
    }
    unsafe {
        let pml4 = core::ptr::addr_of!(boot_pml4) as *mut u64;
        let pml4_index = ((PAGE_TEST_ADDRESS >> 39) & 0x1ff) as usize;
        let pdpt_frame = core::ptr::read_volatile(pml4.add(pml4_index)) & ADDRESS_MASK;
        if pdpt_frame == 0 {
            return false;
        }
        let pdpt = pdpt_frame as *mut u64;
        let pdpt_index = ((PAGE_TEST_ADDRESS >> 30) & 0x1ff) as usize;
        let pd_frame = core::ptr::read_volatile(pdpt.add(pdpt_index)) & ADDRESS_MASK;
        if pd_frame == 0 {
            return false;
        }
        let pd = pd_frame as *mut u64;
        let pd_index = ((PAGE_TEST_ADDRESS >> 21) & 0x1ff) as usize;
        let original_pde = core::ptr::read_volatile(pd.add(pd_index));
        if original_pde & (ENTRY_PRESENT | HUGE_PAGE) != (ENTRY_PRESENT | HUGE_PAGE) {
            return false;
        }
        let table = table_frame.start_address() as *mut u64;
        for index in 0..PAGE_TABLE_ENTRIES {
            core::ptr::write_volatile(table.add(index), 0);
        }
        let huge_base = original_pde & HUGE_ADDRESS_MASK;
        for index in 0..PAGE_TABLE_ENTRIES {
            core::ptr::write_volatile(
                table.add(index),
                (huge_base + index as u64 * 4096) | DIAGNOSTIC_PAGE,
            );
        }
        let page_index = ((PAGE_TEST_ADDRESS & (HUGE_PAGE_SIZE - 1)) / 4096) as usize;
        core::ptr::write_volatile(
            table.add(page_index),
            backing.start_address() | DIAGNOSTIC_PAGE,
        );
        core::ptr::write_volatile(
            pd.add(pd_index),
            table_frame.start_address() | ENTRY_PRESENT | ENTRY_WRITABLE,
        );
        invalidate_page(PAGE_TEST_ADDRESS);
        // The alias rule holds while the diagnostic mapping is installed.
        kernel_map::verify(frames);
        core::ptr::write_volatile(PAGE_TEST_ADDRESS as *mut u64, PAGE_TEST_VALUE);
        let read_back = core::ptr::read_volatile(PAGE_TEST_ADDRESS as *const u64);
        core::ptr::write_volatile(table.add(page_index), 0);
        invalidate_page(PAGE_TEST_ADDRESS);
        let unmapped = core::ptr::read_volatile(table.add(page_index)) == 0;
        core::ptr::write_volatile(pd.add(pd_index), original_pde);
        invalidate_page(PAGE_TEST_ADDRESS);
        read_back == PAGE_TEST_VALUE
            && unmapped
            && frames.free(table_frame, FrameOwner::Kernel).is_ok()
    }
}

fn heap_roundtrip(frames: &mut FrameAllocator) -> bool {
    let Some(backing) = frames.allocate(FrameOwner::Kernel) else {
        return false;
    };
    let Some(table_frame) = frames.allocate(FrameOwner::Kernel) else {
        return false;
    };
    unsafe extern "C" {
        static boot_pml4: u8;
    }
    unsafe {
        let pml4 = core::ptr::addr_of!(boot_pml4) as *mut u64;
        let pml4_index = ((HEAP_TEST_ADDRESS >> 39) & 0x1ff) as usize;
        let pdpt_frame = core::ptr::read_volatile(pml4.add(pml4_index)) & ADDRESS_MASK;
        if pdpt_frame == 0 {
            return false;
        }
        let pdpt = pdpt_frame as *mut u64;
        let pdpt_index = ((HEAP_TEST_ADDRESS >> 30) & 0x1ff) as usize;
        let pd_frame = core::ptr::read_volatile(pdpt.add(pdpt_index)) & ADDRESS_MASK;
        if pd_frame == 0 {
            return false;
        }
        let pd = pd_frame as *mut u64;
        let pd_index = ((HEAP_TEST_ADDRESS >> 21) & 0x1ff) as usize;
        let original_pde = core::ptr::read_volatile(pd.add(pd_index));
        if original_pde & (ENTRY_PRESENT | HUGE_PAGE) != (ENTRY_PRESENT | HUGE_PAGE) {
            return false;
        }
        let table = table_frame.start_address() as *mut u64;
        for index in 0..PAGE_TABLE_ENTRIES {
            core::ptr::write_volatile(table.add(index), 0);
        }
        let huge_base = original_pde & HUGE_ADDRESS_MASK;
        for index in 0..PAGE_TABLE_ENTRIES {
            core::ptr::write_volatile(
                table.add(index),
                (huge_base + index as u64 * 4096) | DIAGNOSTIC_PAGE,
            );
        }
        let page_index = ((HEAP_TEST_ADDRESS & (HUGE_PAGE_SIZE - 1)) / 4096) as usize;
        core::ptr::write_volatile(
            table.add(page_index),
            backing.start_address() | DIAGNOSTIC_PAGE,
        );
        core::ptr::write_volatile(
            pd.add(pd_index),
            table_frame.start_address() | ENTRY_PRESENT | ENTRY_WRITABLE,
        );
        invalidate_page(HEAP_TEST_ADDRESS);
        kernel_map::verify(frames);
        let mut heap = TinyHeap::new(HEAP_TEST_ADDRESS as usize, 4096);
        let success = match heap.allocate(64, 16) {
            Some(first) => {
                core::ptr::write_volatile(first.cast::<u64>(), 0x4845_4150_5445_5354);
                let retained =
                    core::ptr::read_volatile(first.cast::<u64>()) == 0x4845_4150_5445_5354;
                let freed = heap.free(first, 64);
                let reused = heap.allocate(64, 16).is_some_and(|second| second == first);
                retained && freed && reused
            }
            None => false,
        };
        core::ptr::write_volatile(table.add(page_index), 0);
        invalidate_page(HEAP_TEST_ADDRESS);
        let unmapped = core::ptr::read_volatile(table.add(page_index)) == 0;
        core::ptr::write_volatile(pd.add(pd_index), original_pde);
        invalidate_page(HEAP_TEST_ADDRESS);
        success
            && unmapped
            && frames.free(backing, FrameOwner::Kernel).is_ok()
            && frames.free(table_frame, FrameOwner::Kernel).is_ok()
    }
}

pub(crate) unsafe fn set_kernel_stack(stack_top: u64) {
    cpu::set_tss_rsp0(stack_top);
}

pub(crate) fn invalidate_page(address: u64) {
    unsafe {
        asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags));
    }
}

/// Orders the instruction stream after runtime code/permission changes.
/// x86-64 needs no explicit cache clean for coherent data/instruction caches.
#[cfg(feature = "memory-object-experiment")]
pub(crate) fn synchronize_instructions() {
    unsafe {
        asm!(
            "push rbx",
            "xor eax, eax",
            "cpuid",
            "pop rbx",
            out("eax") _,
            out("ecx") _,
            out("edx") _,
        );
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    low: u16,
    selector: u16,
    options: u16,
    middle: u16,
    high: u32,
    reserved: u32,
}
impl IdtEntry {
    const EMPTY: Self = Self {
        low: 0,
        selector: 0,
        options: 0,
        middle: 0,
        high: 0,
        reserved: 0,
    };
    const fn handler(address: u64, ist: u16) -> Self {
        Self {
            low: address as u16,
            selector: 0x08,
            options: interrupt_gate_options(ist),
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            reserved: 0,
        }
    }
    const fn user_handler(address: u64) -> Self {
        Self {
            low: address as u16,
            selector: 0x08,
            options: 0xee00,
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            reserved: 0,
        }
    }
}
#[repr(C, packed)]
struct Idtr {
    limit: u16,
    base: u64,
}
static mut IDT: [IdtEntry; 256] = [IdtEntry::EMPTY; 256];

/// Maps the kernel's PML4 entry 0 a second time, supervisor-only, at the
/// alias slot of the boot root. Both entries name the one boot PDPT, so later
/// direct-map and MMIO additions appear under the alias without further work.
/// `vm::create` and `vm::create_low` give every process root the same slot.
#[cfg(feature = "low-region")]
fn install_kernel_alias() {
    unsafe extern "C" {
        static mut boot_pml4: [u64; 512];
    }
    unsafe {
        // A global or PCID-tagged kernel translation would outlive the root
        // switch and be used for a low-base process's own addresses.
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nostack, preserves_flags));
        assert!(cr4 & (1 << 7 | 1 << 17) == 0, "CR4.PGE or CR4.PCIDE set");
        let root = core::ptr::addr_of_mut!(boot_pml4);
        let kernel = core::ptr::read_volatile(root.cast::<u64>());
        assert!(kernel & 1 != 0 && kernel & 4 == 0, "boot PML4 entry 0");
        core::ptr::write_volatile(
            root.cast::<u64>()
                .add(absd_kernel::layout::KERNEL_ALIAS_SLOT),
            kernel,
        );
        asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags));
    }
}

fn exercise_idt() -> bool {
    unsafe extern "C" {
        static breakpoint_stub: u8;
        static page_fault_stub: u8;
        static double_fault_stub: u8;
        static nmi_stub: u8;
        static machine_check_stub: u8;
        static timer_stub: u8;
        static syscall_stub: u8;
        static exception_stub_table: [u64; 32];
        static spurious_interrupt_stub: u8;
        static serial_stub: u8;
        static block_stub: u8;
        static bsp_ap_ack_stub: u8;
        static xhci_interrupt_stub: u8;
        static bsp_user_stop_stub: u8;
    }
    unsafe {
        let idt = core::ptr::addr_of_mut!(IDT);
        // Every CPU exception gets a gate so a ring-3 fault of any kind is
        // reported to the process instead of escalating to a double fault.
        for (vector, stub) in exception_stub_table.iter().enumerate() {
            core::ptr::write(
                (*idt).get_unchecked_mut(vector),
                IdtEntry::handler(*stub, 0),
            );
        }
        core::ptr::write(
            (*idt).get_unchecked_mut(3),
            IdtEntry::handler(core::ptr::addr_of!(breakpoint_stub) as u64, 0),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(14),
            IdtEntry::handler(core::ptr::addr_of!(page_fault_stub) as u64, 0),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(8),
            IdtEntry::handler(
                core::ptr::addr_of!(double_fault_stub) as u64,
                DOUBLE_FAULT_IST,
            ),
        );
        // Neither honours the interrupt flag, so neither may trust RSP.
        core::ptr::write(
            (*idt).get_unchecked_mut(2),
            IdtEntry::handler(core::ptr::addr_of!(nmi_stub) as u64, NMI_IST),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(18),
            IdtEntry::handler(
                core::ptr::addr_of!(machine_check_stub) as u64,
                MACHINE_CHECK_IST,
            ),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::PIT)),
            IdtEntry::handler(core::ptr::addr_of!(timer_stub) as u64, 0),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::SERIAL)),
            IdtEntry::handler(core::ptr::addr_of!(serial_stub) as u64, 0),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::BLOCK)),
            IdtEntry::handler(core::ptr::addr_of!(block_stub) as u64, 0),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::USB)),
            IdtEntry::handler(core::ptr::addr_of!(xhci_interrupt_stub) as u64, 0),
        );
        #[cfg(feature = "udev-experiment")]
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::UDEV)),
            IdtEntry::handler(syscalls::udev::interrupt_stub_address(), 0),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::BSP_ACK)),
            IdtEntry::handler(core::ptr::addr_of!(bsp_ap_ack_stub) as u64, 0),
        );
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::BSP_STOP)),
            IdtEntry::handler(core::ptr::addr_of!(bsp_user_stop_stub) as u64, 0),
        );
        for vector in [
            vectors::PIC_SPURIOUS_MASTER,
            vectors::PIC_SPURIOUS_SLAVE,
            vectors::APIC_SPURIOUS,
        ] {
            core::ptr::write(
                (*idt).get_unchecked_mut(usize::from(vector)),
                IdtEntry::handler(core::ptr::addr_of!(spurious_interrupt_stub) as u64, 0),
            );
        }
        core::ptr::write(
            (*idt).get_unchecked_mut(usize::from(vectors::SYSCALL)),
            IdtEntry::user_handler(core::ptr::addr_of!(syscall_stub) as u64),
        );
        // Low-region kernel: every gate goes through its alias thunk, and
        // the table itself is named through the alias.
        #[cfg(feature = "low-region")]
        let base = {
            unsafe extern "C" {
                static split_entry_thunks: u8;
                static mut split_entry_targets: [u64; 256];
            }
            let alias = absd_kernel::layout::KERNEL_ALIAS_BASE;
            let thunks = core::ptr::addr_of!(split_entry_thunks) as u64;
            let targets = core::ptr::addr_of_mut!(split_entry_targets);
            for vector in 0..256 {
                let entry = (*idt).get_unchecked_mut(vector);
                if entry.selector == 0 {
                    continue;
                }
                (*targets)[vector] = u64::from(entry.low)
                    | u64::from(entry.middle) << 16
                    | u64::from(entry.high) << 32;
                // NMI and machine check keep their own IST entries
                // (`cpu::install_tss_and_gdt` names those stacks through
                // the alias), so one arriving in the instructions after
                // SYSCALL, where RSP is still the process's, has a stack.
                let thunk = thunks + 64 * vector as u64 + alias;
                entry.low = thunk as u16;
                entry.middle = (thunk >> 16) as u16;
                entry.high = (thunk >> 32) as u32;
            }
            idt as u64 + alias
        };
        #[cfg(not(feature = "low-region"))]
        let base = idt as u64;
        let descriptor = Idtr {
            limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
            base,
        };
        asm!("lidt [{}]", in(reg) &raw const descriptor, options(readonly, nostack, preserves_flags));
        cpu::clear_breakpoint_seen();
        asm!("int3", options(preserves_flags));
        cpu::breakpoint_seen()
            && cpu::probe_fault_stack(cpu::FaultStack::Nmi)
            && cpu::probe_fault_stack(cpu::FaultStack::MachineCheck)
    }
}

/// This observation covers the BSP bootstrap through ACPI, not task stacks
/// or future boot paths. A paint scan measures touched bytes, not an exact
/// maximum RSP depth; retain a separate 2 KiB qualification margin.
/// The AMD-Vi boots (`amdvi-enforce-test`, `amdvi-oracle=1`; #111): ACPI
/// discovery (firmware tables and the IOMMU function's own identity), then
/// the AMD-Vi path, which never returns. Reached right after memory and
/// paging work, before any timer, driver or device-state output.
fn amdvi_boot_entry(multiboot_info: *const u8, total_size: usize, kernel_only_ap: bool) -> ! {
    acpi_boot::report(
        multiboot_info,
        total_size,
        acpi_boot::SmpView {
            active: kernel_only_ap,
            assumed_cpus: cpu::count(),
        },
        false,
        false,
    );
    report_boot_stack();
    // The AMD-Vi boots read through the AHCI backend at device LBAs and
    // never establish a partition (docs/hardware/GPT-PARTITION.md).
    if option_value(multiboot_info, total_size, b"block-partition=").is_some() {
        serial_write("AMDVI BOOT REFUSED: block-partition is not supported here\n");
        exit_qemu(1);
    }
    // #123: `ahci-disk=SERIAL` (or `ahci-write=SERIAL`) makes the AHCI
    // controller at 00:07.0 the second target; without either, nothing
    // changes.
    let ahci = absd_kernel::ahci_command::select(
        option_value(multiboot_info, total_size, b"ahci-disk="),
        option_value(multiboot_info, total_size, b"ahci-write="),
        block::WRITES_BUILT,
    );
    if has_command_line(multiboot_info, total_size, b"amdvi-enforce-test") {
        amdvi_hw::enforce_test(ahci);
    }
    amdvi_hw::oracle(ahci);
}

fn report_boot_stack() {
    unsafe extern "C" {
        static boot_stack_canary: [u64; 0];
        static boot_stack_bottom: [u64; 0];
        static boot_stack_top: [u64; 0];
    }
    let canary = core::ptr::addr_of!(boot_stack_canary) as usize;
    let bottom = core::ptr::addr_of!(boot_stack_bottom) as usize;
    let top = core::ptr::addr_of!(boot_stack_top) as usize;
    let mut address = canary;
    while address < bottom {
        if unsafe { core::ptr::read_volatile(core::ptr::with_exposed_provenance::<u64>(address)) }
            != 0xa55a_a55a_a55a_a55a
        {
            serial_write("BOOT STACK CANARY FAILED\n");
            exit_qemu(1);
        }
        address += 8;
    }
    let mut untouched = bottom;
    while untouched < top
        && unsafe { core::ptr::read_volatile(core::ptr::with_exposed_provenance::<u64>(untouched)) }
            == 0xa55a_a55a_a55a_a55a
    {
        untouched += 8;
    }
    let margin = untouched - bottom;
    let _ = writeln!(
        Serial,
        "BOOT STACK used={} capacity={} margin={margin} canary={}",
        top - untouched,
        top - bottom,
        bottom - canary
    );
    if margin < 2048 {
        serial_write("BOOT STACK MARGIN FAILED\n");
        exit_qemu(1);
    }
}

fn timer_test() -> u64 {
    unsafe {
        timer_ticks.store(0, core::sync::atomic::Ordering::Relaxed);
        // Remap the legacy PIC away from CPU exceptions. Only IRQ0 (PIT) is
        // unmasked; the second PIC stays masked and its cascade is masked too.
        use serial::outb;
        outb(0x20, 0x11);
        outb(0xa0, 0x11);
        outb(0x21, 32);
        outb(0xa1, 40);
        outb(0x21, 4);
        outb(0xa1, 2);
        outb(0x21, 1);
        outb(0xa1, 1);
        outb(0x21, 0xee); /* IRQ0 (PIT) and IRQ4 (COM1) unmasked */
        outb(0xa1, 0xff);
        serial::enable_input();
        // PIT channel 0, lobyte/hibyte, rate generator, ~1000 Hz.
        outb(0x43, 0x36);
        outb(0x40, 0xa9);
        outb(0x40, 0x04);
        // Spin rather than halt: on hardware whose legacy PIT or PIC never
        // delivers, `hlt` would wait forever with nothing on the screen.
        // The TSC bound turns that into a visible TIMER FAILED.
        let start = core::arch::x86_64::_rdtsc();
        asm!("sti", options(nostack, preserves_flags));
        loop {
            let ticks = timer_ticks.load(core::sync::atomic::Ordering::Relaxed);
            let elapsed = core::arch::x86_64::_rdtsc().wrapping_sub(start);
            if ticks >= 5 || elapsed > TIMER_TSC_BOUND {
                asm!("cli", options(nostack, preserves_flags));
                core::ptr::write_volatile(core::ptr::addr_of_mut!(TIMER_TSC_CYCLES), elapsed);
                return ticks;
            }
            core::hint::spin_loop();
        }
    }
}

/// About five seconds of TSC at 3.4 GHz; far beyond five 1 ms PIT ticks.
const TIMER_TSC_BOUND: u64 = 1 << 34;

/// Clock 6a (docs/clock-contract-20261015 §3): TSC cycles per PIT tick on
/// the boot CPU, measured as `CALIBRATION_PAIRS` pairs of tick edges
/// `CALIBRATION_TICKS` apart, each edge read with an ordered TSC the moment
/// the tick count is seen to change. Interrupts are enabled for the spin
/// (the handler counts the ticks) and disabled again before returning, as
/// `timer_test()` leaves them. With `stall`, the middle pair holds the CPU
/// with interrupts off for `CALIBRATION_STALL_TICKS` ticks after its first
/// edge (the contract's control ii): the PIC latches one tick and loses the
/// rest, so that pair measures too many cycles per counted tick and the
/// spread must widen past the 10 % bound (about 19 % for 20 ticks). A
/// missing edge within the TSC bound ends the step with a reason instead
/// of a hang. The `lfence; rdtsc; lfence` ordering is Intel's; on AMD it
/// holds only where LFENCE is dispatch-serializing, and the difference is
/// tens of cycles against millions per tick.
const CALIBRATION_PAIRS: usize = 5;
const CALIBRATION_TICKS: u64 = 100;
const CALIBRATION_STALL_TICKS: u64 = 20;

fn tsc_ordered() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!("lfence", "rdtsc", "lfence", out("eax") low, out("edx") high, options(nomem, nostack));
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Spins until the tick count reaches `target` (or just changes, when
/// `target` is the current count plus one); returns the count seen and the
/// TSC at that moment.
fn wait_for_tick(target: u64) -> Result<(u64, u64), &'static str> {
    let start = tsc_ordered();
    loop {
        let ticks = timer_ticks.load(core::sync::atomic::Ordering::Relaxed);
        if ticks >= target {
            return Ok((ticks, tsc_ordered()));
        }
        if tsc_ordered().wrapping_sub(start) > TIMER_TSC_BOUND {
            return Err("no-tick-edge-within-tsc-bound");
        }
        core::hint::spin_loop();
    }
}

fn timer_calibration(stall: bool) -> Result<facts::TimerCalibration, &'static str> {
    use core::arch::x86_64::__cpuid;
    let max_basic = __cpuid(0).eax;
    let max_extended = __cpuid(0x8000_0000).eax;
    let available = |leaf: u32| facts::cpuid_leaf_available(max_basic, max_extended, leaf);
    let virtualized = __cpuid(1).ecx & (1 << 31) != 0;
    let cpuid15 = if available(0x15) {
        let leaf = __cpuid(0x15);
        if leaf.eax != 0 && leaf.ebx != 0 {
            facts::Leaf::Present((leaf.ebx, leaf.eax, leaf.ecx))
        } else {
            facts::Leaf::Zero
        }
    } else {
        facts::Leaf::Absent
    };
    let cpuid16_mhz = if available(0x16) {
        match __cpuid(0x16).eax & 0xffff {
            0 => facts::Leaf::Zero,
            mhz => facts::Leaf::Present(mhz),
        }
    } else {
        facts::Leaf::Absent
    };
    let invariant = available(0x8000_0007).then(|| __cpuid(0x8000_0007).edx & (1 << 8) != 0);
    let mut samples = [0u64; CALIBRATION_PAIRS];
    unsafe { asm!("sti", options(nostack, preserves_flags)) };
    let measured = (|| -> Result<(), &'static str> {
        for index in 0..CALIBRATION_PAIRS {
            let now = timer_ticks.load(core::sync::atomic::Ordering::Relaxed);
            let (edge, t0) = wait_for_tick(now + 1)?;
            if stall && index == CALIBRATION_PAIRS / 2 {
                // Hold with interrupts off for a known span of the TSC,
                // estimated from the first pair; the ticks that fall in it
                // are lost, all but the one the PIC latches.
                let hold = samples[0].saturating_mul(CALIBRATION_STALL_TICKS);
                unsafe { asm!("cli", options(nostack, preserves_flags)) };
                while tsc_ordered().wrapping_sub(t0) < hold {
                    core::hint::spin_loop();
                }
                unsafe { asm!("sti", options(nostack, preserves_flags)) };
            }
            let (end, t1) = wait_for_tick(edge + CALIBRATION_TICKS)?;
            let counted = end - edge;
            if counted == 0 {
                return Err("no-ticks-counted");
            }
            samples[index] = t1.wrapping_sub(t0) / counted;
        }
        Ok(())
    })();
    unsafe { asm!("cli", options(nostack, preserves_flags)) };
    measured?;
    let summary = facts::calibration_summary(&mut samples).ok_or("no-samples")?;
    Ok(facts::TimerCalibration {
        tsc_per_tick: summary.median,
        min: summary.min,
        max: summary.max,
        samples: CALIBRATION_PAIRS as u64,
        ticks: CALIBRATION_TICKS,
        tsc_hz: facts::tsc_hz(summary.median),
        virtualized,
        cpuid15,
        cpuid16_mhz,
        invariant,
        fixture_stall: stall,
    })
}

fn print_timer_calibration(calibration: &Result<facts::TimerCalibration, &'static str>) {
    match calibration {
        Ok(c) => {
            let mut buf = [0u8; facts::TIMER_CALIBRATION_LINE_MAX];
            serial_write(
                facts::format_timer_calibration(c, &mut buf)
                    .unwrap_or("TIMER CALIBRATION FAILED reason=format"),
            );
        }
        Err(reason) => {
            serial_write("TIMER CALIBRATION FAILED reason=");
            serial_write(reason);
        }
    }
    serial_write("\n");
}
/// TSC cycles the timer probe waited, reported (uncalibrated) by the survey.
static mut TIMER_TSC_CYCLES: u64 = 0;

/// TSC at `kernel_main`'s first instruction.
pub(crate) static ENTRY_TSC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Draws every printable character through the ordinary console path, then
/// reads the framebuffer back and requires every pixel of every cell.
/// Returns whether the read-back matched.
fn framebuffer_probe() -> bool {
    let Some(start) = framebuffer::position() else {
        return false;
    };
    // The probe text is ASCII.
    serial_write(unsafe { core::str::from_utf8_unchecked(framebuffer::PROBE_TEXT) });
    serial_write("\n");
    let Some(summary) = framebuffer::summary() else {
        serial_write("FRAMEBUFFER CONSOLE FAILED: console disabled while drawing\n");
        return false;
    };
    match framebuffer::verify(start, framebuffer::PROBE_TEXT) {
        Ok(cells) => {
            let geometry = summary.geometry;
            serial_write("FRAMEBUFFER CONSOLE OK width=");
            serial_decimal(geometry.width as u64);
            serial_write(" height=");
            serial_decimal(geometry.height as u64);
            serial_write(" pitch=");
            serial_decimal(geometry.pitch as u64);
            serial_write(" bpp=");
            serial_decimal(geometry.bytes_per_pixel as u64 * 8);
            serial_write(" rgb=");
            for channel in [geometry.red, geometry.green, geometry.blue] {
                serial_decimal(u64::from(channel.shift));
                serial_write(":");
                serial_decimal(u64::from(channel.bits));
                serial_write(if channel == geometry.blue { "" } else { "," });
            }
            serial_write(" columns=");
            serial_decimal(summary.columns as u64);
            serial_write(" rows=");
            serial_decimal(summary.rows as u64);
            serial_write(" scale=");
            serial_decimal(summary.scale as u64);
            serial_write(" probe_row=");
            serial_decimal(start.1 as u64);
            serial_write(" cells=");
            serial_decimal(cells as u64);
            serial_write(" address=");
            serial_hex(summary.address);
            serial_write("\n");
            true
        }
        Err((column, row)) => {
            serial_write("FRAMEBUFFER CONSOLE FAILED column=");
            serial_decimal(column as u64);
            serial_write(" row=");
            serial_decimal(row as u64);
            serial_write("\n");
            false
        }
    }
}

/// #188: words naming test-only fault hooks this build does not contain are
/// refused at entry, before any storage, NIC, xHCI or PCI access.
#[cfg_attr(
    all(feature = "test-init", feature = "fault-qualification"),
    allow(unused_variables)
)]
fn refuse_unavailable_fixture_words(info: *const u8, total_size: usize) {
    #[cfg(not(feature = "fault-qualification"))]
    {
        for word in [
            b"nic-ring-fault".as_slice(),
            b"nic-tx-hold",
            b"nic-tx-hold-stuck",
        ] {
            if has_option(info, total_size, word) {
                serial_write("FAULT FIXTURE UNAVAILABLE nic\n");
                exit_qemu(1);
            }
        }
        if has_option(info, total_size, b"usb-keyboard-test")
            || option_value(info, total_size, b"usb-keyboard-recovery-test=").is_some()
            || option_value(info, total_size, b"usb-keyboard-fault=").is_some()
        {
            serial_write("FAULT FIXTURE UNAVAILABLE usb-keyboard\n");
            exit_qemu(1);
        }
    }
    #[cfg(not(feature = "test-init"))]
    {
        // fault-qualification keeps only masked-vector; production none.
        if option_value(info, total_size, b"xhci-fault=")
            .is_some_and(|name| !cfg!(feature = "fault-qualification") || name != b"masked-vector")
        {
            serial_write("XHCI FAULT UNKNOWN\n");
            exit_qemu(1);
        }
        if option_value(info, total_size, b"xhci-firmware=").is_some() {
            serial_write("XHCI FIRMWARE MODEL UNKNOWN\n");
            exit_qemu(1);
        }
        if [b"xhci-scratchpads=".as_slice(), b"xhci-pagesize="]
            .iter()
            .any(|name| option_value(info, total_size, name).is_some())
        {
            serial_write("XHCI OPTION VALUE INVALID\n");
            exit_qemu(1);
        }
    }
}

/// The first space-separated word of the command line selects the boot
/// mode; later words are options.
fn mode_word(info: *const u8, total_size: usize) -> Option<&'static [u8]> {
    command_line(info, total_size)?
        .split(|&byte| byte == b' ')
        .find(|word| !word.is_empty())
}

fn options(info: *const u8, total_size: usize) -> impl Iterator<Item = &'static [u8]> {
    command_line(info, total_size)
        .unwrap_or(&[])
        .split(|&byte| byte == b' ')
        .filter(|word| !word.is_empty())
        .skip(1)
}

/// Any word of the boot line, the first included.
fn boot_words(info: *const u8, total_size: usize) -> impl Iterator<Item = &'static [u8]> {
    command_line(info, total_size)
        .unwrap_or(&[])
        .split(|&byte| byte == b' ')
        .filter(|word| !word.is_empty())
}

fn boot_word_value(info: *const u8, total_size: usize, prefix: &[u8]) -> Option<&'static [u8]> {
    boot_words(info, total_size).find_map(|word| word.strip_prefix(prefix))
}

/// Whether the boot line holds `name`; for a name ending in `=`, a word with
/// that prefix.
fn boot_word_present(info: *const u8, total_size: usize, name: &[u8]) -> bool {
    if name.ends_with(b"=") {
        boot_word_value(info, total_size, name).is_some()
    } else {
        boot_words(info, total_size).any(|word| word == name)
    }
}

/// Whether `name` is where the code that uses it reads it: `net-probe` and
/// `native-install` are modes, the others options, and neither kind reads the other's position.
fn boot_word_selected(info: *const u8, total_size: usize, name: &[u8]) -> bool {
    if name == b"net-probe" || name == b"native-install" {
        has_command_line(info, total_size, name)
    } else if name.ends_with(b"=") {
        option_value(info, total_size, name).is_some()
    } else {
        has_option(info, total_size, name)
    }
}

fn contain_value(info: *const u8, total_size: usize) -> Option<&'static [u8]> {
    boot_word_value(info, total_size, b"dma-contain=")
}

/// The census's length: the smoke's override exists only in a fixture build.
fn census_seconds(info: *const u8, total_size: usize) -> Option<u64> {
    if !cfg!(feature = "contain-qemu-fixture") {
        return None;
    }
    boot_word_value(info, total_size, b"dma-contain-census-seconds=")
        .and_then(decimal_u32)
        .map(u64::from)
}

fn has_command_line(info: *const u8, total_size: usize, expected: &[u8]) -> bool {
    mode_word(info, total_size) == Some(expected)
}

fn has_option(info: *const u8, total_size: usize, name: &[u8]) -> bool {
    absd_kernel::boot_line::has_option(command_line(info, total_size).unwrap_or(&[]), name)
}

/// The value of the first `prefix`VALUE option word.
fn option_value(info: *const u8, total_size: usize, prefix: &[u8]) -> Option<&'static [u8]> {
    options(info, total_size).find_map(|word| word.strip_prefix(prefix))
}

/// A short decimal number (an option's value).
fn decimal_u32(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || digits.len() > 9 {
        return None;
    }
    let mut value = 0u32;
    for byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

/// `prefix` followed by a decimal number as the whole mode word.
fn command_line_number(info: *const u8, total_size: usize, prefix: &[u8]) -> Option<u64> {
    let line = mode_word(info, total_size)?;
    let digits = line.strip_prefix(prefix)?;
    if digits.is_empty() || digits.len() > 19 {
        return None;
    }
    let mut value = 0u64;
    for byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

/// Physical `[start, end)` of the kernel image, as the linker placed it.
fn kernel_image_range() -> (u64, u64) {
    unsafe extern "C" {
        static __kernel_start: u8;
        static __kernel_end: u8;
    }
    (
        core::ptr::addr_of!(__kernel_start) as u64,
        core::ptr::addr_of!(__kernel_end) as u64,
    )
}

/// The whole Multiboot2 information block, for readers that take bytes
/// (`absd_kernel::ram_block::find`). `total_size` is the block's own first
/// word, read by `kernel_main`; the loader placed that many bytes there.
fn boot_info_bytes(info: *const u8, total_size: usize) -> &'static [u8] {
    unsafe { core::slice::from_raw_parts(info, total_size) }
}

fn refuse_boot_info(info: *const u8, size: Option<u32>, reason: &str) -> ! {
    let _ = write!(
        Serial,
        "MULTIBOOT INFO REFUSED at={:#018x} bytes=",
        info as u64
    );
    match size {
        Some(size) => {
            let _ = write!(Serial, "{size}");
        }
        None => serial_write("unread"),
    }
    let _ = writeln!(Serial, " reason={reason}");
    exit_qemu(1)
}

/// The Multiboot2 command line tag's bytes without the terminating NUL;
/// `None` when the structure has no well-formed command line.
fn command_line(info: *const u8, total_size: usize) -> Option<&'static [u8]> {
    boot_line(info, total_size).bytes()
}

/// The command line as `boot_line::find` classifies the whole structure.
fn boot_line(info: *const u8, total_size: usize) -> absd_kernel::boot_line::BootLine<'static> {
    // SAFETY: the boot assembly passes the loader's information structure,
    // whose header gives `total_size`; it is never written while parsed.
    let bytes = unsafe { core::slice::from_raw_parts(info, total_size) };
    absd_kernel::boot_line::find(bytes)
}

unsafe extern "C" {
    fn trigger_page_fault();
}

/// COM1 has received data: bank it for whichever process reads the console.
#[unsafe(no_mangle)]
pub extern "C" fn serial_input_interrupt() {
    unsafe { serial::drain_input() }
}

/// A CPU exception raised in ring 0, or a double fault: a kernel bug. Print
/// what is known and stop QEMU with a distinct status.
#[unsafe(no_mangle)]
pub extern "C" fn kernel_exception_report(vector: u64, error: u64, rip: u64) -> ! {
    contain::fatal();
    smp_operator::fatal_guard();
    serial::enter_fatal();
    serial::emergency_presentation();
    // A fault while reporting must not loop through the report path again.
    if !cpu::begin_fault_report() {
        exit_qemu(2);
    }
    framebuffer::fault_colors();
    let cr2: u64;
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nostack, preserves_flags));
    }
    serial_write("KERNEL FAULT vector=");
    serial_decimal(vector);
    serial_write(" error=");
    serial_hex(error);
    serial_write(" rip=");
    serial_hex(rip);
    serial_write(" cr2=");
    serial_hex(cr2);
    serial_write("\n");
    exit_qemu(2)
}

use serial::{decimal as serial_decimal, hex as serial_hex};

/// Resets after AP retirement. An explicitly armed QEMU Q35 FADT plan is
/// attempted once before the existing fallback; a returned attempt is not success.
/// The authorized syscall caller enters with interrupts disabled (library red zone).
/// The legacy sequence starts with the reset control
/// register at port 0xcf9 (a hard reset on PIIX and ICH chipsets; QEMU's
/// i440fx and q35 implement it), then the 8042 keyboard controller's reset
/// line, then a triple fault (an empty IDT and a breakpoint). Under QEMU the
/// first one resets the machine, or ends QEMU when it runs with
/// `-no-reboot`. On physical hardware none of the three is tested.
pub(crate) fn machine_reset() -> ! {
    use absd_kernel::acpi::{ResetStep, reset_sequence};
    reset_sequence(acpi_boot::reset_plan, |step| match step {
        ResetStep::Retire => {
            smp_operator::retire();
            // Nothing unrelated runs after retirement.
            serial::enter_orderly();
        }
        ResetStep::DisableInterrupts => unsafe { asm!("cli", options(nomem, nostack)) },
        ResetStep::Unavailable(error) => {
            use core::fmt::Write;
            let _ = writeln!(
                serial::Serial,
                "ACPI RESET UNAVAILABLE reason={error:?} fallback=legacy"
            );
        }
        ResetStep::Attempt => serial_write("ACPI RESET ATTEMPT port=0xcf9 value=0x0f\n"),
        ResetStep::Drain => {
            serial::finish_output();
            serial::settle_line();
        }
        ResetStep::Write { port, value } => unsafe { serial::outb(port, value) },
        ResetStep::Wait => {
            for _ in 0..1_000_000 {
                core::hint::spin_loop();
            }
        }
        ResetStep::Returned => serial_write("ACPI RESET RETURNED fallback=legacy\n"),
        ResetStep::Legacy => {
            serial::finish_output();
            legacy_machine_reset()
        }
    });
    unreachable!()
}

fn legacy_machine_reset() -> ! {
    framebuffer::notice("ABSD RESTART code=", 0);
    unsafe {
        asm!("out dx, al", in("dx") 0xcf9u16, in("al") 0x02u8, options(nomem, nostack));
        asm!("out dx, al", in("dx") 0xcf9u16, in("al") 0x06u8, options(nomem, nostack));
        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
        for _ in 0..0x1_0000 {
            let status: u8;
            asm!("in al, dx", out("al") status, in("dx") 0x64u16, options(nomem, nostack));
            if status & 2 == 0 {
                break;
            }
        }
        asm!("out dx, al", in("dx") 0x64u16, in("al") 0xfeu8, options(nomem, nostack));
        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
        let empty = [0u8; 10];
        asm!("lidt [{}]", "int3", in(reg) empty.as_ptr(), options(nostack));
    }
    loop {
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

/// Writes `code` to QEMU's debug-exit port unless `halt-on-exit` is set. With
/// the device QEMU ends with status `(code << 1 | 1) << 1 | 1`; without it the
/// write has no effect and the caller continues.
fn debug_exit(code: u32) {
    unsafe {
        if !core::ptr::read_volatile(core::ptr::addr_of!(HALT_ON_EXIT)) {
            asm!("out dx, eax", in("dx") DEBUG_EXIT, in("eax") ((code << 1) | 1), options(nomem, nostack));
        }
    }
}

/// `halt-on-exit`: skip the debug-exit device and halt instead, as a
/// machine without one would, so the host can inspect the final screen.
static mut HALT_ON_EXIT: bool = false;

/// Ends a boot whose last record is a verdict an operator must read off the
/// screen (the contained native installer: Igner has no UART). The debug-exit
/// device is never written, whatever the boot line says, so the machine
/// halts with the verdict as the final framebuffer line.
pub(crate) fn halt_with_verdict(code: u32, verdict: &str) -> ! {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(HALT_ON_EXIT), true) };
    serial::flush_screen();
    framebuffer::notice(verdict, u64::from(code));
    exit_qemu(code)
}

/// Ends the boot. The framebuffer alone gets a final `ABSD HALT` line (in
/// the failure colours for a nonzero code); serial output is unchanged.
/// Under QEMU the debug-exit device stops the machine; elsewhere the CPU
/// halts with the screen as the last record.
pub(crate) fn exit_qemu(code: u32) -> ! {
    serial::emergency_presentation();
    serial::flush_screen();
    smp_operator::retire();
    // Nothing unrelated runs after retirement. A fatal caller already
    // entered the fatal ending; this does not lower it.
    serial::enter_orderly();
    // An armed RTL8125 must not outlive this kernel (absd-coord #109 F4).
    if !contain::skip_driver_shutdown() {
        rtl8125_device::shutdown();
    }
    contain::poll();
    serial::finish_output();
    let plan = absd_kernel::serial_tx::exit_plan(code, serial::tx_dropped() != 0);
    if let Some(report) = plan.report_first {
        // Serial lost bytes: a QEMU run with debug-exit ends here with the
        // failure status. Without the device this has no effect, and the
        // orderly power-off below still happens (merge43).
        debug_exit(report);
    }
    let mut code = plan.report_first.unwrap_or(code);
    if plan.power_off {
        // Opt-in only (`acpi-poweroff`); returns if S5 was not armed or
        // did not take effect.
        acpi_boot::poweroff_if_armed();
    }
    // A returned power-off attempt may itself have emitted diagnostics.
    serial::finish_output();
    if code == 0 && serial::tx_dropped() != 0 {
        code = 1;
    }
    if code != 0 {
        framebuffer::fault_colors();
    }
    framebuffer::notice("ABSD HALT code=", u64::from(code));
    debug_exit(code);
    loop {
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

#[cfg(feature = "builder-class-heap")]
mod builder_heap;
mod heap_window;
