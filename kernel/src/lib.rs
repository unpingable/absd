#![no_std]
#[cfg(test)]
#[macro_use]
extern crate std;
pub use absd_abi::{layout, nic, program, syscall};

// Admission accounting builds with the builder envelope; a reserved process
// maps only the SERVICE_HEAP_PAGES heap it was charged, and the host fixture
// (examples/large_envelope_admission.rs) covers that. The served dispatch
// stays refused with the envelope in every normal build.
#[cfg(all(feature = "builder-large-envelope", feature = "frame-admission-v0"))]
compile_error!("builder-large-envelope cannot be combined with served frame admission");
// The kernel's feature and the ABI layout it compiles against must agree:
// `--features absd-abi/builder-large-envelope` alone would give the kernel the
// envelope layout while build.rs budgets and the embedded programs, which key
// on the kernel feature, keep the default one (and would slip past the guard).
const _: () = assert!(
    cfg!(feature = "builder-large-envelope") == layout::BUILDER_LARGE_ENVELOPE,
    "absd-abi builder-large-envelope must come with the kernel feature"
);
// The same holds for the builder resource profile: an ABI-only selection would
// give the kernel 16-page stacks and the 384 MiB heap while build.rs budgets
// and the embedded programs keep the defaults.
const _: () = assert!(
    cfg!(feature = "builder-profile") == layout::BUILDER_PROFILE,
    "absd-abi builder-profile must come with the kernel feature"
);

// The memory-object experiment is x86-64 only in Stage 1 (owner question N4).
#[cfg(all(feature = "memory-object-experiment", target_arch = "aarch64"))]
compile_error!("memory-object-experiment is x86_64 only in Stage 1");
// The lab region observer joins each owner tag to one process and would
// miscount a shared frame; it has not learned the role.
#[cfg(all(feature = "memory-object-experiment", feature = "regions-measurement"))]
compile_error!("memory-object-experiment cannot be combined with regions-measurement");
#[cfg(feature = "executable-memory-experiment")]
pub use absd_abi::executable as executable_memory_abi;
#[cfg(feature = "memory-object-experiment")]
pub use absd_abi::memory as memory_object_abi;
#[cfg(all(feature = "executable-memory-experiment", target_arch = "aarch64"))]
compile_error!("executable-memory-experiment is x86_64 only in this implementation");

pub mod accounting;
pub mod acpi;
pub mod acpi_s5;
pub mod ahci_command;
pub mod amdvi;
pub mod ap_page;
pub mod arch;
pub mod authority_trace;
pub mod bind_admit;
pub mod bind_plan;
pub mod boot_info;
pub mod boot_line;
pub mod byte_move;
pub mod civil_clock;
pub mod counter_deadline;
pub mod declared_image;
pub mod defer_log;
pub mod departure;
pub mod device_stop;
pub mod disk_refusal;
pub mod disk_select;
pub mod dma_contain;
pub mod dma_policy;
pub mod dmar;
pub mod e1000_ring;
pub mod elf;
#[cfg(feature = "executable-memory-experiment")]
pub mod executable_memory;
pub mod foreign;
pub mod fsd_enrollment;
pub mod fsd_escrow;
#[cfg(test)]
mod fsd_escrow_process_tests;
pub mod handle;
pub mod hda_codec;
pub mod i219;
pub mod i219_pci;
pub mod i219_ring;
pub mod identity_plan;
pub mod init_entry;
pub mod injection;
pub mod ivrs;
pub mod kernel_record;
pub mod keyboard;
#[path = "syscalls/keyboard.rs"]
pub mod keyboard_control;
mod keyboard_control_types;
pub mod maintenance_target;
pub mod mcfg;
pub mod memory;
#[cfg(feature = "memory-object-experiment")]
pub mod memory_object;
#[cfg(feature = "memory-object-experiment")]
pub mod memory_object_calls;
pub mod nic_link;
pub mod nvme_contain;
pub mod nvme_grant;
pub mod nvme_ready;
pub mod object;
pub mod observation;
pub mod operator_policy;
pub mod poll_gate;
pub mod power_button;
pub mod process;
pub mod ram_block;
pub mod ram_module;
pub mod ram_plan;
pub mod readable_wait;
#[cfg(feature = "regions-measurement")]
pub mod region_observer;
pub mod regions;
pub mod rt;
pub mod rtc;
pub mod rtl8125;
pub mod rtl8125_pci;
pub mod rtl8125_ring;
#[cfg(feature = "memory-object-experiment")]
pub mod runtime_memory;
pub mod session_retirement;
pub mod spawn_startup;
pub mod spawn_transition;
pub mod staged_attachment;
pub mod staged_spawn;
pub mod stop_authority;
pub mod stop_reason;
pub mod storage_fence;
pub mod survey_facts;
pub mod thread_pointer;
pub mod udev_policy;
pub mod user_memory;
pub mod vtd;
// Exercise the final-binary-only stack audit in the ordinary host test suite.
#[cfg(test)]
mod stack_growth_audit;
#[cfg(target_arch = "x86_64")]
pub mod user_program;
#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/program.rs"]
pub mod user_program;

pub mod run_queue;
pub mod tick_wait;
pub mod topology;

pub mod virtio_blk;
pub mod virtio_completion;
pub mod xhci_contain;
pub mod xhci_grant;
pub mod xhci_iso;
pub mod xhci_legacy;
pub mod xhci_quiesce;
pub mod xhci_ring;
pub mod xhci_scratch;
pub mod xhci_slots;

pub mod console_input;
pub mod console_presentation;
pub mod interrupt_vector;
pub mod kernel_log;
pub mod kernel_stack_guard;
pub mod owner_lock;
pub mod serial_pace;
pub mod serial_tx;
pub mod smp_plan;

#[cfg(all(
    feature = "frame-admission-v0",
    feature = "frame-reservation-experiment"
))]
compile_error!("supported frame admission cannot include private dispatch");

#[cfg(feature = "frame-admission-v0")]
pub mod frame_admission;

#[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
pub mod display;
pub mod firmware_window;
pub mod frame_geometry;
#[cfg(all(test, target_arch = "x86_64"))]
mod framebuffer_host_tests;

#[cfg(test)]
fn tsc_ordered() -> u64 {
    0
}
pub mod gpt;
#[cfg(test)]
mod mmio_cache;
pub mod pci_interrupt;
pub mod ps2;
pub mod ps2_scancode;
pub mod usb_audio;
pub mod usb_hub;
pub mod usb_keyboard;
pub mod xhci_irq;

pub mod ata_dma;
pub mod sound_queue;

pub mod sound_pci;

pub mod sound_protocol;

/// The ARM64 device-tree reader, compiled on the host for its tests.
#[cfg(test)]
#[allow(dead_code)]
#[path = "arch/aarch64/fdt.rs"]
mod arm64_fdt;
#[cfg(test)]
mod arm64_fdt_tests;

pub mod pci_resources;
pub mod pci_selection;
pub mod pcm_output;

// #115 builder class heap: a variant of the 384 MiB builder profile only; it
// admits through the frame-admission core and never in a served build.
#[cfg(feature = "builder-class-heap")]
pub mod builder_class;
#[cfg(all(feature = "builder-class-heap", feature = "frame-admission-v0"))]
compile_error!("builder-class-heap cannot be combined with served frame admission");
#[cfg(all(feature = "builder-class-heap", feature = "builder-large-envelope"))]
compile_error!("builder-class-heap cannot be combined with builder-large-envelope");
const _: () = assert!(
    cfg!(feature = "builder-class-heap") == layout::BUILDER_CLASS_HEAP,
    "absd-abi builder-class-heap must come with the kernel feature"
);

// Host tests that include a kernel-binary module use its normal library imports.
#[cfg(test)]
extern crate self as absd_kernel;

// The memory-object host tests run the real x86 page-table source
// (`src/vm.rs`, otherwise part of the kernel binary and the example
// fixtures) over an owned arena, as examples/large_envelope_vm.rs does.
#[cfg(all(test, feature = "memory-object-experiment", target_arch = "x86_64"))]
mod kernel_lock {
    pub fn assert_current_owner() {
        panic!("global allocator is outside this serial host fixture");
    }
}
#[cfg(all(test, feature = "memory-object-experiment", target_arch = "x86_64"))]
mod memory_object_vm_tests;
#[cfg(all(test, feature = "executable-memory-experiment", target_arch = "x86_64"))]
#[path = "syscalls/protect.rs"]
mod protect;
#[cfg(all(test, feature = "memory-object-experiment", target_arch = "x86_64"))]
#[path = "syscalls/region_back.rs"]
#[allow(dead_code)]
mod region_back;
#[cfg(all(test, feature = "runtime-memory-smp", target_arch = "x86_64"))]
mod runtime_smp_fixture_tests;
#[cfg(all(test, feature = "memory-object-experiment", target_arch = "x86_64"))]
#[allow(dead_code)]
mod vm;

#[cfg(test)]
mod holder_accounting_red_tests;
#[cfg(test)]
mod kernel_log_tests;
pub mod native_installer;
#[cfg(test)]
mod native_installer_tests;
pub mod root_binding;
#[cfg(test)]
mod runtime_launch_tests;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../user/src/runtime_memory_protocol.rs"]
mod runtime_memory_protocol;
// Pure init terminal rules are covered by the ordinary kernel host gate.
#[cfg(test)]
#[path = "../user/src/console_router.rs"]
mod local_console_router;
#[cfg(test)]
mod local_console_snapshot_tests;
#[cfg(test)]
#[path = "../user/src/console_startup.rs"]
mod local_console_startup;
#[cfg(test)]
#[path = "../user/src/console_text.rs"]
mod local_console_text;

#[path = "../user/src/init_profile.rs"]
pub mod init_profile;

#[cfg(test)]
mod regions_tests;

#[cfg(all(test, feature = "regions-measurement"))]
mod region_observer_allocator_tests;
#[cfg(all(test, feature = "regions-measurement"))]
mod region_observer_lifecycle_tests;
#[cfg(all(test, feature = "regions-measurement"))]
mod region_observer_wire_tests;

#[cfg(test)]
mod xhci_input_tests;

#[cfg(test)]
use xhci_input_tests::{self as xhci, device_mmio};
