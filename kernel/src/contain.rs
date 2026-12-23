//! `dma-contain=` over whichever remapping backend the machine has (#117).
//! Every caller in the kernel names this module; each function hands the
//! call, unchanged, to the AMD-Vi operator (src/amdvi_hw/contain.rs) or to
//! the VT-d one (src/vtd_contain.rs).
//!
//! The backend is chosen once, in [`enter`], from which of IVRS and DMAR the
//! ACPI root lists (`vtd::select::backend`). Unless that choice is VT-d,
//! every function here is the AMD-Vi operator's function of the same name
//! with the same arguments: a machine with an IVRS, or with neither table,
//! takes exactly the path it took before this module existed. What differs
//! for such a boot: `acpi_boot::remapping_tables` reads the RSDP and the
//! root table once more before `DMA CONTAIN START` (memory reads through
//! the scratch mapping, nothing printed, no device touched), each call tests
//! one flag, and a word naming `nvme`, `xhci` or `i219` is refused in
//! [`enter`] rather than at the parse, with the same line and exit.
//! A root listing both tables is refused by name; before, the IVRS was used.

use crate::amdvi_hw::contain as amd;
pub use crate::amdvi_hw::contain::Options;
use crate::pci::Function;
use crate::vtd_contain as vtd;
use absd_kernel::amdvi::Perm;
use absd_kernel::amdvi::scope::Driver;
use absd_kernel::dma_contain::{self, Name, Named};
use absd_kernel::stop_authority::{
    self as authority, Custody, Outcome, Ownership, Path, Reclaim, Stop, Takeover, TakeoverPath,
};
use absd_kernel::vtd::select::{self, Backend, Route};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

/// Set only by [`enter`], before any other function here can matter.
static VTD: AtomicBool = AtomicBool::new(false);

// Retain earlier failed retirements too. ENDED suppresses repeat R4, it
// does not prove the original attempt succeeded. No page authority here.
static STOP_INCOMPLETE: AtomicBool = AtomicBool::new(false);
static E1000_DRAIN_UNCONFIRMED: AtomicBool = AtomicBool::new(false);

pub fn stop_incomplete() {
    STOP_INCOMPLETE.store(true, Ordering::Release);
}

pub fn stops_complete() -> bool {
    stops_allow_exit() && !E1000_DRAIN_UNCONFIRMED.load(Ordering::Acquire)
}

/// Terminal exit reuses no DMA memory. Storage selection and installation
/// still require the stronger `stops_complete` verdict.
pub fn stops_allow_exit() -> bool {
    !STOP_INCOMPLETE.load(Ordering::Acquire) && unit() != authority::Unit::Lost
}

pub fn on_vtd() -> bool {
    VTD.load(Ordering::Relaxed)
}

fn name_of(driver: Driver) -> Name {
    match driver {
        Driver::Ahci => Name::Ahci,
        Driver::Rtl8125 => Name::Rtl8125,
        Driver::Xhci => Name::Xhci,
        Driver::Nvme => Name::Nvme,
        Driver::Hda => Name::Hda,
    }
}

/// Whether a `dma-contain` boot on this machine would take the VT-d
/// backend: the same read-only choice [`enter`] makes (RSDP and root table
/// read through the scratch mapping, nothing printed, no device touched).
pub fn routes_to_vtd(info: *const u8, total: usize) -> bool {
    let choice = crate::acpi_boot::remapping_tables(info, total)
        .map(|(ivrs, dmar)| select::backend(ivrs, dmar));
    matches!(select::route(choice), Route::Vtd { .. })
}

/// The binding planner asks before either operator is entered. Existing
/// explicit VT-d targets keep their operator admission until migrated.
pub fn containable(
    backend: dma_contain::Backend,
    driver: Driver,
    function: Function,
) -> Result<(), &'static str> {
    match backend {
        dma_contain::Backend::AmdVi => amd::containable(driver, function),
        dma_contain::Backend::Vtd if driver == Driver::Hda => vtd::containable(Name::Hda, function),
        dma_contain::Backend::Vtd => Err("precheck-unavailable"),
    }
}

/// Whether the backend came up in this contain boot (VT-d: the operator
/// over every unit; AMD-Vi: the unit and its deny-by-default sweep).
/// What the unit holds now (audit #5), for every report of containment.
pub fn unit() -> authority::Unit {
    if remapper_identity_lost() {
        return authority::Unit::Lost;
    }
    let usable = if on_vtd() {
        vtd::usable()
    } else {
        amd::usable()
    };
    authority::unit(unit_up(), usable)
}

pub fn remapper_identity_lost() -> bool {
    !on_vtd() && crate::amdvi_hw::identity_lost()
}

/// The protected installer also samples the hardware enable state at its
/// command boundaries. The general custody queries remain software-only.
pub fn installer_holds() -> bool {
    unit() == authority::Unit::Holding
        && if on_vtd() {
            vtd::translation_enabled()
        } else {
            amd::translation_enabled()
        }
}

/// The `cont=` word for [`unit`].
pub fn unit_word() -> &'static str {
    unit().word(backend_word())
}

/// The remapping backend of this boot, as lines name it.
pub fn backend_word() -> &'static str {
    if on_vtd() { "vt-d" } else { "amd-vi" }
}

pub fn unit_up() -> bool {
    if on_vtd() {
        vtd::unit_up()
    } else {
        amd::unit_up()
    }
}

/// Whether this contain boot's targets are the planner's automatic ones.
pub fn automatic() -> bool {
    if on_vtd() {
        vtd::automatic()
    } else {
        amd::automatic()
    }
}

/// The boot word parsed. Chooses the backend, refuses a word this backend
/// does not have, and enters it.
pub fn enter(
    named: Named,
    smp: crate::acpi_boot::SmpView,
    info: *const u8,
    total: usize,
    options: Options,
) {
    let choice = crate::acpi_boot::remapping_tables(info, total)
        .map(|(ivrs, dmar)| select::backend(ivrs, dmar));
    let backend = if choice == Some(Ok(Backend::Vtd)) {
        dma_contain::Backend::Vtd
    } else {
        dma_contain::Backend::AmdVi
    };
    if let Err((refusal, name)) = dma_contain::admit_names(&named, backend) {
        let _ = writeln!(
            crate::serial::Serial,
            "DMA CONTAIN WORD REFUSED reason={} driver={} backend={} firmware-masters=as-found qualification=none",
            refusal.word(),
            name.word(),
            backend.name()
        );
        crate::exit_qemu(1)
    }
    match select::route(choice) {
        Route::Vtd { both } => {
            VTD.store(true, Ordering::Relaxed);
            vtd::enter(named, both, smp, info, total, options);
        }
        // An IVRS, neither table, or an unreadable root: as before.
        Route::AmdVi => amd::enter(named.word, smp, info, total, options),
    }
}

pub fn active() -> bool {
    if on_vtd() {
        vtd::active()
    } else {
        amd::active()
    }
}

/// Whether a remapping unit enforces `function`'s stops: a contain boot,
/// the #116 oracle session holding it, or the q35 VT-d fixture's EDU. Exactly when [`stop`] asks the
/// operator instead of giving the ordinary (`Unenforced`) permission.
pub fn enforced(function: Function) -> bool {
    crate::amdvi_hw::oracle_custody(function).is_some()
        || crate::vtd_hw::custody(function).is_some()
        || (active() && !bare_keyboard(function))
}

pub fn census() -> bool {
    if on_vtd() {
        vtd::census()
    } else {
        amd::census()
    }
}

pub fn named(driver: Driver) -> Option<Function> {
    if on_vtd() {
        vtd::named(name_of(driver))
    } else {
        amd::named(driver)
    }
}

/// Whether the operator holds a target under `name` (the word's name, so
/// also the I219, which only VT-d takes).
pub fn holds(name: Name) -> bool {
    if remapper_identity_lost() {
        return false;
    }
    if on_vtd() {
        return vtd::named(name).is_some();
    }
    let driver = match name {
        Name::Ahci => Driver::Ahci,
        Name::Rtl8125 => Driver::Rtl8125,
        Name::Xhci => Driver::Xhci,
        Name::Nvme => Driver::Nvme,
        Name::Hda => Driver::Hda,
        Name::IntelEth => return false,
    };
    amd::named(driver).is_some()
}

/// A failed AMD entry keeps contain mode closed to all named drivers.
/// The sole exception is a polled console registered after checking that
/// no hardware translation is in force. UNIT_UP never clears on loss.
pub fn bare_keyboard(function: Function) -> bool {
    !on_vtd() && !unit_up() && amd::discovered_xhci(function)
}

fn direct_available() -> bool {
    use absd_kernel::bind_plan::Ivrs;
    !on_vtd()
        && !remapper_identity_lost()
        && (!crate::dma::enforced() || active())
        && crate::bind::facts().is_some_and(|facts| {
            let p = facts.platform;
            absd_kernel::native_installer::direct_keyboard(
                p.acpi,
                p.ivrs,
                p.dmar,
                unit_up(),
                p.ivrs == Ivrs::Valid && amd::translation_disabled(),
            )
        })
}

/// True means this controller needs the explicit device-trust notice.
pub fn prepare_installer_xhci(
    function: Function,
    slot: usize,
    profile: absd_kernel::native_installer::KeyboardProfile,
) -> Result<bool, &'static str> {
    match absd_kernel::native_installer::protected_keyboard(active() && installer_holds(), on_vtd())
    {
        Ok(()) => amd::prepare_installer_xhci(function, slot, profile),
        Err(reason) if profile.trusts(reason) => {
            if direct_available() {
                amd::register_keyboard(function, slot, None);
                return Ok(true);
            }
            if on_vtd() && installer_holds() {
                if vtd::target_slot(Name::Xhci, function).is_none() {
                    return Err("xhci-vtd-unplanned");
                }
                if crate::pci::bus_master(function) {
                    return Err("xhci-bus-master-active");
                }
                // Runtime sets count started probes, not DMAR plan entries.
                // R1 and R4 resolve the function through this same bank map.
                amd::register_keyboard(function, slot, None);
                return Ok(true);
            }
            Err(reason)
        }
        Err(reason) => Err(reason),
    }
}

pub fn keyboard_holds(function: Function) -> bool {
    if bare_keyboard(function) {
        return direct_available();
    }
    installer_holds()
        && if on_vtd() {
            crate::dma::domain_for(function, "xhci").is_some()
        } else {
            amd::installer_group_holds(function)
        }
}

pub fn arm_check(function: Function) -> Result<(), &'static str> {
    if on_vtd() || !active() {
        Ok(())
    } else {
        amd::arm_check(function)
    }
}

pub fn frame_baseline() -> usize {
    if on_vtd() {
        vtd::frame_baseline()
    } else {
        amd::frame_baseline()
    }
}

/// Whether `driver`'s probe may claim `function` at all (D1): the operator's
/// checks that need no device access, before the claim. Outside a contain
/// boot it decides nothing. On VT-d the console must be in the DMAR plan
/// before its probe, just as the other drivers check binding first.
pub fn claim_admits(driver: Driver, function: Function) -> bool {
    if remapper_identity_lost() {
        return false;
    }
    if driver == Driver::Xhci && bare_keyboard(function) {
        return direct_available();
    }
    if !active() {
        return true;
    }
    if on_vtd() {
        return driver != Driver::Xhci || vtd::target_slot(Name::Xhci, function).is_some();
    }
    amd::claim_admits(driver, function)
}

pub fn take(driver: Driver, function: Function) -> bool {
    take_result(driver, function).is_ok()
}

pub fn take_result(driver: Driver, function: Function) -> Result<(), &'static str> {
    if on_vtd() {
        vtd::take(name_of(driver), function)
    } else {
        amd::take(driver, function)
    }
}

/// The kernel image `[start, end)`, which the frame allocator reserves at
/// boot: every static DMA buffer lies inside it.
pub fn kernel_image() -> (u64, u64) {
    unsafe extern "C" {
        static __kernel_start: u8;
        static __kernel_end: u8;
    }
    (
        core::ptr::addr_of!(__kernel_start) as u64,
        core::ptr::addr_of!(__kernel_end) as u64,
    )
}

/// Whether every page lies inside the kernel image (Codex review r3,
/// quarantine audit note C); asked before any grant is mapped.
pub fn pages_in_image(pages: impl IntoIterator<Item = u64>) -> bool {
    absd_kernel::amdvi::pages_in_image(pages, kernel_image())
}

/// A grant outside the kernel image is refused before either backend sees
/// it (Codex review r3, quarantine audit note C).
fn refuse_outside_image(function: Function, pages: &[(u64, Perm)]) -> bool {
    if pages_in_image(pages.iter().map(|&(page, _)| page)) {
        return false;
    }
    let _ = writeln!(
        crate::serial::Serial,
        "DMA CONTAIN GRANT REFUSED pci={:02x}:{:02x}.{} reason=page-outside-kernel-image",
        function.bus,
        function.device,
        function.function
    );
    true
}

pub fn expose(driver: Driver, function: Function, pages: &[(u64, Perm)]) -> bool {
    expose_result(driver, function, pages).is_ok()
}

pub fn expose_result(
    driver: Driver,
    function: Function,
    pages: &[(u64, Perm)],
) -> Result<(), &'static str> {
    if refuse_outside_image(function, pages) {
        return Err("page-outside-kernel-image");
    }
    if on_vtd() {
        vtd::expose(name_of(driver), function, pages)
    } else {
        amd::expose(driver, function, pages)
    }
}

pub fn admit(driver: Driver, function: Function) -> bool {
    admit_result(driver, function).is_ok()
}

pub fn admit_result(driver: Driver, function: Function) -> Result<(), &'static str> {
    if on_vtd() {
        vtd::admit(name_of(driver), function)
    } else {
        amd::admit(driver, function)
    }
}

pub fn exposed(driver: Driver) -> bool {
    if on_vtd() {
        vtd::exposed(name_of(driver))
    } else {
        amd::exposed(driver)
    }
}

/// A driver failure after take hands custody back.
pub fn abandon(driver: Driver, function: Function) {
    if on_vtd() {
        vtd::abandon(name_of(driver), function);
    } else {
        amd::abandon(driver, function)
    }
}

pub fn retire(driver: Driver) {
    if on_vtd() {
        vtd::retire(name_of(driver))
    } else {
        amd::retire(driver)
    }
}

pub fn flash() -> [Option<Function>; absd_kernel::amdvi::FAMILY_BANKS] {
    if on_vtd() {
        vtd::functions(Name::Nvme)
    } else {
        amd::functions(Driver::Nvme)
    }
}

pub fn flash_exposed(function: Function) -> bool {
    if on_vtd() {
        vtd::exposed_function(Name::Nvme, function)
    } else {
        amd::exposed_function(Driver::Nvme, function)
    }
}

pub fn retire_flash(function: Function) {
    retire_name(Name::Nvme, function);
}

pub fn retire_xhci(function: Function) {
    if on_vtd() {
        vtd::retire_function(Name::Xhci, function);
    } else {
        amd::retire_function(Driver::Xhci, function);
    }
}

pub fn poll() {
    // Holding the scheduler lock is insufficient: the BSP can temporarily
    // release it with an outstanding driver continuation.
    if crate::kernel_lock::active() && !crate::cpu::is_bootstrap_processor() {
        return;
    }
    if on_vtd() { vtd::poll() } else { amd::poll() }
}

pub fn fatal() {
    if on_vtd() { vtd::fatal() } else { amd::fatal() }
}

pub fn run_check(force_retire: bool) -> ! {
    if on_vtd() {
        vtd::run_check(force_retire)
    } else {
        amd::run_check(force_retire)
    }
}

pub fn run_inject(kind: &[u8]) -> ! {
    if on_vtd() {
        vtd::run_inject(kind)
    } else {
        amd::run_inject(kind)
    }
}

pub fn run_census(seconds: Option<u64>) -> ! {
    if on_vtd() {
        vtd::run_census(seconds)
    } else {
        amd::run_census(seconds)
    }
}

/// For the drivers only VT-d can name, just before they arm: the whole
/// take, expose and admit sequence over the driver's complete DMA surface.
/// False means refused (printed): the driver must not arm. Outside a VT-d
/// contain boot it decides nothing and returns true, so the dma seam's own
/// answer stands exactly as before.
pub fn arm_named(name: Name, function: Function, pages: &[(u64, Perm)]) -> bool {
    if !on_vtd() || !vtd::active() {
        return true;
    }
    if refuse_outside_image(function, pages) {
        return false;
    }
    vtd::arm_named(name, function, pages)
}

/// A driver only VT-d can name failed after it was exposed.
pub fn retire_named(name: Name) {
    if on_vtd() {
        vtd::retire(name);
    }
}

// ---------------------------------------------------------------------------
// The one stop authority (lane generic-contain-consolidate-20261204).
//
// Every stop of a function that was given DMA in this boot (a reset, a halt,
// an engine stop, a quiesce, a Bus Master Enable clear) takes a
// `stop_authority::Stop`, and [`stop`] is the only place in the kernel that
// mints one for a contain boot or an ordinary one (the #116 oracle session
// mints its own revocation's in src/amdvi_hw.rs). A refusal leaves the
// device as it is and names the end: containment unconfirmed.
// ---------------------------------------------------------------------------

/// The operator name whose target a stop path ends: the drivers a contain
/// word can name. The 82540 and the virtio-blk are never contained.
fn holder(path: Path) -> Option<Name> {
    match path {
        Path::AhciRevoke
        | Path::AhciTerminal
        | Path::AhciWithdraw
        | Path::AhciRetire
        | Path::AhciProbeFailure
        | Path::AhciExit => Some(Name::Ahci),
        Path::NvmeRevoke | Path::NvmeTerminal | Path::NvmeAbandon | Path::NvmeExit => {
            Some(Name::Nvme)
        }
        Path::Rtl8125Revoke | Path::Rtl8125Terminal | Path::Rtl8125Fault | Path::Rtl8125Exit => {
            Some(Name::Rtl8125)
        }
        Path::XhciRevoke
        | Path::XhciTerminal
        | Path::XhciRelease
        | Path::XhciQuarantine
        | Path::XhciExit
        | Path::XhciShutdown
        | Path::XhciQualify => Some(Name::Xhci),
        Path::I219Revoke | Path::I219Terminal | Path::I219Disable | Path::I219Exit => {
            Some(Name::IntelEth)
        }
        Path::HdaStop => Some(Name::Hda),
        Path::E1000Disable
        | Path::E1000Exit
        | Path::VirtioFailure
        | Path::VirtioExit
        | Path::AtaFailure
        | Path::UdevStop
        | Path::SoundStop
        | Path::VtdOracle
        | Path::OracleRevoke => None,
    }
}

/// The function the word names for `name`, on the backend in use (VT-d
/// names `i219`; AMD-Vi names it nowhere).
pub fn named_target(name: Name) -> Option<Function> {
    named_name(name)
}

/// The function the word names for `name`, on the backend in use.
fn named_name(name: Name) -> Option<Function> {
    if on_vtd() {
        return vtd::named(name);
    }
    match name {
        Name::Ahci => amd::named(Driver::Ahci),
        Name::Rtl8125 => amd::named(Driver::Rtl8125),
        Name::Xhci => amd::named(Driver::Xhci),
        Name::Nvme => amd::named(Driver::Nvme),
        Name::Hda => amd::named(Driver::Hda),
        Name::IntelEth => None,
    }
}

fn driver_of(name: Name) -> Option<Driver> {
    match name {
        Name::Ahci => Some(Driver::Ahci),
        Name::Rtl8125 => Some(Driver::Rtl8125),
        Name::Xhci => Some(Driver::Xhci),
        Name::Nvme => Some(Driver::Nvme),
        Name::Hda => Some(Driver::Hda),
        Name::IntelEth => None,
    }
}

/// R2 for `name`'s target, on the backend in use: its registration dropped
/// and every later arm refused. No register is written.
fn retire_name(name: Name, function: Function) {
    if on_vtd() {
        vtd::retire_function(name, function);
    } else if let Some(driver) = driver_of(name) {
        amd::retire_function(driver, function);
    }
}

/// R3 for `name`'s target, completed now, and what the operator reports.
fn settle_name(name: Name, function: Function) -> authority::Settled {
    if on_vtd() {
        vtd::settle(name, function)
    } else if let Some(driver) = driver_of(name) {
        amd::settle(driver, function)
    } else {
        UNHELD
    }
}

/// What R3 left in the unit for `name`'s target, as the record says it
/// (Codex review r1 #1): read after [`settle_name`].
fn translation_name(name: Name, function: Function) -> authority::Translation {
    if on_vtd() {
        vtd::translation(name, function)
    } else if let Some(driver) = driver_of(name) {
        amd::translation(driver, function)
    } else {
        authority::Translation::NotHeld
    }
}

/// What a contain boot reports for a function it holds no target for: no
/// operator vouches for it, so nothing may stop it.
const UNHELD: authority::Settled = authority::Settled {
    exposed: false,
    unit_usable: false,
    dte_blocked: false,
};

/// Targets whose end has been decided (one bit per [`Name::ALL`] slot):
/// the operator's revoke and terminal, and a driver's own stop, end a
/// target once.
static ENDED: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

// One remapper backend per boot. AMD retirement uses exactly the
// registry index used for exposure. Both backends index controller families by function.
const _: () = {
    assert!(absd_kernel::amdvi::OPERATOR_TARGETS <= u16::BITS as usize);
    assert!(Name::ALL.len() <= u16::BITS as usize);
};
fn name_bit(name: Name, function: Function) -> u16 {
    if on_vtd() {
        return vtd::target_slot(name, function).map_or(0, |slot| 1 << slot);
    }
    driver_of(name)
        .and_then(|driver| amd::target_slot(driver, function))
        .map_or(0, |slot| 1 << slot)
}

fn names_function(name: Name, function: Function) -> bool {
    if on_vtd() {
        return vtd::target_slot(name, function).is_some();
    }
    driver_of(name).is_some_and(|driver| amd::functions(driver).contains(&Some(function)))
}

/// The only source of a [`Stop`] for a driver. Outside any enforcement the
/// permission is the ordinary one. In a contain boot, for the function the
/// word names: R2 (registration dropped) and R3 (block completed, now) on
/// the backend in use, then the operator's report decides. In the #116
/// oracle boot, the session's report for the function decides, and in the
/// closed q35 VT-d fixture (`vtd-enforce-test`) the fixture's report for
/// its EDU (`vtd_hw::custody`, Codex review r1 #4). The caller
/// has closed its own service (R1) first. A refusal is printed and returned
/// as the end it leaves: nothing may touch the device.
pub fn stop(path: Path, function: Function) -> Result<Stop, Outcome> {
    let (custody, translation) = if let Some(settled) = crate::amdvi_hw::oracle_custody(function) {
        (
            Custody::Enforced(settled),
            authority::Translation::of_settled(settled),
        )
    } else if let Some(settled) = crate::vtd_hw::custody(function) {
        // The closed q35 VT-d fixture (Codex review r1 #4).
        (
            Custody::Enforced(settled),
            authority::Translation::of_settled(settled),
        )
    } else if !active() || bare_keyboard(function) {
        (Custody::Unenforced, authority::Translation::NotHeld)
    } else {
        match holder(path).filter(|name| names_function(*name, function)) {
            Some(name) => {
                ENDED.fetch_or(
                    name_bit(name, function),
                    core::sync::atomic::Ordering::AcqRel,
                );
                retire_name(name, function);
                let settled = settle_name(name, function);
                (Custody::Enforced(settled), translation_name(name, function))
            }
            None => (Custody::Enforced(UNHELD), authority::Translation::NotHeld),
        }
    };
    let decided = authorize_stop(path, function, custody);
    if let Err(outcome) = decided {
        stop_incomplete();
        let _ = authority::write_refusal(
            &mut crate::serial::Serial,
            (function.bus, function.device, function.function),
            path,
            outcome,
            translation,
        );
    }
    decided
}

fn authorize_stop(path: Path, function: Function, custody: Custody) -> Result<Stop, Outcome> {
    authority::authorize(path, crate::pci::requester(function), custody)
}

/// A reversible xHCI stop is available only behind the original AMD-Vi
/// grant. The normal stop path retires the registration permanently.
pub fn xhci_recovery_stop(function: Function, set: u64) -> Result<Stop, Outcome> {
    if on_vtd() || !amd::xhci_recovery_block(function, set) {
        return Err(Outcome::Lost);
    }
    authorize_stop(
        Path::XhciShutdown,
        function,
        Custody::Enforced(amd::settled(Driver::Xhci, function)),
    )
    .map(|stop| stop.for_set(set))
}

pub fn xhci_recovery_blocked(function: Function, set: u64) -> bool {
    !on_vtd() && amd::xhci_recovery_blocked(function, set)
}

pub fn xhci_recovery_resume(function: Function, set: u64) -> bool {
    !on_vtd() && amd::xhci_recovery_resume(function, set)
}

/// The stop authority's permission to stop one candidate port of the AHCI
/// function (Codex review r2 (b)): live custody of the function and the
/// port on its own set (`own`). Returns the permit with the set's number.
pub fn port_stop(
    function: Function,
    own: absd_kernel::ahci_command::CandidateRelease,
) -> Option<(authority::PortStop, usize)> {
    let custody = custody_now(Path::AhciProbeFailure, function);
    authority::port_stop(crate::pci::requester(function), custody, true).map(|p| (p, own.set()))
}

/// A candidate port's stop under [`port_stop`]'s permit: `halt` stops the
/// engines and returns whether the device confirmed it. No Bus Master
/// Enable change and no reclaim. Prints the decision; returns whether the
/// device confirmed the stop and whether the next port may run (the
/// permit's custody re-checked at use), so the caller's record can say
/// which of the two failed.
pub fn run_port(
    permit: authority::PortStop,
    function: Function,
    halt: impl FnOnce() -> bool,
) -> (bool, bool) {
    let idle = halt();
    let now = custody_now(Path::AhciProbeFailure, function);
    let next = permit.finish(idle, now);
    if !next {
        stop_incomplete();
    }
    let _ = writeln!(
        crate::serial::Serial,
        "DMA PORT STOP pci={:02x}:{:02x}.{} basis=live-custody device-stop={} next-port={} bme=untouched",
        function.bus,
        function.device,
        function.function,
        if idle { "confirmed" } else { "unconfirmed" },
        if next { "allowed" } else { "refused" }
    );
    (idle, next)
}

/// The custody `stop` would judge for `path` and `function` now, without
/// its side effects (no target ended, no R3 run): what a token's later
/// steps re-check ([`authority::Stop::holds`], Codex review r2 (c)).
fn custody_now(path: Path, function: Function) -> Custody {
    if let Some(settled) = crate::amdvi_hw::oracle_custody(function) {
        Custody::Enforced(settled)
    } else if let Some(settled) = crate::vtd_hw::custody(function) {
        Custody::Enforced(settled)
    } else if !active() || bare_keyboard(function) {
        Custody::Unenforced
    } else {
        match holder(path).filter(|name| names_function(*name, function)) {
            Some(name) if on_vtd() => Custody::Enforced(vtd::settled(name, function)),
            Some(name) => Custody::Enforced(
                driver_of(name).map_or(UNHELD, |driver| amd::settled(driver, function)),
            ),
            None => Custody::Enforced(UNHELD),
        }
    }
}

/// The custody behind `function` for [`device_touch_allowed`]: as
/// [`custody_now`], for the function rather than a stop path. A contain
/// boot's function that no target names was never granted anything behind
/// the unit; and a boot whose unit never came up has nothing behind it.
fn touch_custody(function: Function) -> Custody {
    if let Some(settled) = crate::amdvi_hw::oracle_custody(function) {
        Custody::Enforced(settled)
    } else if let Some(settled) = crate::vtd_hw::custody(function) {
        Custody::Enforced(settled)
    } else if !active() || !unit_up() {
        Custody::Unenforced
    } else {
        match Name::ALL
            .iter()
            .copied()
            .find(|name| names_function(*name, function))
        {
            Some(name) if on_vtd() => Custody::Enforced(vtd::settled(name, function)),
            Some(name) => Custody::Enforced(
                driver_of(name).map_or(UNHELD, |driver| amd::settled(driver, function)),
            ),
            None => Custody::Unenforced,
        }
    }
}

/// Whether a register write (or a read that changes the device) to
/// `function` may happen now: steward ruling 2026-12-05 on outcome (iii),
/// condition 2, made structural (Codex review r3). False once the unit
/// behind a contained function is lost or the operator ended terminally,
/// for the rest of the boot. Every contained driver's register writer
/// (`device_mmio`) and the one configuration-space writer
/// (`pci::port::write`) ask it; a refused touch writes nothing. Reads only
/// latched software state: safe from the xHCI ISR.
pub fn device_touch_allowed(function: Function) -> bool {
    !crate::amdvi_hw::uncertain_registers(function)
        && authority::touch_allowed(touch_custody(function))
}

/// R4 under `stop`: `halt` is the device's own stop and returns whether the
/// device confirmed it; then Bus Master Enable, through the permission the
/// token gives for that result (`Stop::quiet`: under enforcement only after
/// a confirmed stop; with no enforcement always), then read back. No
/// unenforced request or device readback authorizes DMA reclamation.
pub fn run(
    stop: Stop,
    function: Function,
    halt: impl FnOnce() -> bool,
) -> (Outcome, Option<Reclaim>) {
    run_owned(stop, function, || Some(halt()))
}

/// [`run`] for a device firmware can take back: `halt` gives `None` when
/// the device is no longer the kernel's, and then nothing more is written,
/// Bus Master Enable included (audit #10).
pub fn run_owned(
    stop: Stop,
    function: Function,
    halt: impl FnOnce() -> Option<bool>,
) -> (Outcome, Option<Reclaim>) {
    run_halt(stop, function, || Halt::Reported(halt()))
}

pub enum Halt {
    Reported(Option<bool>),
    /// Both disable writes read back, but the 82540 has no drain status.
    E1000ControlsOff,
}

pub fn run_halt(
    stop: Stop,
    function: Function,
    halt: impl FnOnce() -> Halt,
) -> (Outcome, Option<Reclaim>) {
    let path = stop.path();
    let translation = stop.translation();
    let result = halt();
    let halted = match result {
        Halt::Reported(idle) => idle,
        Halt::E1000ControlsOff => Some(false),
    };
    // Codex review r2 (c): the token's condition is judged again now, after
    // the device's stop, for the bit and for the settlement decision.
    let now = custody_now(path, function);
    let clear = match halted.and_then(|idle| stop.quiet(idle, now)) {
        Some(quiet) => crate::pci::clear_bus_master(function, quiet),
        None => !crate::pci::bus_master(function),
    };
    let (outcome, reclaim) = stop.finish(halted == Some(true), clear, now);
    // Codex review r1 #5: `r3=` and `r4=` say which steps were confirmed,
    // so (ii) (R3 confirmed, R4 attempted and unconfirmed) reads as itself.
    let r4 = authority::R4::of(halted, clear);
    // For an enforced token, Blocked means finish rechecked the domain
    // after the halt. Quiet forbids a BME write without idle there. For an
    // unenforced token, finish alone proves neither custody nor BME clear.
    if matches!(path, Path::E1000Exit | Path::E1000Disable)
        && matches!(result, Halt::E1000ControlsOff)
        && match translation {
            Some(_) => outcome == Outcome::Blocked,
            None => outcome == Outcome::StopUnconfirmed && now == Custody::Unenforced && clear,
        }
    {
        E1000_DRAIN_UNCONFIRMED.store(true, Ordering::Release);
        crate::serial::write(if translation.is_some() {
            "E1000 RX/TX disabled, IOMMU domain blocked, DMA drain unconfirmed, no memory reclaimed\n"
        } else {
            "E1000 RX/TX disabled, bus mastering off, DMA drain unconfirmed\n"
        });
    } else if !outcome.device_stopped() || r4 != authority::R4::Confirmed {
        stop_incomplete();
    }
    let _ = authority::write_stop(
        &mut crate::serial::Serial,
        (function.bus, function.device, function.function),
        path,
        outcome,
        clear,
        translation,
        r4,
    );
    (outcome, reclaim)
}

/// A stop whose device has no confirmation of its own beyond `idle`, in one
/// call: [`stop`], then [`run`] with `idle` as the device's answer. Returns
/// whether Bus Master Enable reads back clear afterwards.
pub fn fence(path: Path, function: Function, idle: bool) -> bool {
    if let Ok(token) = stop(path, function) {
        run(token, function, || idle);
    }
    !crate::pci::bus_master(function)
}

/// Why the operator ends a target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    /// One target faulted; the others run on.
    Revoke,
    /// The unit was lost or failed: every target.
    Terminal,
    /// The kernel is exiting (`exit_qemu`, audit #9): every target, after
    /// the operator's last poll.
    Exit,
}

fn end_path(name: Name, why: End) -> Path {
    match (name, why) {
        (Name::Ahci, End::Revoke) => Path::AhciRevoke,
        (Name::Ahci, End::Terminal) => Path::AhciTerminal,
        (Name::Nvme, End::Revoke) => Path::NvmeRevoke,
        (Name::Nvme, End::Terminal) => Path::NvmeTerminal,
        (Name::Rtl8125, End::Revoke) => Path::Rtl8125Revoke,
        (Name::Rtl8125, End::Terminal) => Path::Rtl8125Terminal,
        (Name::Xhci, End::Revoke) => Path::XhciRevoke,
        (Name::Xhci, End::Terminal) => Path::XhciTerminal,
        (Name::IntelEth, End::Revoke) => Path::I219Revoke,
        (Name::IntelEth, End::Terminal) => Path::I219Terminal,
        (Name::Ahci, End::Exit) => Path::AhciExit,
        (Name::Nvme, End::Exit) => Path::NvmeExit,
        (Name::Hda, _) => Path::HdaStop,
        (Name::Rtl8125, End::Exit) => Path::Rtl8125Exit,
        (Name::Xhci, End::Exit) => Path::XhciExit,
        (Name::IntelEth, End::Exit) => Path::I219Exit,
    }
}

/// One target's end, the same steps on both backends (audit #14): R1 its
/// driver's service closed with no register access, then [`stop`] (R2 and
/// R3, now), and R4 only with the token it gives. A target already ended
/// (by a revoke, or by its driver's own stop) is not ended again.
pub fn end(name: Name, why: End) {
    let functions = if on_vtd() {
        vtd::functions(name)
    } else {
        driver_of(name).map_or([None; absd_kernel::amdvi::FAMILY_BANKS], amd::functions)
    };
    for function in functions.into_iter().flatten() {
        end_function(name, function, why);
    }
}

pub fn end_function(name: Name, function: Function, why: End) {
    crate::kernel_lock::assert_bsp_device_access();
    if ENDED.load(core::sync::atomic::Ordering::Acquire) & name_bit(name, function) != 0 {
        return;
    }
    // D1: a name the operator never took (no unit, a refused take, a
    // dropped target, a word naming an absent function) was never given DMA
    // by this boot and has no end to decide; the terminal transition already
    // ends only taken targets. Nothing is written and nothing is reported.
    // VT-d keeps its ends as they were (src/vtd_contain.rs holds no such
    // query).
    if (!on_vtd() && !driver_of(name).is_some_and(|driver| amd::taken(driver, function)))
        || (on_vtd()
            && matches!(name, Name::Hda | Name::Xhci | Name::Ahci | Name::Nvme)
            && !vtd::taken(name, function))
    {
        return;
    }
    match name {
        Name::Ahci => crate::ahci_block::contain_close(function),
        Name::Nvme => crate::nvme::contain_close(function),
        Name::Hda => crate::hda::contain_close(),
        Name::Rtl8125 => crate::rtl8125_device::contain_close(),
        Name::Xhci => crate::xhci::contain_close(function),
        Name::IntelEth => crate::i219_device::contain_close(),
    }
    let decided = stop(end_path(name, why), function);
    match name {
        Name::Ahci => crate::ahci_block::contain_stop(function, decided),
        Name::Nvme => crate::nvme::contain_stop(function, decided),
        Name::Hda => crate::hda::contain_stop(decided),
        Name::Rtl8125 => crate::rtl8125_device::contain_stop(decided),
        Name::Xhci => crate::xhci::contain_stop(function, decided),
        Name::IntelEth => crate::i219_device::contain_stop(decided),
    }
}

/// The exit's end of every target of a contain boot, in one order (audit
/// #9: before, the exit stopped the RTL8125 alone, before the operator's
/// poll, behind a fatal-only predicate). The operator polls first, so an
/// end it has already decided is not repeated; then every remaining target
/// ends through the same steps as a revoke. Outside a contain boot each
/// driver's own exit stop asks [`stop`] with its exit path.
pub fn exit() {
    poll();
    if !active() {
        return;
    }
    for name in [
        Name::Xhci,
        Name::IntelEth,
        Name::Rtl8125,
        Name::Nvme,
        Name::Hda,
        Name::Ahci,
    ] {
        end(name, End::Exit);
    }
}

/// The only source of a [`Takeover`]: a pre-grant stop of a function
/// firmware left running (the bind quiesce of an unbound master, a driver's
/// shutdown before its probe). Given only when this boot never exposed a
/// DMA surface of the function to its holder, the kernel holds its claim,
/// and the device's own ownership signal (`firmware_released`, judged by the
/// caller's sequence) does not name firmware. Bus Master Enable is then
/// cleared only once the takeover's stop confirmed the device idle
/// (`Takeover::quiet`).
pub fn takeover(
    path: TakeoverPath,
    function: Function,
    holder: Option<Name>,
    firmware_released: bool,
) -> Option<Takeover> {
    let granted = active()
        && holder.is_some_and(|name| {
            if on_vtd() {
                vtd::exposed_function(name, function)
            } else {
                driver_of(name).is_some_and(|driver| amd::exposed_function(driver, function))
            }
        });
    authority::takeover(
        path,
        crate::pci::requester(function),
        Ownership {
            granted,
            claimed: crate::pci::claimed(function),
            firmware_released,
        },
    )
}

/// The operator notice for a firmware-left display master whose DMA the
/// unit is about to block, on either backend (AMD-Vi blocks every display;
/// VT-d one behind an enabled unit, `select::Inherited::DisplayBlocked`).
/// Printed before the unit is enabled, on the screen at once and on
/// serial, so it is read while the display still shows what firmware put
/// there: a console scanned out from memory can stop when the unit comes up.
/// Other displays keep working, so the notice must be true of both, and it
/// must not send the reader to a serial port the machine may not have.
pub fn notice_display_blocked(function: Function) {
    crate::serial::write_now(format_args!(
        "DMA CONTAIN DISPLAY display=blocked pci={:02x}:{:02x}.{} bme=on-left-as-found grant=none\n\
         NOTICE: the firmware console on display {:02x}:{:02x}.{} may stop once the IOMMU unit is enabled; this boot continues.\n",
        function.bus,
        function.device,
        function.function,
        function.bus,
        function.device,
        function.function,
    ));
    crate::serial::quiet_notice(
        "Enabling device memory protection. The firmware display may freeze here.\n",
    );
}

/// [`notice_display_blocked`] for every inherited display master still
/// mastering: the AMD-Vi operator blocks every display it is not given.
pub fn notice_inherited_displays() {
    for master in crate::dma::inherited() {
        if absd_kernel::bind_admit::is_display(master.class)
            && crate::pci::bus_master(master.function)
        {
            notice_display_blocked(master.function);
        }
    }
}

/// Written and read by the BSP only, while it starts devices.
static mut DISK_REFUSALS: absd_kernel::disk_refusal::Refusals =
    absd_kernel::disk_refusal::Refusals::EMPTY;

/// Keep why a disk controller cannot be used, for the installer screen.
pub fn note_disk_refusal(f: Function, owner: Option<&str>, reason: core::fmt::Arguments<'_>) {
    crate::kernel_lock::assert_bsp_device_access();
    let at = dma_contain::Bdf {
        bus: f.bus,
        device: f.device,
        function: f.function,
    };
    unsafe { &mut *core::ptr::addr_of_mut!(DISK_REFUSALS) }.note(at, owner, reason);
}

pub fn show_disk_refusals() {
    crate::kernel_lock::assert_bsp_device_access();
    let refusals = unsafe { &*core::ptr::addr_of!(DISK_REFUSALS) };
    let _ = write!(crate::serial::UserText, "{refusals}");
}
