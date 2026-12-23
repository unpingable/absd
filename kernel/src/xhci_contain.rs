//! Who holds a contained xHCI, and what each revocation step does to it
//! (lane xhci-contain-20261203, review r1). Pure: the driver records where
//! the controller is, and the operator's R1 (close) and R4 (stop) ask here
//! what to act on.
//!
//! Containment is enabled inside the probe, before the keyboard runtime
//! exists. From that moment the controller is held by the probe, and a
//! revocation must still reach it: R1 marks it revoked (the runtime is
//! then created quarantined), R4 halts it through the handle the probe left
//! when containment was enabled. Once the runtime holds it, R1 quarantines
//! the runtime and R4 halts through the runtime's controller.
//!
//! A quarantine the driver starts itself also retires the operator target,
//! blocking it at the IOMMU and leaving Bus Master Enable unless quiescence
//! was confirmed ([`quarantine_clears_bus_master`], owner ruling
//! 2026-12-04); one the operator starts (R1) does not, because the operator
//! retires the target itself as R2. Retiring twice is harmless in the operator (its
//! `retired` latch), but the two are kept apart so the order R1, R2, R3, R4
//! is the operator's alone.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Holder {
    /// Not contained, or the probe gave up (custody returned to the
    /// operator, the controller halted by the probe's own release).
    Nobody,
    /// Containment enabled; the keyboard runtime does not hold it yet.
    Probe,
    Runtime,
}

/// What one revocation step acts on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Act {
    Nothing,
    /// R1 while probing: recorded; the runtime starts quarantined.
    FenceProbe,
    /// R1: the runtime quarantined (no register access).
    QuarantineRuntime,
    /// R4 through the handle taken when containment was enabled.
    HaltThroughHandle,
    /// R4 through the runtime's controller.
    HaltThroughRuntime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Holding {
    holder: Holder,
    revoked: bool,
}

impl Holding {
    pub const NONE: Holding = Holding {
        holder: Holder::Nobody,
        revoked: false,
    };

    pub fn holder(&self) -> Holder {
        self.holder
    }

    pub fn revoked(&self) -> bool {
        self.revoked
    }

    /// The operator took the controller (`contain::take` succeeded).
    pub fn enabled(&mut self) {
        *self = Holding {
            holder: Holder::Probe,
            revoked: false,
        };
    }

    /// The probe failed after containment was enabled: the controller was
    /// stopped through the stop authority's token, or left (refused), and
    /// the operator target was abandoned.
    pub fn released(&mut self) {
        self.holder = Holder::Nobody;
    }

    /// The keyboard runtime takes the controller. True: it was revoked while
    /// probing, and the runtime must start quarantined.
    pub fn to_runtime(&mut self) -> bool {
        if self.holder == Holder::Probe {
            self.holder = Holder::Runtime;
        }
        self.revoked
    }

    /// R1.
    pub fn close(&mut self) -> Act {
        self.revoked = true;
        match self.holder {
            Holder::Nobody => Act::Nothing,
            Holder::Probe => Act::FenceProbe,
            Holder::Runtime => Act::QuarantineRuntime,
        }
    }

    /// R4 (and the terminal transition's driver stop), only with the one
    /// stop authority's token (`stop_authority::Stop`, lane
    /// generic-contain-consolidate-20261204).
    pub fn stop(&self, _permit: &crate::stop_authority::Stop) -> Act {
        match self.holder {
            Holder::Probe if cfg!(absd_mutant_xhci_probe_unreachable) => Act::Nothing,
            Holder::Nobody => Act::Nothing,
            Holder::Probe => Act::HaltThroughHandle,
            Holder::Runtime => Act::HaltThroughRuntime,
        }
    }
}

/// The halt R4 performs through the handle the probe saved when
/// containment was enabled (the driver's `Stopper`: raw registers,
/// ownership read first, bounded `xhci_quiesce::halt`).
pub trait Halt {
    fn halt(&mut self) -> bool;
}

/// What R4 did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stopped {
    Nothing,
    /// Halted through the saved handle; whether HCHalted was read.
    Handle(bool),
    /// The runtime's controller is to be halted.
    Runtime,
}

/// [`Holding`] with the probe's saved halt handle (review r2). The handle
/// stays valid until the holder has switched to the runtime, and R4 through
/// it runs once and consumes it. While the probe holds a revoked
/// controller, [`Probe::may_touch`] is false: the driver checks it before
/// every register access, so a revoked probe makes no further access.
pub struct Probe<H> {
    holding: Holding,
    handle: Option<H>,
}

impl<H: Halt> Probe<H> {
    pub const NONE: Probe<H> = Probe {
        holding: Holding::NONE,
        handle: None,
    };

    pub fn holding(&self) -> Holding {
        self.holding
    }

    /// `contain::take` succeeded: the probe holds it, with `handle` for R4.
    pub fn enabled(&mut self, handle: H) {
        self.holding.enabled();
        self.handle = Some(handle);
    }

    /// The probe failed after the take (custody handed back, controller
    /// halted by the probe's release).
    pub fn released(&mut self) {
        self.holding.released();
        self.handle = None;
    }

    /// Whether the driver may access the controller's registers: not once
    /// a revocation reached it before the runtime held it, whether the probe
    /// still holds it or released it (audit #3: a release never lifts the
    /// revocation's fence). The runtime has its own quarantine.
    pub fn may_touch(&self) -> bool {
        // Mutant: the release lifts the fence (the rule at 6cb1e9d0).
        let held = if cfg!(absd_mutant_xhci_release_lifts_fence) {
            self.holding.holder() == Holder::Probe
        } else {
            self.holding.holder() != Holder::Runtime
        };
        cfg!(absd_mutant_xhci_probe_ignores_revoked) || !(held && self.holding.revoked())
    }

    /// The runtime takes the controller: the holder switches first, then the
    /// handle is dropped, so no step between finds the probe holder without
    /// its handle. True: revoked while probing; the runtime starts
    /// quarantined and is never posted or serviced.
    pub fn to_runtime(&mut self) -> bool {
        let revoked = self.holding.to_runtime();
        self.handle = None;
        revoked
    }

    /// R1.
    pub fn close(&mut self) -> Act {
        let act = self.holding.close();
        if cfg!(absd_mutant_xhci_probe_stop_cleared_early) {
            self.handle = None;
        }
        act
    }

    /// R4: at most one halt through the handle, only with the stop
    /// authority's token.
    pub fn stop(&mut self, permit: &crate::stop_authority::Stop) -> Stopped {
        match self.holding.stop(permit) {
            Act::HaltThroughHandle => match self.handle.take() {
                Some(mut handle) => Stopped::Handle(handle.halt()),
                None => Stopped::Nothing,
            },
            Act::HaltThroughRuntime => Stopped::Runtime,
            _ => Stopped::Nothing,
        }
    }
}

/// Who started a quarantine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum By {
    /// The keyboard runtime's own failure handling.
    Driver,
    /// The operator's R1.
    Operator,
}

/// Whether a quarantine also retires the operator target.
pub fn quarantine_retires(by: By) -> bool {
    by == By::Driver || cfg!(absd_mutant_xhci_quarantine_retires)
}

/// Owner ruling 2026-12-04 (P4): "Quarantined xHCI: block at the IOMMU
/// where safe, respecting unresolved firmware ownership and reserved-region
/// obligations. Clear BME only after legitimate ownership and confirmed
/// quiescence." A quarantine the driver starts retires the target with its
/// DTE blocked at the operator's next poll (R3), and clears Bus Master
/// Enable only when `xhci_quiesce::quiesce` confirmed `Quiesced` under
/// ownership the driver still holds. The driver's quarantine makes no
/// register access (ownership may already be lost), so it never confirms
/// that, and the bit stays as it is behind the blocked DTE. The operator's
/// own R1-R4 keep their order (R2 is the operator's).
pub fn quarantine_clears_bus_master(by: By, quiesced: bool) -> bool {
    match by {
        By::Driver => quiesced || cfg!(absd_mutant_xhci_quarantine_clears_bme),
        // Not reached: the operator's R1 does not retire (R2 is its own).
        By::Operator => false,
    }
}

/// The keyboard runtime's shutdown halt (Codex review r1 #3: before, the
/// runtime cleared USBCMD.RUN and asked for `XhciShutdown` one phase
/// later, so a refusal followed a halt already written). The permit is
/// asked for first and held across the halt's phases; the halt is written
/// only once it is held, and R4 consumes it.
#[derive(Debug, Default)]
pub struct Shutdown {
    permit: Option<crate::stop_authority::Stop>,
}

impl Shutdown {
    pub const fn new() -> Shutdown {
        Shutdown { permit: None }
    }

    /// The stop authority's answer. True: the halt may be written now.
    pub fn authorized(
        &mut self,
        decided: Result<crate::stop_authority::Stop, crate::stop_authority::Outcome>,
    ) -> bool {
        self.permit = decided.ok();
        // Mutant: a refused shutdown still writes the halt.
        self.permit.is_some() || cfg!(absd_mutant_xhci_halt_before_authority)
    }

    /// The permit for R4, once.
    pub fn take(&mut self) -> Option<crate::stop_authority::Stop> {
        self.permit.take()
    }
}

/// Where the operator's R1 turns a contained controller's interrupt route
/// off (Codex review r3 #2). In its configuration space (MSI or MSI-X
/// Enable off, read back) only while the device may be touched: the unit
/// behind it usable and the operator not ended. Once the unit is lost or
/// the operator ended terminally, on the kernel's side only: the ISR's
/// state is retired, so a late interrupt is acknowledged at the BSP's LAPIC
/// and nothing reaches the device (steward ruling 2026-12-05 on outcome
/// (iii), condition 2). A storm the device may still raise is the
/// kernel's to absorb, not the device's to be told.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Teardown {
    Device,
    Kernel,
}

pub fn interrupt_teardown(device_touch: bool) -> Teardown {
    // Mutant: R1 writes the route's configuration whatever the unit (the
    // terminal path at 3a7a253c).
    if device_touch || cfg!(absd_mutant_xhci_teardown_after_loss) {
        Teardown::Device
    } else {
        Teardown::Kernel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stop_authority::{self as authority, Custody, Path, Settled};
    use crate::xhci_legacy::LegacyAccess;

    /// Codex review r3 #2: the interrupt route is torn down in the device
    /// only while it may be touched; after the loss, in the kernel only.
    /// Does not compile at 3a7a253c (no `interrupt_teardown`).
    #[test]
    fn a_lost_unit_tears_the_interrupt_down_on_the_kernel_side_only() {
        assert_eq!(interrupt_teardown(true), Teardown::Device);
        assert_eq!(interrupt_teardown(false), Teardown::Kernel);
    }

    /// The token R4 needs: R3 completed on a usable unit.
    fn token() -> authority::Stop {
        authority::authorize(
            Path::XhciRevoke,
            0x0400,
            Custody::Enforced(Settled {
                exposed: true,
                unit_usable: true,
                dte_blocked: true,
            }),
        )
        .unwrap()
    }
    use crate::xhci_quiesce::{self as quiesce, Registers};
    use core::cell::Cell;

    /// A register file: a running controller that halts `halt_ticks`
    /// after Run/Stop is cleared, counting every access.
    struct File {
        usbcmd: Cell<u32>,
        cleared_at: Cell<Option<u64>>,
        now: Cell<u64>,
        halt_ticks: u64,
        accesses: Cell<u32>,
        usbcmd_writes: Cell<u32>,
    }

    impl File {
        fn running(halt_ticks: u64) -> File {
            File {
                usbcmd: Cell::new(quiesce::USBCMD_RUN),
                cleared_at: Cell::new(None),
                now: Cell::new(0),
                halt_ticks,
                accesses: Cell::new(0),
                usbcmd_writes: Cell::new(0),
            }
        }
        fn halted(&self) -> bool {
            self.cleared_at
                .get()
                .is_some_and(|at| self.now.get() - at >= self.halt_ticks)
        }
    }

    /// The saved handle, over the register file.
    struct Handle<'a>(&'a File);

    impl Registers for Handle<'_> {
        fn read_usbcmd(&mut self) -> u32 {
            self.0.accesses.set(self.0.accesses.get() + 1);
            self.0.usbcmd.get()
        }
        fn write_usbcmd(&mut self, value: u32) {
            self.0.accesses.set(self.0.accesses.get() + 1);
            self.0.usbcmd_writes.set(self.0.usbcmd_writes.get() + 1);
            if value & quiesce::USBCMD_RUN == 0 && self.0.cleared_at.get().is_none() {
                self.0.cleared_at.set(Some(self.0.now.get()));
            }
            self.0.usbcmd.set(value);
        }
        fn read_usbsts(&mut self) -> u32 {
            self.0.accesses.set(self.0.accesses.get() + 1);
            if self.0.halted() {
                quiesce::USBSTS_HALTED
            } else {
                0
            }
        }
        fn now(&mut self) -> u64 {
            self.0.now.get()
        }
        fn pause(&mut self) -> bool {
            self.0.now.set(self.0.now.get() + 1);
            true
        }
        fn legacy(&mut self) -> Option<&mut dyn LegacyAccess> {
            None
        }
        fn clear_bus_master(&mut self) {}
        fn bus_master(&mut self) -> bool {
            false
        }
    }

    impl Halt for Handle<'_> {
        fn halt(&mut self) -> bool {
            quiesce::halted(self.read_usbsts()) || quiesce::halt(self, 20, 0).is_ok()
        }
    }

    /// The probe's enumeration as the driver runs it: every register
    /// access is preceded by `may_touch`.
    fn enumerate(probe: &Probe<Handle<'_>>, file: &File, steps: u32) -> u32 {
        let mut done = 0;
        for _ in 0..steps {
            if !probe.may_touch() {
                break;
            }
            file.accesses.set(file.accesses.get() + 1);
            done += 1;
        }
        done
    }

    #[test]
    fn a_revocation_while_the_probe_holds_it_halts_once_through_the_saved_handle() {
        let file = File::running(3);
        let mut probe = Probe::NONE;
        probe.enabled(Handle(&file));
        assert_eq!(enumerate(&probe, &file, 4), 4);
        // The operator's poll lands mid-enumeration: R1, then R4.
        assert_eq!(probe.close(), Act::FenceProbe);
        let before = file.accesses.get();
        assert_eq!(enumerate(&probe, &file, 4), 0, "the revoked probe went on");
        assert_eq!(file.accesses.get(), before);
        assert_eq!(probe.stop(&token()), Stopped::Handle(true));
        assert!(file.halted());
        assert_eq!(file.usbcmd.get() & quiesce::USBCMD_RUN, 0);
        assert_eq!(file.usbcmd_writes.get(), 1, "one Run/Stop clear");
        assert!(file.now.get() <= 20, "bounded");
        // A second R4 (the terminal transition's stop) halts nothing again.
        let writes = file.usbcmd_writes.get();
        assert_eq!(probe.stop(&token()), Stopped::Nothing);
        assert_eq!(file.usbcmd_writes.get(), writes);
        // The runtime built afterwards starts quarantined: never posted or
        // serviced, and its own R4 goes through the runtime.
        assert!(probe.to_runtime(), "runtime would be posted");
        assert_eq!(probe.stop(&token()), Stopped::Runtime);
    }

    #[test]
    fn the_handover_keeps_a_handle_until_the_runtime_holds_it() {
        let file = File::running(1);
        let mut probe = Probe::NONE;
        probe.enabled(Handle(&file));
        assert!(!probe.to_runtime());
        assert_eq!(probe.holding().holder(), Holder::Runtime);
        assert!(probe.may_touch());
        assert_eq!(probe.close(), Act::QuarantineRuntime);
        assert_eq!(probe.stop(&token()), Stopped::Runtime);
        assert_eq!(file.usbcmd_writes.get(), 0, "the handle was not used");
    }

    #[test]
    fn a_fault_during_enumeration_reaches_a_halt() {
        let mut holding = Holding::NONE;
        holding.enabled();
        // Revoked while the probe still holds the controller.
        assert_eq!(holding.close(), Act::FenceProbe);
        assert_eq!(holding.stop(&token()), Act::HaltThroughHandle);
        // The runtime that takes it over starts quarantined.
        assert!(holding.to_runtime());
        assert_eq!(holding.holder(), Holder::Runtime);
        assert_eq!(holding.stop(&token()), Act::HaltThroughRuntime);
    }

    #[test]
    fn a_fault_after_the_handover_reaches_the_runtime() {
        let mut holding = Holding::NONE;
        holding.enabled();
        assert!(!holding.to_runtime());
        assert_eq!(holding.close(), Act::QuarantineRuntime);
        assert_eq!(holding.stop(&token()), Act::HaltThroughRuntime);
    }

    /// Audit #3: a probe revoked mid-enumeration (R1 FenceProbe) whose
    /// errors then release it stays fenced: the release never makes the
    /// controller touchable again. At 6cb1e9d0 `released()` set the holder
    /// to Nobody and `may_touch` was true again (the assertion fails there;
    /// `stop(&token())` does not compile there).
    #[test]
    fn a_release_never_lifts_a_revocations_fence() {
        let file = File::running(1);
        let mut probe = Probe::NONE;
        probe.enabled(Handle(&file));
        assert_eq!(probe.close(), Act::FenceProbe);
        assert!(!probe.may_touch());
        probe.released();
        assert!(!probe.may_touch(), "the release lifted the fence");
        assert_eq!(probe.stop(&token()), Stopped::Nothing);
        // A release with no revocation leaves nothing fenced.
        let mut clean = Probe::NONE;
        clean.enabled(Handle(&file));
        clean.released();
        assert!(clean.may_touch());
    }

    #[test]
    fn nothing_is_held_before_containment_or_after_a_failed_probe() {
        let mut holding = Holding::NONE;
        assert_eq!(holding.stop(&token()), Act::Nothing);
        holding.enabled();
        holding.released();
        assert_eq!(holding.close(), Act::Nothing);
        assert_eq!(holding.stop(&token()), Act::Nothing);
        // A released controller never reaches a runtime as held.
        holding.to_runtime();
        assert_eq!(holding.holder(), Holder::Nobody);
    }

    #[test]
    fn only_the_drivers_own_quarantine_retires_the_target() {
        assert!(quarantine_retires(By::Driver));
        assert!(!quarantine_retires(By::Operator));
    }

    /// P4 (owner ruling 2026-12-04): the driver's quarantine blocks the
    /// controller at the IOMMU and clears Bus Master Enable only after a
    /// confirmed `Quiesced`; the keyboard's quarantine, which touches no
    /// register, retires through the operator path that keeps the bit.
    #[test]
    fn a_driver_quarantine_blocks_at_the_iommu_and_keeps_bus_mastering() {
        assert!(!quarantine_clears_bus_master(By::Driver, false));
        assert!(quarantine_clears_bus_master(By::Driver, true));
        assert!(!quarantine_clears_bus_master(By::Operator, false));
        let keyboard = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/xhci_keyboard.rs"),
        )
        .unwrap();
        let retire = &keyboard[keyboard.find("fn retire_if(").unwrap()..];
        let retire = &retire[..retire.find("\n    }\n").unwrap()];
        assert!(retire.contains("quarantine_clears_bus_master(by, false)"));
        // R2 alone (no register written), and the bit only through the
        // stop authority's token.
        assert!(retire.contains("crate::contain::retire_xhci(self.controller.function)"));
        assert!(
            retire.contains("crate::contain::stop(") && retire.contains("Path::XhciQuarantine")
        );
        assert!(!retire.contains("pci::disable_dma"));
    }

    /// Codex review r1 #3: the runtime's halt is written only under a held
    /// permit; a refused shutdown writes nothing. Does not compile at
    /// 8f187308.
    #[test]
    fn the_runtime_halt_is_written_only_under_a_held_permit() {
        let mut refused = Shutdown::new();
        assert!(!refused.authorized(Err(authority::Outcome::Lost)));
        assert!(refused.take().is_none());
        let mut held = Shutdown::new();
        assert!(held.authorized(Ok(token())));
        assert!(held.take().is_some());
        assert!(held.take().is_none());
    }
}
