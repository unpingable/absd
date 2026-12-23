//! An xHCI controller's firmware handoff and quiescence, as one bounded
//! sequence shared by the bound driver (src/xhci.rs) and by the kernel when
//! it deliberately does not bind a controller. Host-tested here; the kernel
//! supplies the registers through [`Registers`].
//!
//! The order is the contract, and every step is bounded and read back:
//!
//! 1. As found: USBCMD and USBSTS read; an all-ones read is a function that
//!    is not answering, and nothing is written.
//! 2. Firmware handoff, when the controller has a USB Legacy Support
//!    capability (`xhci_legacy::handoff`: OS semaphore requested, the BIOS
//!    semaphore awaited within a bound, SMI enables cleared only once the
//!    OS owns it). Firmware that keeps the controller is
//!    [`Outcome::FirmwareRetained`]; contradictory or unreadable semaphores,
//!    or SMIs that stay enabled, are [`Outcome::Unresolved`].
//! 3. Ownership re-read before each later write.
//! 4. Controller Not Ready awaited clear.
//! 5. Run/Stop cleared and HCHalted awaited (skipped when already halted).
//! 6. Optionally, Host Controller Reset and its completion awaited.
//! 7. Idle confirmed: USBCMD.RS clear, USBSTS.HCH set, CNR, HSE and HCE
//!    clear, ownership still held.
//!
//! After any verdict other than [`Outcome::Quiesced`] this module writes
//! nothing more: no USBLEGSUP or USBLEGCTLSTS write (the handoff has already
//! withdrawn ABSD's own request where it made one), no USBCMD write and no
//! Bus Master Enable change. Its caller may still restore PCI COMMAND
//! memory decode if ABSD turned it on to read the registers
//! (`xhci::quiesce_unbound`); that is the only later write. [`unbound`] is the deliberate non-binding use: it clears
//! Bus Master Enable only on `Quiesced`, after HCHalted has been read, and
//! reads it back. Clearing bus mastering alone does not establish that DMA
//! the controller had already issued has settled; HCHalted is the
//! controller's own statement that it has stopped (xHCI 1.2 section 5.4.2,
//! USBSTS.HCH; recalled, unverified here against the text).
//!
//! What this does not establish: that firmware's SMM code will not touch
//! the controller again later (after a confirmed handoff with the SMI
//! enables cleared it has no architected reason to), or that DMA issued
//! before the kernel arrived did not land. Callers must not turn
//! `Quiesced` into a system-wide isolation claim on its own.

use crate::xhci_legacy::{self, Confirmed, HandoffError, LegacyAccess};

pub const USBCMD_RUN: u32 = 1;
pub const USBCMD_RESET: u32 = 1 << 1;
pub const USBSTS_HALTED: u32 = 1;
pub const USBSTS_HOST_SYSTEM_ERROR: u32 = 1 << 2;
pub const USBSTS_NOT_READY: u32 = 1 << 11;
pub const USBSTS_HOST_CONTROLLER_ERROR: u32 = 1 << 12;

/// The registers and clock one controller's quiescence uses.
pub trait Registers {
    fn read_usbcmd(&mut self) -> u32;
    fn write_usbcmd(&mut self, value: u32);
    fn read_usbsts(&mut self) -> u32;
    /// Monotonic ticks.
    fn now(&mut self) -> u64;
    /// Waits for the next tick; false refuses a stalled clock.
    fn pause(&mut self) -> bool;
    /// The USB Legacy Support registers, when the controller has the
    /// capability.
    fn legacy(&mut self) -> Option<&mut dyn LegacyAccess>;
    /// Clears PCI Bus Master Enable (configuration write).
    fn clear_bus_master(&mut self);
    /// PCI Bus Master Enable as read.
    fn bus_master(&mut self) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepError {
    Timeout(&'static str),
    ClockStalled,
}

/// Polls `done` until it holds or `limit` ticks pass: up to `spins` busy
/// polls first, then one poll per tick. This is the bound driver's
/// `wait_until`, unchanged.
pub fn wait<R: Registers + ?Sized>(
    regs: &mut R,
    what: &'static str,
    limit: u64,
    spins: u32,
    mut done: impl FnMut(&mut R) -> bool,
) -> Result<(), StepError> {
    let start = regs.now();
    let mut spun = 0u32;
    loop {
        if done(regs) {
            return Ok(());
        }
        if spun < spins {
            spun += 1;
            core::hint::spin_loop();
            continue;
        }
        if regs.now().wrapping_sub(start) > limit {
            return Err(StepError::Timeout(what));
        }
        if !regs.pause() {
            return Err(StepError::ClockStalled);
        }
    }
}

/// HCHalted, with an all-ones read (the function not answering) taken as
/// not halted.
pub fn halted(status: u32) -> bool {
    status != u32::MAX && status & USBSTS_HALTED != 0
}

/// Step 4: Controller Not Ready awaited clear.
pub fn ready<R: Registers + ?Sized>(regs: &mut R, limit: u64, spins: u32) -> Result<(), StepError> {
    wait(regs, "controller not ready", limit, spins, |r| {
        r.read_usbsts() & USBSTS_NOT_READY == 0
    })
}

/// Step 5: Run/Stop cleared (the rest of USBCMD written back as read), then
/// HCHalted awaited.
pub fn halt<R: Registers + ?Sized>(regs: &mut R, limit: u64, spins: u32) -> Result<(), StepError> {
    let command = regs.read_usbcmd();
    regs.write_usbcmd(command & !USBCMD_RUN);
    wait(regs, "halt", limit, spins, |r| halted(r.read_usbsts()))
}

/// Step 6: HCRST, then HCRST and CNR awaited clear. Only on a halted
/// controller.
pub fn reset<R: Registers + ?Sized>(regs: &mut R, limit: u64, spins: u32) -> Result<(), StepError> {
    regs.write_usbcmd(USBCMD_RESET);
    wait(regs, "reset", limit, spins, |r| {
        r.read_usbcmd() & USBCMD_RESET == 0 && r.read_usbsts() & USBSTS_NOT_READY == 0
    })
}

/// Step 2, for the bound driver and [`quiesce`]: the handoff itself
/// (`xhci_legacy::handoff`). Composition (xhci-contain with xhci-msi): the
/// lane's `Deadline` wrapper refused a release first read past the bound;
/// xhci-msi 7aa32d2a makes `xhci_legacy::negotiate` refuse it itself (its
/// mutant `legacy-deadline-one-late`), so the wrapper was a second copy
/// whose mutant no test could kill and is removed.
pub fn handoff(
    access: &mut (impl LegacyAccess + ?Sized),
    limit: u64,
) -> Result<Confirmed, HandoffError> {
    if access.installer() {
        xhci_legacy::installer_handoff(access, limit.max(2000))
    } else {
        xhci_legacy::handoff(access, limit)
    }
}

/// Bounds for [`quiesce`], in ticks, and the busy polls before each wait
/// starts counting ticks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub handoff_ticks: u64,
    pub ready_ticks: u64,
    pub halt_ticks: u64,
    pub reset_ticks: u64,
    pub spins: u32,
    /// Also reset the controller once halted.
    pub reset: bool,
}

/// USBCMD and USBSTS as first read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Found {
    pub usbcmd: u32,
    pub usbsts: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quiesced {
    pub found: Found,
    /// The handoff, when there was a legacy capability.
    pub handoff: Option<Confirmed>,
    /// Whether Run/Stop had to be cleared (false: found halted).
    pub halted_by_absd: bool,
    pub reset: bool,
    /// USBCMD and USBSTS as last confirmed.
    pub usbcmd: u32,
    pub usbsts: u32,
}

/// Firmware kept the controller: the handoff's bounded wait ended with the
/// BIOS semaphore still set and ABSD's request withdrawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retained {
    pub found: Found,
    pub error: HandoffError,
    /// USBLEGSUP after the withdrawal.
    pub legsup: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unresolved {
    /// USBCMD or USBSTS read all-ones.
    NotResponding,
    /// The handoff ended without a clear owner, or with SMIs stuck on
    /// (`custody` is `xhci_legacy::custody`'s label).
    Handoff {
        error: HandoffError,
        custody: &'static str,
    },
    /// The semaphores stopped showing the OS as owner before a later step.
    OwnershipLost(HandoffError),
    NotReady(StepError),
    Halt(StepError),
    Reset(StepError),
    /// The confirming read did not show an idle, halted controller.
    NotIdle {
        usbcmd: u32,
        usbsts: u32,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Quiesced(Quiesced),
    FirmwareRetained(Retained),
    Unresolved(Unresolved),
}

impl Outcome {
    pub fn word(&self) -> &'static str {
        match self {
            Outcome::Quiesced(_) => "quiesced",
            Outcome::FirmwareRetained(_) => "firmware-retained",
            Outcome::Unresolved(_) => "unresolved",
        }
    }

    /// The one verdict under which a caller may change the controller
    /// further (clear bus mastering, or hand it to a domain).
    pub fn quiesced(&self) -> bool {
        matches!(self, Outcome::Quiesced(_)) || cfg!(absd_mutant_quiesce_touch_unresolved)
    }
}

/// The legacy registers, as the sequence sees them.
fn legacy_of<R: Registers + ?Sized>(regs: &mut R) -> Option<&mut dyn LegacyAccess> {
    if cfg!(absd_mutant_quiesce_skip_handoff) {
        return None;
    }
    regs.legacy()
}

fn holds<R: Registers + ?Sized>(regs: &mut R) -> Result<(), HandoffError> {
    match legacy_of(regs) {
        None => Ok(()),
        Some(access) => xhci_legacy::holds(access),
    }
}

/// Steps 1 to 7. See the module documentation.
pub fn quiesce<R: Registers + ?Sized>(regs: &mut R, plan: Plan) -> Outcome {
    let found = Found {
        usbcmd: regs.read_usbcmd(),
        usbsts: regs.read_usbsts(),
    };
    if found.usbcmd == u32::MAX || found.usbsts == u32::MAX {
        return Outcome::Unresolved(Unresolved::NotResponding);
    }
    let confirmed = match legacy_of(regs) {
        None => None,
        Some(access) => match handoff(access, plan.handoff_ticks) {
            Ok(done) => Some(done),
            Err(error) => {
                let legsup = access.read_legsup();
                return match xhci_legacy::custody(error, legsup) {
                    "firmware" => Outcome::FirmwareRetained(Retained {
                        found,
                        error,
                        legsup,
                    }),
                    custody => Outcome::Unresolved(Unresolved::Handoff { error, custody }),
                };
            }
        },
    };
    let lost = |error| Outcome::Unresolved(Unresolved::OwnershipLost(error));
    if let Err(error) = holds(regs) {
        return lost(error);
    }
    if let Err(error) = ready(regs, plan.ready_ticks, plan.spins) {
        return Outcome::Unresolved(Unresolved::NotReady(error));
    }
    let halted_by_absd = !halted(regs.read_usbsts());
    if halted_by_absd {
        if let Err(error) = holds(regs) {
            return lost(error);
        }
        if let Err(error) = halt(regs, plan.halt_ticks, plan.spins) {
            if cfg!(absd_mutant_quiesce_touch_unresolved) {
                let _ = reset(regs, plan.reset_ticks, plan.spins);
            }
            return Outcome::Unresolved(Unresolved::Halt(error));
        }
    }
    if plan.reset {
        if let Err(error) = holds(regs) {
            return lost(error);
        }
        if let Err(error) = reset(regs, plan.reset_ticks, plan.spins) {
            return Outcome::Unresolved(Unresolved::Reset(error));
        }
    }
    if let Err(error) = holds(regs) {
        return lost(error);
    }
    let usbcmd = regs.read_usbcmd();
    let usbsts = regs.read_usbsts();
    let idle = usbcmd != u32::MAX
        && usbcmd & USBCMD_RUN == 0
        && halted(usbsts)
        && usbsts & (USBSTS_NOT_READY | USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR)
            == 0;
    if !idle {
        return Outcome::Unresolved(Unresolved::NotIdle { usbcmd, usbsts });
    }
    Outcome::Quiesced(Quiesced {
        found,
        handoff: confirmed,
        halted_by_absd,
        reset: plan.reset,
        usbcmd,
        usbsts,
    })
}

/// Bus Master Enable after a deliberate non-binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusMaster {
    /// Quiesced, then cleared and read back clear.
    Cleared,
    /// Quiesced and cleared, but it still reads set.
    Stuck,
    /// Quiesced, and it was already clear: nothing written.
    WasClear,
    /// Not quiesced: left exactly as it was.
    Left,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unbound {
    pub outcome: Outcome,
    pub bus_master: BusMaster,
}

impl Unbound {
    /// Whether this controller still counts against a system-wide DMA
    /// isolation claim: anything but quiesced with bus mastering read
    /// back clear.
    pub fn degrades_isolation(&self) -> bool {
        !(matches!(self.outcome, Outcome::Quiesced(_))
            && matches!(self.bus_master, BusMaster::Cleared | BusMaster::WasClear))
    }

    /// The non-binding as the binding planner's stop sequence for an xHCI
    /// (`device_stop::Sequence::XhciHandoffHalt`, src/bind.rs
    /// `Masters::stop`): confirmed only by a `Quiesced` outcome. Firmware
    /// that kept the controller, or a handoff or halt that could not be
    /// established, is not a stop, so the planner leaves the function
    /// unresolved and automatic containment is not entered over it.
    pub fn stop_result(&self) -> Result<(), crate::device_stop::Failure> {
        use crate::device_stop::Failure;
        // Mutant: any outcome counts as a confirmed stop.
        if cfg!(absd_mutant_bind_xhci_stop_unquiesced) {
            return Ok(());
        }
        match self.outcome {
            Outcome::Quiesced(_) => Ok(()),
            Outcome::FirmwareRetained(_) => Err(Failure::FirmwareOwned("xhci-firmware-retained")),
            Outcome::Unresolved(Unresolved::NotResponding) => {
                Err(Failure::Unconfirmed("xhci-not-responding"))
            }
            Outcome::Unresolved(_) => Err(Failure::Unconfirmed("xhci-unresolved")),
        }
    }
}

/// The deliberate non-binding of a controller the kernel will not drive:
/// [`quiesce`] (with reset when `plan.reset`), then Bus Master Enable
/// cleared only if the outcome is `Quiesced`, and read back.
pub fn unbound<R: Registers + ?Sized>(regs: &mut R, plan: Plan) -> Unbound {
    if cfg!(absd_mutant_quiesce_bme_before_halt) && regs.bus_master() {
        regs.clear_bus_master();
    }
    let outcome = quiesce(regs, plan);
    if !outcome.quiesced() {
        return Unbound {
            outcome,
            bus_master: BusMaster::Left,
        };
    }
    if !regs.bus_master() {
        return Unbound {
            outcome,
            bus_master: BusMaster::WasClear,
        };
    }
    regs.clear_bus_master();
    Unbound {
        outcome,
        bus_master: if regs.bus_master() {
            BusMaster::Stuck
        } else {
            BusMaster::Cleared
        },
    }
}

#[cfg(test)]
mod tests;
