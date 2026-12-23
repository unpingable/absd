//! One stop authority for every driver on every backend (lane
//! generic-contain-consolidate-20261204). Pure: the kernel's containment
//! layer (src/contain.rs, and the #116 oracle session in src/amdvi_hw.rs)
//! asks the backend what holds now and mints here; every driver's stop
//! takes what is minted.
//!
//! Owner direction 2026-12-04: "A failure in the enforcement mechanism must
//! not authorize an operation that the enforcement mechanism would
//! ordinarily prohibit. Cleanup is not exempt from authority checks."
//!
//! A function that was given DMA in this boot is stopped (reset, halted,
//! its engines stopped, quiesced, its Bus Master Enable cleared, fenced)
//! only through a [`Stop`]. A [`Stop`] has private fields, is neither
//! `Clone` nor `Copy`, and is made only by [`authorize`]:
//!
//! - under enforcement (a `dma-contain` boot on either backend, or the #116
//!   session), only when the operator reports the function's block (R3:
//!   DTE or context entry blocked, invalidation completed) on a usable unit,
//!   or the function was never exposed and the unit still vouches for the
//!   blocked form it has had since bring-up;
//! - with no enforcement in this boot (the development profile, an
//!   ordinary boot), always: no mechanism exists whose failure could be at
//!   stake, and the ordinary DMA policy armed the function.
//!
//! Every other answer is a refusal carrying the end it leaves: containment
//! lost or unconfirmed ([`Outcome::Lost`]). Nothing is written then.
//!
//! A function never given DMA in this boot that firmware left running is a
//! different case: the takeover's [`Takeover`], minted by [`takeover`] only
//! from established ownership.
//!
//! Bus Master Enable is cleared only through a [`Quiet`], which a [`Stop`]
//! or a [`Takeover`] gives once the device's own status confirmed it idle
//! (audit #10: one rule for when BME may be cleared). The one exception is
//! a [`Stop`] with no enforcement in the boot: there BME is the only fence
//! between the device and memory, so it is cleared whether or not the stop
//! was confirmed.
//!
//! Every end of a DMA surface is one of three [`Outcome`]s. Pages a device
//! was granted are reused only with a [`Reclaim`], which only outcome (i)
//! gives.

/// What the operator reports for one function before R4 (Kimi r1a).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settled {
    /// The operator published the grant: the DTE (or context entry) left
    /// the blocked form.
    pub exposed: bool,
    /// The unit (every unit, on VT-d) still takes commands: not terminal,
    /// not lost, no fatal path.
    pub unit_usable: bool,
    /// The function's block was written and the unit confirmed its
    /// invalidation (R3 completed). Never set before the completion.
    pub dte_blocked: bool,
}

/// What holds a function, as the containment layer sees it now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Custody {
    /// No remapping enforcement in this boot: no `dma-contain`, no #116
    /// session. The ordinary DMA policy armed the function.
    Unenforced,
    /// A remapping unit enforces this boot; this is its report.
    Enforced(Settled),
}

/// Why a [`Stop`] was given.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Basis {
    /// R3 completed on a usable unit: settlement established.
    Settled,
    /// Never exposed: blocked since bring-up on a unit still usable.
    NeverExposed,
    /// No enforcement in this boot.
    Unenforced,
}

/// The end of a DMA surface, with the authority behind the report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// (i) The device reported stopped and DMA settlement is established
    /// by enforced custody.
    Stopped,
    /// (ii) Blocked on a usable unit, the device's stop unconfirmed:
    /// outstanding activity unresolved.
    Blocked,
    /// (iii) Containment lost or unconfirmed: the unit failed, went
    /// terminal, or the block never completed. No device register is
    /// touched.
    Lost,
    /// The device reported stopped and BME read back clear. DMA is unsettled.
    StoppedDeviceReported,
    /// No enforcement and either the device stop or BME clear is unconfirmed.
    StopUnconfirmed,
}

impl Outcome {
    pub const fn word(self) -> &'static str {
        match self {
            Outcome::Stopped => "stopped-settled",
            Outcome::Blocked => "blocked-unresolved",
            Outcome::Lost => "containment-unconfirmed",
            Outcome::StoppedDeviceReported => "stopped-device-reported",
            Outcome::StopUnconfirmed => "stop-unconfirmed",
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            Outcome::Stopped => 1,
            Outcome::Blocked => 2,
            Outcome::Lost => 3,
            Outcome::StoppedDeviceReported => 4,
            Outcome::StopUnconfirmed => 5,
        }
    }

    /// Anything else reads as lost: never as stopped.
    pub const fn from_code(code: u8) -> Outcome {
        match code {
            1 => Outcome::Stopped,
            2 => Outcome::Blocked,
            4 => Outcome::StoppedDeviceReported,
            5 => Outcome::StopUnconfirmed,
            _ => Outcome::Lost,
        }
    }

    /// Whether a page the surface was granted may be reused: only once the
    /// device is stopped and settled.
    pub const fn pages_reusable(self) -> bool {
        matches!(self, Outcome::Stopped)
    }

    /// The stop was observed. Reuse requires the stronger
    /// [`pages_reusable`](Self::pages_reusable) decision.
    pub const fn device_stopped(self) -> bool {
        matches!(self, Outcome::Stopped | Outcome::StoppedDeviceReported)
    }

    /// Whether isolation may be reported restored for the function: only (i).
    pub const fn isolation_restored(self) -> bool {
        matches!(self, Outcome::Stopped)
    }
}

/// What R3 left in the unit for one function, as its record says it (Codex
/// review r1 #1). A block (a DTE written blocked, or a context entry
/// withdrawn) is `Confirmed` only once the unit completed its
/// invalidation; written but not confirmed, the unit may still use a
/// cached translation. Never reported blocked or withdrawn otherwise.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Translation {
    /// No operator holds the function: nothing vouches for it.
    NotHeld,
    /// Never exposed: the blocked form it has had since bring-up.
    NeverExposed,
    /// Blocked (or withdrawn) and the invalidation confirmed.
    Confirmed,
    /// Blocked (or withdrawn) in memory; the invalidation was not
    /// confirmed, so the unit's cached translation is unknown.
    BlockedUnconfirmed,
    /// The grant's translation was not written over.
    LeftTranslated,
    /// The reporter cannot tell whether the block was written (the #116
    /// oracle's report): not confirmed, and not claimed either way.
    Unconfirmed,
}

impl Translation {
    /// From what the backend did: whether the surface was exposed, whether
    /// the block was written, and whether the unit confirmed it.
    pub const fn of(exposed: bool, written: bool, confirmed: bool) -> Translation {
        if !exposed {
            return Translation::NeverExposed;
        }
        match (written, confirmed) {
            (true, true) => Translation::Confirmed,
            // Mutant: a block written but not confirmed is recorded as
            // confirmed.
            (true, false) if cfg!(absd_mutant_r3_unconfirmed_recorded_blocked) => {
                Translation::Confirmed
            }
            (true, false) => Translation::BlockedUnconfirmed,
            (false, _) => Translation::LeftTranslated,
        }
    }

    /// From a report that carries only whether the block completed.
    pub const fn of_settled(settled: Settled) -> Translation {
        if !settled.exposed {
            Translation::NeverExposed
        } else if settled.dte_blocked {
            Translation::Confirmed
        } else {
            Translation::Unconfirmed
        }
    }

    pub const fn word(self) -> &'static str {
        match self {
            Translation::NotHeld => "not-held",
            Translation::NeverExposed => "never-exposed",
            Translation::Confirmed => "confirmed",
            Translation::BlockedUnconfirmed => "blocked-unconfirmed",
            Translation::LeftTranslated => "left-translated",
            Translation::Unconfirmed => "unconfirmed",
        }
    }
}

/// What R3 may do for one retired target on its unit now (Codex review r1
/// #1). The terminal transition does not excuse R3: every live grant is
/// still written over and invalidated, and only the result is reported as
/// what it is. A lost unit takes no commands, so the block is written in
/// memory only. A fatal path touches no unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R3Attempt {
    WriteAndInvalidate,
    WriteOnly,
    Nothing,
}

pub const fn r3_attempt(terminal: bool, lost: bool, fatal: bool) -> R3Attempt {
    if fatal {
        R3Attempt::Nothing
    } else if terminal && cfg!(absd_mutant_terminal_r3_skipped) {
        // Mutant: the terminal transition skips R3 (8f187308).
        R3Attempt::Nothing
    } else if lost {
        R3Attempt::WriteOnly
    } else {
        R3Attempt::WriteAndInvalidate
    }
}

/// The refusal record: what [`authorize`] left (`outcome`), with no R4, and
/// what R3 left in the unit.
pub fn write_refusal(
    out: &mut impl core::fmt::Write,
    function: (u8, u8, u8),
    path: Path,
    outcome: Outcome,
    translation: Translation,
) -> core::fmt::Result {
    writeln!(
        out,
        "DMA STOP REFUSED pci={:02x}:{:02x}.{:x} path={} outcome={} r4=none isolation=not-restored r3={}",
        function.0,
        function.1,
        function.2,
        path.word(),
        outcome.word(),
        translation.word()
    )
}

/// The step of R4 that was not confirmed (Codex review r1 #5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R4Step {
    /// The device's own stop (its halt, reset or engine stop) did not
    /// confirm the device idle.
    DeviceStop,
    /// The device stopped, but Bus Master Enable did not read back clear.
    BusMasterReadback,
    /// The device was no longer the kernel's (firmware took it back): nothing
    /// more was written.
    DeviceReleased,
}

/// What R4 did, as its record says it (Codex review r1 #5). With a confirmed
/// R3 and an unconfirmed R4 the end is owner outcome (ii), "blocked,
/// outstanding activity unresolved": the record names the step that failed,
/// so the line alone tells it from (i) and (iii).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R4 {
    Confirmed,
    AttemptedUnconfirmed(R4Step),
}

impl R4 {
    /// From the device's answer (`halted`: `None` when the device was no
    /// longer the kernel's) and the bit's read-back.
    pub const fn of(halted: Option<bool>, bus_master_clear: bool) -> R4 {
        match halted {
            None => R4::AttemptedUnconfirmed(R4Step::DeviceReleased),
            // Mutant: an unconfirmed device stop is recorded as confirmed.
            Some(false) if cfg!(absd_mutant_r4_unconfirmed_recorded_confirmed) => R4::Confirmed,
            Some(false) => R4::AttemptedUnconfirmed(R4Step::DeviceStop),
            Some(true) if bus_master_clear => R4::Confirmed,
            Some(true) => R4::AttemptedUnconfirmed(R4Step::BusMasterReadback),
        }
    }
}

/// The observed PCI Bus Master Enable bit, independent of DMA settlement.
pub const fn bme_readback_word(bus_master: bool) -> &'static str {
    if bus_master {
        "bme-readback=on"
    } else {
        "bme-readback=clear"
    }
}

/// The record of a stop that ran under a [`Stop`]: its outcome, the bit,
/// and under enforcement what R3 left (`r3`, from the token's basis) and
/// what R4 did. `translation`: `None` with no enforcement in the boot.
pub fn write_stop(
    out: &mut impl core::fmt::Write,
    function: (u8, u8, u8),
    path: Path,
    outcome: Outcome,
    bus_master_clear: bool,
    translation: Option<Translation>,
    r4: R4,
) -> core::fmt::Result {
    write!(
        out,
        "DMA STOP pci={:02x}:{:02x}.{:x} path={} outcome={} bme={}",
        function.0,
        function.1,
        function.2,
        path.word(),
        outcome.word(),
        if bus_master_clear { "clear" } else { "on" }
    )?;
    if let Some(translation) = translation {
        write!(
            out,
            " isolation={} r3={}",
            if outcome.isolation_restored() {
                "restored"
            } else {
                "not-restored"
            },
            translation.word()
        )?;
    }
    match r4 {
        R4::Confirmed => writeln!(out, " r4=confirmed"),
        R4::AttemptedUnconfirmed(step) => writeln!(
            out,
            " r4=attempted-unconfirmed step={}",
            match step {
                R4Step::DeviceStop => "device-stop",
                R4Step::BusMasterReadback => "bus-master-readback",
                R4Step::DeviceReleased => "device-released",
            }
        ),
    }
}

/// Every place the kernel stops a function after it may have been given
/// DMA (the R4 site table, READY-NOTE of this lane). One variant per site;
/// [`authorize`] carries one mutant per variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Path {
    /// The operator revokes a faulting AHCI target (src/contain.rs `end`).
    AhciRevoke,
    /// The operator's terminal transition, AHCI target.
    AhciTerminal,
    /// The port withdrawn: a failed first read, or the maintenance target
    /// retired (src/ahci_block.rs `withdraw_port`).
    AhciWithdraw,
    /// A command whose recovery retires the port (`Port::recover`).
    AhciRetire,
    /// A probe that failed after the controller was armed.
    AhciProbeFailure,
    /// The kernel's exit, AHCI port.
    AhciExit,
    NvmeRevoke,
    NvmeTerminal,
    /// A bring-up that failed after the controller was armed, a failed
    /// first read, or a timed-out command (src/nvme.rs `abandon`).
    NvmeAbandon,
    NvmeExit,
    Rtl8125Revoke,
    Rtl8125Terminal,
    /// The driver's own fault paths (`nic-disabled`, `nic-arm-failed`,
    /// `nic-link-error`).
    Rtl8125Fault,
    Rtl8125Exit,
    XhciRevoke,
    XhciTerminal,
    /// A probe that failed after the controller was granted DMA
    /// (src/xhci.rs `release`, `abandon_failure`).
    XhciRelease,
    /// The driver's own quarantine of a running controller (P4).
    XhciQuarantine,
    XhciExit,
    I219Revoke,
    I219Terminal,
    /// The runtime disable (`Nic::disable`) and a failure after the arm.
    I219Disable,
    I219Exit,
    /// The 82540's disable and its failure after the arm.
    E1000Disable,
    E1000Exit,
    /// A virtio-blk failure after the arm.
    VirtioFailure,
    VirtioExit,
    XhciShutdown,
    XhciQualify,
    AtaFailure,
    UdevStop,
    SoundStop,
    HdaStop,
    VtdOracle,
    /// The #116 oracle boot's revocation (src/amdvi_hw.rs).
    OracleRevoke,
}

impl Path {
    pub const ALL: [Path; 35] = [
        Path::AhciRevoke,
        Path::AhciTerminal,
        Path::AhciWithdraw,
        Path::AhciRetire,
        Path::AhciProbeFailure,
        Path::AhciExit,
        Path::NvmeRevoke,
        Path::NvmeTerminal,
        Path::NvmeAbandon,
        Path::NvmeExit,
        Path::Rtl8125Revoke,
        Path::Rtl8125Terminal,
        Path::Rtl8125Fault,
        Path::Rtl8125Exit,
        Path::XhciRevoke,
        Path::XhciTerminal,
        Path::XhciRelease,
        Path::XhciQuarantine,
        Path::XhciExit,
        Path::I219Revoke,
        Path::I219Terminal,
        Path::I219Disable,
        Path::I219Exit,
        Path::E1000Disable,
        Path::E1000Exit,
        Path::VirtioFailure,
        Path::VirtioExit,
        Path::XhciShutdown,
        Path::XhciQualify,
        Path::AtaFailure,
        Path::UdevStop,
        Path::SoundStop,
        Path::HdaStop,
        Path::VtdOracle,
        Path::OracleRevoke,
    ];

    pub const fn word(self) -> &'static str {
        match self {
            Path::AhciRevoke => "ahci-revoke",
            Path::AhciTerminal => "ahci-terminal",
            Path::AhciWithdraw => "ahci-withdraw",
            Path::AhciRetire => "ahci-retire",
            Path::AhciProbeFailure => "ahci-probe-failure",
            Path::AhciExit => "ahci-exit",
            Path::NvmeRevoke => "nvme-revoke",
            Path::NvmeTerminal => "nvme-terminal",
            Path::NvmeAbandon => "nvme-abandon",
            Path::NvmeExit => "nvme-exit",
            Path::Rtl8125Revoke => "rtl8125-revoke",
            Path::Rtl8125Terminal => "rtl8125-terminal",
            Path::Rtl8125Fault => "rtl8125-fault",
            Path::Rtl8125Exit => "rtl8125-exit",
            Path::XhciRevoke => "xhci-revoke",
            Path::XhciTerminal => "xhci-terminal",
            Path::XhciRelease => "xhci-release",
            Path::XhciQuarantine => "xhci-quarantine",
            Path::XhciExit => "xhci-exit",
            Path::I219Revoke => "i219-revoke",
            Path::I219Terminal => "i219-terminal",
            Path::I219Disable => "i219-disable",
            Path::I219Exit => "i219-exit",
            Path::E1000Disable => "e1000-disable",
            Path::E1000Exit => "e1000-exit",
            Path::VirtioFailure => "virtio-failure",
            Path::VirtioExit => "virtio-exit",
            Path::XhciShutdown => "xhci-shutdown",
            Path::XhciQualify => "xhci-qualify",
            Path::AtaFailure => "ata-failure",
            Path::UdevStop => "udev-stop",
            Path::SoundStop => "sound-stop",
            Path::HdaStop => "hda-stop",
            Path::VtdOracle => "vtd-oracle",
            Path::OracleRevoke => "oracle-revoke",
        }
    }

    /// Mutants, one per stop path: the path is given its token without the
    /// settlement every other path needs (the requirement removed from that
    /// one path).
    fn exempt(self) -> bool {
        match self {
            Path::AhciRevoke => cfg!(absd_mutant_stop_ahci_revoke),
            Path::AhciTerminal => cfg!(absd_mutant_stop_ahci_terminal),
            Path::AhciWithdraw => cfg!(absd_mutant_stop_ahci_withdraw),
            Path::AhciRetire => cfg!(absd_mutant_stop_ahci_retire),
            Path::AhciProbeFailure => cfg!(absd_mutant_stop_ahci_probe_failure),
            Path::AhciExit => cfg!(absd_mutant_stop_ahci_exit),
            Path::NvmeRevoke => cfg!(absd_mutant_stop_nvme_revoke),
            Path::NvmeTerminal => cfg!(absd_mutant_stop_nvme_terminal),
            Path::NvmeAbandon => cfg!(absd_mutant_stop_nvme_abandon),
            Path::NvmeExit => cfg!(absd_mutant_stop_nvme_exit),
            Path::Rtl8125Revoke => cfg!(absd_mutant_stop_rtl8125_revoke),
            Path::Rtl8125Terminal => cfg!(absd_mutant_stop_rtl8125_terminal),
            Path::Rtl8125Fault => cfg!(absd_mutant_stop_rtl8125_fault),
            Path::Rtl8125Exit => cfg!(absd_mutant_stop_rtl8125_exit),
            Path::XhciRevoke => cfg!(absd_mutant_stop_xhci_revoke),
            Path::XhciTerminal => cfg!(absd_mutant_stop_xhci_terminal),
            Path::XhciRelease => cfg!(absd_mutant_stop_xhci_release),
            Path::XhciQuarantine => cfg!(absd_mutant_stop_xhci_quarantine),
            Path::XhciExit => cfg!(absd_mutant_stop_xhci_exit),
            Path::I219Revoke => cfg!(absd_mutant_stop_i219_revoke),
            Path::I219Terminal => cfg!(absd_mutant_stop_i219_terminal),
            Path::I219Disable => cfg!(absd_mutant_stop_i219_disable),
            Path::I219Exit => cfg!(absd_mutant_stop_i219_exit),
            Path::E1000Disable => cfg!(absd_mutant_stop_e1000_disable),
            Path::E1000Exit => cfg!(absd_mutant_stop_e1000_exit),
            Path::VirtioFailure => cfg!(absd_mutant_stop_virtio_failure),
            Path::VirtioExit => cfg!(absd_mutant_stop_virtio_exit),
            Path::XhciShutdown => cfg!(absd_mutant_stop_xhci_shutdown),
            Path::XhciQualify => cfg!(absd_mutant_stop_xhci_qualify),
            Path::AtaFailure => cfg!(absd_mutant_stop_ata_failure),
            Path::UdevStop => cfg!(absd_mutant_stop_udev_stop),
            Path::SoundStop => cfg!(absd_mutant_stop_sound_stop),
            Path::HdaStop => cfg!(absd_mutant_stop_hda_stop),
            Path::VtdOracle => cfg!(absd_mutant_stop_vtd_oracle),
            Path::OracleRevoke => cfg!(absd_mutant_stop_oracle_revoke),
        }
    }
}

/// Permission to stop one function on one path. Not `Clone`, not `Copy`,
/// no public constructor: only [`authorize`] makes one, and the stop that
/// receives it consumes it through [`Stop::finish`].
#[derive(Debug, Eq, PartialEq)]
#[must_use = "a stop permission is consumed by the stop it authorizes"]
pub struct Stop {
    path: Path,
    requester: u16,
    basis: Basis,
    set: Option<u64>,
}

/// Permission to clear one function's Bus Master Enable. Only a [`Stop`]
/// or a [`Takeover`] gives one.
#[derive(Debug, Eq, PartialEq)]
pub struct Quiet {
    requester: u16,
}

/// The proof that a surface's pages may be reused: only outcome (i)
/// gives one.
#[derive(Debug, Eq, PartialEq)]
pub struct Reclaim {
    requester: u16,
    set: u64,
}

impl Quiet {
    pub fn requester(&self) -> u16 {
        self.requester
    }
}

impl Reclaim {
    /// Consumes the receipt at the release boundary. The physical base
    /// identifies the set within the requester, independent of queue indices.
    pub fn releases(self, requester: u16, set: u64) -> bool {
        self.requester == requester && self.set == set
    }
}

/// Whether settlement is established: the unit usable and, for an exposed
/// surface, its block completed. A never-exposed surface was blocked since
/// the unit came up, which a usable unit still vouches for.
fn established(settled: Settled) -> bool {
    // Mutant: a lost or terminal unit counts as settled.
    let usable = settled.unit_usable || cfg!(absd_mutant_nvme_contain_r4_on_lost_unit);
    // Mutant: the block counts before it is known to have completed.
    let blocked = settled.dte_blocked || cfg!(absd_mutant_nvme_contain_r4_unsettled);
    usable && (!settled.exposed || blocked)
}

/// Whether R4 may touch a device the operator reports as `settled`.
pub fn may_stop(settled: Settled) -> bool {
    established(settled)
}

/// The only source of a [`Stop`]. `requester` is the function's PCI
/// requester ID (bus << 8 | device << 3 | function). A refusal is the end
/// the surface is left in: containment unconfirmed, nothing written.
pub fn authorize(path: Path, requester: u16, custody: Custody) -> Result<Stop, Outcome> {
    let basis = match custody {
        Custody::Unenforced => Basis::Unenforced,
        Custody::Enforced(settled) if established(settled) || path.exempt() => {
            if settled.exposed {
                Basis::Settled
            } else {
                Basis::NeverExposed
            }
        }
        Custody::Enforced(_) => return Err(Outcome::Lost),
    };
    Ok(Stop {
        path,
        requester,
        basis,
        set: None,
    })
}

impl Stop {
    /// Names the DMA set being stopped, before executing the stop.
    /// Stops without a named set report their outcome without a receipt.
    pub fn for_set(mut self, physical_base: u64) -> Self {
        self.set = Some(physical_base);
        self
    }

    pub fn path(&self) -> Path {
        self.path
    }

    pub fn requester(&self) -> u16 {
        self.requester
    }

    pub fn basis(&self) -> Basis {
        self.basis
    }

    /// What R3 left, as this token's basis establishes it: `None` with no
    /// enforcement in the boot.
    pub fn translation(&self) -> Option<Translation> {
        match self.basis {
            Basis::Settled => Some(Translation::Confirmed),
            Basis::NeverExposed => Some(Translation::NeverExposed),
            Basis::Unenforced => None,
        }
    }

    /// Whether the token's condition still holds at its use (Codex review
    /// r2 (c)): it was judged at issue, but a stop runs in phases (the xHCI
    /// keyboard's halt is a scheduler tick later), and the unit can be lost
    /// in between. Under enforcement `now` must still be established (the
    /// unit usable and, for an exposed surface, its block completed); with
    /// no enforcement there is nothing to re-check. Every later step of the
    /// token (the Bus Master Enable clear, the settlement decision) asks
    /// this first.
    pub fn holds(&self, now: Custody) -> bool {
        // Mutant: the condition judged at issue is trusted at use.
        if cfg!(absd_mutant_stop_token_not_rechecked) {
            return true;
        }
        match (self.basis, now) {
            (Basis::Unenforced, _) => true,
            (_, Custody::Enforced(settled)) => established(settled) || self.path.exempt(),
            (_, Custody::Unenforced) => false,
        }
    }

    /// Bus Master Enable may be cleared once the device's own status
    /// confirmed its stop (`idle`) and the token still [`holds`](Self::holds)
    /// for `now`. Without enforcement, the token permits the clear request
    /// even when the device stop is unconfirmed.
    pub fn quiet(&self, idle: bool, now: Custody) -> Option<Quiet> {
        if !self.holds(now) {
            return None;
        }
        let allowed = match self.basis {
            Basis::Unenforced => true,
            // Mutant: the bit is cleared before quiescence is confirmed
            // (Codex vtd-contain r4 item 3).
            Basis::Settled | Basis::NeverExposed => {
                idle || cfg!(absd_mutant_stop_clear_before_idle)
            }
        };
        allowed.then_some(Quiet {
            requester: self.requester,
        })
    }

    /// The stop ran. `idle`: the device confirmed it; `bus_master_clear`:
    /// the bit read back clear; `now`: the custody at this decision. A token
    /// that no longer [`holds`](Self::holds) ends (iii), whatever the device
    /// said: settlement rested on a unit that is gone. Consumes the
    /// permission.
    pub fn finish(
        self,
        idle: bool,
        bus_master_clear: bool,
        now: Custody,
    ) -> (Outcome, Option<Reclaim>) {
        if !self.holds(now) {
            return (Outcome::Lost, None);
        }
        if self.basis == Basis::Unenforced {
            let observed = if idle && bus_master_clear {
                Outcome::StoppedDeviceReported
            } else {
                Outcome::StopUnconfirmed
            };
            return (observed, None);
        }
        // Mutant: an unconfirmed stop is reported as stopped.
        if idle || cfg!(absd_mutant_nvme_outcome_unconfirmed_stopped) {
            (
                Outcome::Stopped,
                self.set.map(|set| Reclaim {
                    requester: self.requester,
                    set,
                }),
            )
        } else {
            (Outcome::Blocked, None)
        }
    }
}

/// The end of a surface from what the operator reports and whether the
/// stop was confirmed (`stopped`; false when R4 did not run): the outcome
/// a [`Stop`] would give, for reports made without one.
pub fn outcome(settled: Settled, stopped: bool) -> Outcome {
    if !established(settled) {
        return Outcome::Lost;
    }
    if stopped || cfg!(absd_mutant_nvme_outcome_unconfirmed_stopped) {
        Outcome::Stopped
    } else {
        Outcome::Blocked
    }
}

/// A pre-grant takeover of a function firmware left running: the bind
/// quiesce of an unbound master, a driver's shutdown before its probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TakeoverPath {
    /// `bind_admit::quiesce` (src/bind.rs `Masters::stop`).
    BindQuiesce,
    /// The NVMe's shutdown and disable before its probe
    /// (`device_stop::nvme_handoff`).
    NvmeHandoff,
    /// The RTL8125's attach (Codex bind-migrate r3 item 3).
    Rtl8125Attach,
    /// The virtio-blk's reset before its probe (Codex bind-migrate r3
    /// item 5).
    VirtioHandoff,
}

/// Permission to stop a function this boot never gave DMA. Only
/// [`takeover`] makes one.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "a takeover permission is consumed by the takeover it authorizes"]
pub struct Takeover {
    path: TakeoverPath,
    requester: u16,
}

/// What the takeover knows about a firmware-left function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ownership {
    /// The function was given DMA in this boot: then only a [`Stop`]
    /// applies.
    pub granted: bool,
    /// The kernel holds the function's claim (`pci::claim`).
    pub claimed: bool,
    /// The device's own ownership signal does not name firmware (BOHC.BOS,
    /// FWSM, MCUCMD.IS_OOB, the xHCI handoff), or it has none.
    pub firmware_released: bool,
}

/// The only source of a [`Takeover`]: a function never given DMA in this
/// boot, claimed, and not owned by firmware.
pub fn takeover(path: TakeoverPath, requester: u16, ownership: Ownership) -> Option<Takeover> {
    // Mutant: a takeover without established ownership.
    let owned = (ownership.claimed && ownership.firmware_released)
        || cfg!(absd_mutant_stop_takeover_unowned);
    (!ownership.granted && owned).then_some(Takeover { path, requester })
}

impl Takeover {
    pub fn path(&self) -> TakeoverPath {
        self.path
    }

    pub fn requester(&self) -> u16 {
        self.requester
    }

    /// Bus Master Enable may be cleared only once the takeover's stop
    /// confirmed the device idle (owner ruling 2026-12-04, P4/P5).
    pub fn quiet(&self, idle: bool) -> Option<Quiet> {
        (idle || cfg!(absd_mutant_stop_takeover_clear_before_idle)).then_some(Quiet {
            requester: self.requester,
        })
    }
}

#[cfg(test)]
mod tests;

/// What a contain boot's unit holds now, for every report of it (audit #5:
/// `cont=amd-vi` was printed from "the unit came up" after a terminal
/// transition had lost it). Only `Holding` may be reported in the words of
/// outcome (i).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unit {
    /// Up, and still taking commands: no terminal transition, no fatal
    /// path, no lost unit.
    Holding,
    /// Came up, then lost (terminal, fatal, an invalidation that did not
    /// complete): containment unconfirmed for the rest of the boot.
    Lost,
    /// Never came up.
    Failed,
}

/// The one judgement: `up` is the backend's bring-up, `usable` whether it
/// still takes commands (the same answer `Settled::unit_usable` gives).
pub fn unit(up: bool, usable: bool) -> Unit {
    match (up, usable) {
        (false, _) => Unit::Failed,
        (true, true) => Unit::Holding,
        // Mutant: a lost unit is reported as holding (the rule at 6cb1e9d0).
        (true, false) if cfg!(absd_mutant_contain_lost_reported_held) => Unit::Holding,
        (true, false) => Unit::Lost,
    }
}

/// Permission to stop one engine of a function whose surface stays
/// granted (Codex review r2 (b)): an AHCI probe's candidate port that is
/// not the selected disk. The grant is per controller, so no port-level R3
/// exists; the basis is instead live custody (the unit usable and the
/// surface exposed, so every page the port could reach is behind the unit)
/// and the port's own buffer set (granted with the controller, retained for
/// the boot, never given to another port). Under that basis the stop
/// changes nothing reachable: the grant is unchanged, nothing is reclaimed
/// and Bus Master Enable is not touched. What it decides is only whether
/// the next port may run, which rests on the device-confirmed stop
/// ([`PortStop::finish`]).
#[derive(Debug, Eq, PartialEq)]
#[must_use = "a port stop is consumed by the stop it authorizes"]
pub struct PortStop {
    requester: u16,
}

/// The only source of a [`PortStop`]: under enforcement, live custody and
/// the port on its own set.
pub fn port_stop(requester: u16, custody: Custody, own_set: bool) -> Option<PortStop> {
    let live = match custody {
        Custody::Enforced(settled) => settled.unit_usable && settled.exposed,
        Custody::Unenforced => false,
    };
    // Mutant: a port stop with no live custody (the r1 `CandidateRelease`,
    // which checked only the set).
    ((live || cfg!(absd_mutant_port_stop_without_custody)) && own_set)
        .then_some(PortStop { requester })
}

impl PortStop {
    pub fn requester(&self) -> u16 {
        self.requester
    }

    /// The stop ran; `idle`: the device confirmed both engines stopped;
    /// `now`: the custody at this decision. The next port may run only on
    /// a confirmed stop under custody that still holds.
    pub fn finish(self, idle: bool, now: Custody) -> bool {
        let live = match now {
            Custody::Enforced(settled) => settled.unit_usable && settled.exposed,
            Custody::Unenforced => false,
        };
        idle && (live || cfg!(absd_mutant_port_stop_without_custody))
    }
}

/// Whether pages once granted to a device may be reused (steward ruling
/// 2026-12-05 on outcome (iii), condition 3). Pages never exposed are the
/// kernel's. Exposed pages need the [`Reclaim`] only outcome (i) gives, and
/// even then never once the unit behind them is lost: a translation it
/// cached before the loss may still reach a surface settled earlier, so
/// every page ever granted behind that unit stays quarantined for the
/// boot (a lost unit never holds again: [`unit`] is latched by the
/// terminal transition).
pub fn may_reuse(ever_exposed: bool, reclaimed: bool, unit: Unit) -> bool {
    // Mutant: a reclaim taken before the loss still releases the pages.
    !ever_exposed
        || (reclaimed && (unit != Unit::Lost || cfg!(absd_mutant_quarantine_lifted_on_lost_unit)))
}

/// Whether the kernel may touch a device at all now: write its registers
/// or its configuration space, or read a register whose read changes it
/// (steward ruling 2026-12-05 on outcome (iii), condition 2; Codex review
/// r3). `custody` is what holds the function now, as the stop authority
/// judges it. Without enforcement nothing behind a unit is at stake. Under
/// enforcement only while the unit behind the function still takes
/// commands: once it is lost, or the operator has ended terminally, the
/// device is left as it is for the boot, whatever path asks. This is the
/// one gate every contained driver's register writer passes
/// (`device_mmio`, `pci::port::write`); a path that should not try the
/// access at all decides that before it, but a path that forgets is still
/// refused here.
pub fn touch_allowed(custody: Custody) -> bool {
    match custody {
        Custody::Unenforced => true,
        // Mutant: the gate is removed (every round before r4 found one
        // more site that touched a device after the loss).
        Custody::Enforced(settled) => settled.unit_usable || cfg!(absd_mutant_device_touch_ungated),
    }
}

impl Unit {
    /// The `cont=` word: the backend's name only while it holds.
    pub fn word(self, backend: &'static str) -> &'static str {
        match self {
            Unit::Holding => backend,
            Unit::Lost => "lost",
            Unit::Failed => "failed",
        }
    }
}
