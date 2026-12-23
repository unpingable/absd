//! A `dma-contain` boot's remapping units as one session (#117; docs/VTD.md):
//! every unit the plan enables is admitted before any register is written,
//! its tables are built before translation is requested, every requester
//! behind it is blocked unless the plan keeps a region for it or a driver is
//! granted a domain, and a failure at any step turns off again whatever this
//! code turned on.
//!
//! Pure, over the [`Registers`] and [`TableMemory`] seams. The kernel side is
//! src/vtd_contain.rs. Host tests (`operator::tests`) run it against a model
//! of units that translate; that model is a reading of the specification, not
//! an emulator, and nothing here has run on a unit or in a guest.

use super::select::{
    self, MAX_REGION_SCOPES, MAX_TARGETS, Plan, RegionAction, STATUS_QIES, STATUS_TES, UnitAction,
    UnitCaps, UnitRefusal,
};
use super::unit::{
    self, FAULT_CONTROL, FAULT_STATUS, FAULT_STATUS_OVERFLOW, FAULT_STATUS_QUEUE, GLOBAL_STATUS,
    Invalidation, MapRefusal, Queue, Registers, SequenceRefusal, TableMemory, Visible,
};
use super::{Fault, Perm};
use crate::dmar::{Bdf, MAX_UNITS, Table, Unit};

/// The largest region kept for one function: 64 MiB of 4 KiB leaves.
pub const REGION_PAGES: u64 = 16384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The unit's register window could not be mapped.
    Window {
        unit: u8,
    },
    /// The unit as found is not one this backend brings up.
    Unit {
        unit: u8,
        refusal: UnitRefusal,
    },
    /// A register step did not complete.
    Sequence {
        unit: u8,
        refusal: SequenceRefusal,
    },
    Map(MapRefusal),
    /// No frame for a root table.
    Memory,
    /// A kept region is larger than [`REGION_PAGES`].
    RegionSize {
        region: u8,
    },
    /// The function is not a target of this boot's plan.
    NotPlanned,
    /// One grant per function per boot.
    AlreadyGranted,
    NotGranted,
    /// The function's unit failed earlier; it takes no more commands.
    UnitLost {
        unit: u8,
    },
}

impl Refusal {
    pub fn word(&self) -> &'static str {
        match self {
            Refusal::Window { .. } => "unit-window",
            Refusal::Unit { refusal, .. } => refusal.word(),
            Refusal::Sequence { refusal, .. } => refusal.word(),
            Refusal::Map(_) => "map",
            Refusal::Memory => "memory",
            Refusal::RegionSize { .. } => "rmrr-size",
            Refusal::NotPlanned => "not-planned",
            Refusal::AlreadyGranted => "already-granted",
            Refusal::NotGranted => "not-granted",
            Refusal::UnitLost { .. } => "unit-failed",
        }
    }

    pub fn unit(&self) -> Option<u8> {
        match *self {
            Refusal::Window { unit }
            | Refusal::Unit { unit, .. }
            | Refusal::Sequence { unit, .. }
            | Refusal::UnitLost { unit } => Some(unit),
            _ => None,
        }
    }
}

/// What undoing a failed bring-up found.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rollback {
    /// Units this boot had written a register of.
    pub written: u8,
    /// Of those, units whose translation or queue did not read back off.
    pub stuck: u8,
}

impl Rollback {
    /// What the console may say about translation after the rollback.
    /// "As found" is said only when no register was written, and says no
    /// more: a refusal may be because firmware left translation on (Codex
    /// vtd-contain round 2, on round-1 finding 4). A unit this boot wrote
    /// has translation and the queue off again, but not its registers as
    /// firmware left them (see [`Rollback::left`]).
    pub fn translation(&self) -> &'static str {
        match (self.written, self.stuck) {
            (0, _) => "as-found",
            (_, 0) => "off",
            _ => "NOT-CONFIRMED-OFF",
        }
    }

    /// What a written unit may still hold of this boot's: the root table
    /// address (and the latched root pointer), the invalidation queue
    /// address, and a fault log cleared of what firmware left. None of it
    /// is restored: the values found are not known to be ones the unit
    /// would take back, and with translation and the queue off none of it
    /// is consulted. The frames they name stay retained.
    pub fn left(&self) -> &'static str {
        if self.written == 0 {
            "nothing"
        } else {
            "root-pointer,queue-address,fault-log"
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure {
    pub refusal: Refusal,
    pub rollback: Rollback,
}

struct UnitState<R> {
    registers: R,
    caps: UnitCaps,
    root: u64,
    how: Invalidation,
    /// Fault Event Control as found, restored by a rollback.
    found_fault_control: u32,
    written: bool,
    queue_requested: bool,
    translation_requested: bool,
    translating: bool,
    next_domain: u16,
    lost: Option<SequenceRefusal>,
}

/// A function keeping its reserved regions through an identity domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Kept {
    pub function: Bdf,
    pub unit: u8,
    pub domain: u16,
    top: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Granted {
    function: Bdf,
    unit: u8,
    domain: u16,
    /// For a console with a reservation, restore the original root.
    reserved: Option<u64>,
    live: bool,
    /// Revoked, but the unit did not confirm the invalidation (it failed,
    /// or the unit was lost): the old translation may still be cached.
    unconfirmed: bool,
}

/// Remove only the driver's authority. The firmware reservation must
/// survive normal revoke, terminal withdrawal and publication failure.
fn unpublish(memory: &mut impl TableMemory, root: u64, function: Bdf, reserved: Option<u64>) {
    if let Some(top) = reserved {
        unit::switch_root(memory, root, function, top);
    } else {
        unit::detach(memory, root, function);
    }
}

/// What the terminal withdrawal did to the live grants' contexts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Withdrawal {
    /// Driver mappings gone from the active tables and caches invalidated.
    pub withdrawn: u8,
    /// Driver mappings unpublished, but the unit did not complete (or, lost
    /// already, was not asked for) the invalidation: it may still hold the
    /// old translation.
    pub unconfirmed: u8,
}

/// One row of the containment report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnitReport {
    pub index: u8,
    /// `None`: left untouched (graphics-only, [`select::GraphicsPolicy`]).
    pub enabled: Option<(UnitCaps, &'static str)>,
}

pub struct Session<R: Registers> {
    units: [Option<UnitState<R>>; MAX_UNITS],
    unit_count: u8,
    plan: Plan,
    /// A requester identity and, where a bridge stands in, the function.
    kept: [Option<Kept>; 2 * MAX_REGION_SCOPES],
    /// Unpublished copy of the console reservations for its single grant.
    console: Option<(Kept, u64)>,
    grants: [Option<Granted>; MAX_TARGETS],
    polls: u32,
}

fn requester(function: Bdf) -> u16 {
    (u16::from(function.bus) << 8)
        | (u16::from(function.device) << 3)
        | u16::from(function.function)
}

/// Reads and admits one unit. No write.
fn admit<R: Registers>(
    index: u8,
    unit: &Unit,
    table: &Table,
    plan: &Plan,
    open: &mut impl FnMut(u8, &Unit) -> Option<R>,
) -> Result<UnitState<R>, Refusal> {
    let mut registers = open(index, unit).ok_or(Refusal::Window { unit: index })?;
    let live = unit::read_live(&mut registers);
    let caps = select::admit_unit(&live, table.haw, unit.window, plan.domains(index)).map_err(
        |refusal| Refusal::Unit {
            unit: index,
            refusal,
        },
    )?;
    Ok(UnitState {
        registers,
        caps,
        root: 0,
        how: Invalidation::Register,
        found_fault_control: 0,
        written: false,
        queue_requested: false,
        translation_requested: false,
        translating: false,
        next_domain: 1,
        lost: None,
    })
}

/// The register writes of one unit, in the BSD reference's order: root
/// pointer, register invalidations and the fault log ([`unit::prepare`]),
/// then the invalidation queue where it is used, then translation. One
/// step is added: a queue just opened runs one batch before translation
/// is requested, so a queue that does not process refuses the boot while
/// requests still pass, instead of stranding the first grant behind it.
fn start<R: Registers>(
    state: &mut UnitState<R>,
    memory: &mut impl TableMemory,
    polls: u32,
) -> Result<(), SequenceRefusal> {
    let UnitState {
        registers,
        caps,
        how,
        root,
        found_fault_control,
        written,
        queue_requested,
        translation_requested,
        translating,
        ..
    } = state;
    let memory = &mut Visible::new(memory, caps);
    *found_fault_control = registers.read32(FAULT_CONTROL);
    *written = true;
    unit::prepare(registers, caps, *root, polls)?;
    if caps.qi && (!caps.cm || cfg!(absd_mutant_vtd_queue_in_caching_mode)) {
        *queue_requested = true;
        *how = Invalidation::Queued(Queue::open(registers, memory, caps, polls)?);
        how.all(registers, memory, caps, polls)?;
    }
    // From here a time-out may still leave the enable pending in the unit.
    *translation_requested = true;
    unit::translate(registers, polls)?;
    *translating = true;
    Ok(())
}

/// Turns off what [`start`] turned on, or may have. True when translation
/// and the queue both read back off.
fn undo<R: Registers>(state: &mut UnitState<R>, polls: u32) -> bool {
    let registers = &mut state.registers;
    let mut clean = true;
    if state.translation_requested || registers.read32(GLOBAL_STATUS) & STATUS_TES != 0 {
        clean &= unit::disable(registers, polls).is_ok();
    }
    if state.queue_requested || registers.read32(GLOBAL_STATUS) & STATUS_QIES != 0 {
        clean &= unit::close_queue(registers, polls).is_ok();
    }
    registers.write32(FAULT_CONTROL, state.found_fault_control);
    state.translating = false;
    clean
}

impl<R: Registers> Session<R> {
    /// Brings up every unit `plan` enables, blocking every requester behind
    /// each except the functions the plan keeps a region for. All units are
    /// admitted first: a unit firmware left translating (or otherwise not
    /// admissible) refuses the boot before any register of any unit is
    /// written. On `Err` every unit this call wrote is turned off again.
    ///
    /// `open` returns the register window of unit `index`.
    // Keep session construction out of the caller's target planning frame.
    #[inline(never)]
    pub fn bring_up(
        table: &Table,
        plan: &Plan,
        mut open: impl FnMut(u8, &Unit) -> Option<R>,
        memory: &mut impl TableMemory,
        polls: u32,
    ) -> Result<Session<R>, Failure> {
        let mut session = Session {
            units: core::array::from_fn(|_| None),
            unit_count: table.units().len() as u8,
            plan: *plan,
            kept: [None; 2 * MAX_REGION_SCOPES],
            console: None,
            grants: [None; MAX_TARGETS],
            polls,
        };
        match session.build(table, &mut open, memory) {
            Ok(()) => Ok(session),
            Err(refusal) => {
                let mut rollback = Rollback::default();
                for state in session.units.iter_mut().flatten() {
                    if !state.written || cfg!(absd_mutant_vtd_no_rollback) {
                        continue;
                    }
                    rollback.written += 1;
                    rollback.stuck += u8::from(!undo(state, polls));
                }
                Err(Failure { refusal, rollback })
            }
        }
    }

    fn build(
        &mut self,
        table: &Table,
        open: &mut impl FnMut(u8, &Unit) -> Option<R>,
        memory: &mut impl TableMemory,
    ) -> Result<(), Refusal> {
        let plan = self.plan;
        let polls = self.polls;
        // 1. Admission: reads only, every unit, before anything is written.
        for (index, unit) in table.units().iter().enumerate() {
            if plan.units()[index] != UnitAction::Enable
                || (cfg!(absd_mutant_vtd_skip_idle_unit) && plan.domains(index as u8) == 0)
            {
                continue;
            }
            let mut state = admit(index as u8, unit, table, &plan, open)?;
            // A unit that reads RAM, not the caches, needs a processor that
            // can write lines back (round 3, item 3).
            if !state.caps.coherent
                && !memory.can_write_back()
                && !cfg!(absd_mutant_vtd_writeback_unchecked)
            {
                return Err(Refusal::Unit {
                    unit: index as u8,
                    refusal: UnitRefusal::NoWriteBack,
                });
            }
            if cfg!(absd_mutant_vtd_admit_lazily) {
                state.root = memory.allocate().ok_or(Refusal::Memory)?;
                start(&mut state, memory, polls).map_err(|refusal| Refusal::Sequence {
                    unit: index as u8,
                    refusal,
                })?;
            }
            self.units[index] = Some(state);
        }
        if cfg!(absd_mutant_vtd_enable_before_tables) {
            self.start_all(memory)?;
        }
        // 2. Tables: an empty root per unit (no requester has a context
        // entry, so every one is blocked), then the kept regions.
        for state in self.units.iter_mut().flatten() {
            if state.root == 0 {
                state.root = memory.allocate().ok_or(Refusal::Memory)?;
            }
        }
        for &(region, action) in plan.regions() {
            let RegionAction::Identity {
                unit,
                function,
                requester,
            } = action
            else {
                continue;
            };
            let rmrr = &table.rmrrs()[usize::from(region)];
            let pages = (rmrr.limit - (rmrr.base & !4095)) / 4096 + 1;
            if pages > REGION_PAGES {
                return Err(Refusal::RegionSize { region });
            }
            let state = self.units[usize::from(unit)]
                .as_mut()
                .ok_or(Refusal::Window { unit })?;
            let memory = &mut Visible::new(&mut *memory, &state.caps);
            // The requester identity's domain, made once; the function's own
            // context joins it when a bridge stands in for the function (a
            // bridge may also pass some requests on unchanged). A function
            // that is itself some region's requester keeps its own domain,
            // and the region is mapped there too.
            let mut tops = [0u64; 3];
            let mut first: Option<Kept> = None;
            for (slot, bdf) in [requester, function].into_iter().enumerate() {
                if slot == 1 && bdf == requester {
                    break;
                }
                let known = self
                    .kept
                    .iter()
                    .flatten()
                    .find(|kept| kept.function == bdf)
                    .copied();
                let kept = match (known, first) {
                    (Some(kept), _) => kept,
                    (None, joined) => {
                        let (domain, top) = match joined {
                            Some(requester) => (requester.domain, requester.top),
                            None => {
                                let top = memory.allocate().ok_or(Refusal::Memory)?;
                                state.next_domain += 1;
                                (state.next_domain - 1, top)
                            }
                        };
                        let kept = Kept {
                            function: bdf,
                            unit,
                            domain,
                            top,
                        };
                        unit::attach(memory, &state.caps, state.root, bdf, domain, top)
                            .map_err(Refusal::Map)?;
                        let slot = self
                            .kept
                            .iter_mut()
                            .find(|slot| slot.is_none())
                            .ok_or(Refusal::Memory)?;
                        *slot = Some(kept);
                        kept
                    }
                };
                first.get_or_insert(kept);
                if slot == 0 || kept.top != tops[0] {
                    tops[slot] = kept.top;
                }
            }
            if plan.targets().iter().any(|(at, _)| *at == function) {
                // Only console_plan admits this overlap. Build both roots
                // before enabling, so a failed grant cannot leave a partial
                // driver mapping in the firmware domain.
                let kept = first.ok_or(Refusal::NotPlanned)?;
                if requester != function || kept.function != function {
                    return Err(Refusal::NotPlanned);
                }
                let top = match self.console {
                    Some((owner, top)) if owner == kept => top,
                    Some(_) => return Err(Refusal::NotPlanned),
                    None => {
                        let top = memory.allocate().ok_or(Refusal::Memory)?;
                        unit::frame(top, &state.caps).map_err(Refusal::Map)?;
                        self.console = Some((kept, top));
                        top
                    }
                };
                tops[2] = top;
            }
            for top in tops {
                if top == 0 {
                    continue;
                }
                let mut address = rmrr.base & !4095;
                while address <= rmrr.limit {
                    match unit::map(memory, &state.caps, top, address, address, Perm::ReadWrite) {
                        // Two regions of one domain may share a page.
                        Ok(()) | Err(MapRefusal::Mapped) => {}
                        Err(refusal) => return Err(Refusal::Map(refusal)),
                    }
                    address += 4096;
                }
            }
        }
        // 3. Only now the registers.
        self.start_all(memory)
    }

    fn start_all(&mut self, memory: &mut impl TableMemory) -> Result<(), Refusal> {
        let polls = self.polls;
        for (index, state) in self.units.iter_mut().enumerate() {
            let Some(state) = state else { continue };
            if state.translating {
                continue;
            }
            if state.root == 0 {
                state.root = memory.allocate().ok_or(Refusal::Memory)?;
            }
            start(state, memory, polls).map_err(|refusal| Refusal::Sequence {
                unit: index as u8,
                refusal,
            })?;
        }
        Ok(())
    }

    pub fn units(&self) -> impl Iterator<Item = UnitReport> + '_ {
        self.units[..usize::from(self.unit_count)]
            .iter()
            .enumerate()
            .map(|(index, state)| UnitReport {
                index: index as u8,
                enabled: state.as_ref().map(|state| (state.caps, state.how.word())),
            })
    }

    /// The plan this session applies.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The functions keeping a reserved region, each in its own domain.
    pub fn kept(&self) -> impl Iterator<Item = Kept> + '_ {
        self.kept.iter().flatten().copied()
    }

    /// The first unit that stopped taking commands, and why.
    pub fn lost(&self) -> Option<(u8, SequenceRefusal)> {
        self.units
            .iter()
            .enumerate()
            .find_map(|(index, state)| Some((index as u8, state.as_ref()?.lost?)))
    }

    /// Live translation status of every unit this session brought up.
    pub fn translation_enabled(&mut self) -> bool {
        self.units.iter_mut().flatten().all(|state| {
            let status = state.registers.read32(GLOBAL_STATUS);
            status != u32::MAX && status & STATUS_TES != 0
        })
    }

    fn state_of(&mut self, unit: u8) -> Result<&mut UnitState<R>, Refusal> {
        let state = self
            .units
            .get_mut(usize::from(unit))
            .and_then(Option::as_mut)
            .ok_or(Refusal::NotPlanned)?;
        if state.lost.is_some() {
            return Err(Refusal::UnitLost { unit });
        }
        Ok(state)
    }

    /// Publishes exactly the driver pages plus any validated console
    /// reservations. The caller keeps BME clear until invalidation succeeds.
    /// A failed invalidation leaves the publication unconfirmed.
    pub fn grant(
        &mut self,
        memory: &mut impl TableMemory,
        function: Bdf,
        pages: &[(u64, Perm)],
    ) -> Result<(u8, u16), Refusal> {
        let unit = self
            .plan
            .targets()
            .iter()
            .find(|(target, _)| *target == function)
            .map(|(_, governing)| governing.unit)
            .ok_or(Refusal::NotPlanned)?;
        if self.grants.iter().flatten().any(|g| g.function == function) {
            return Err(Refusal::AlreadyGranted);
        }
        // The record's slot is taken before anything is published, so a
        // context the unit may have seen is always accounted for.
        let slot = self
            .grants
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(Refusal::Memory)?;
        let polls = self.polls;
        // Consume the unpublished root even on mapping error. A later
        // attempt must never publish leaves from a partial grant. The
        // permanent context also prevents ordinary attach on retry.
        let console = self.console.take_if(|(kept, _)| kept.function == function);
        let state = self.state_of(unit)?;
        let memory = &mut Visible::new(memory, &state.caps);
        let (top, domain, reserved) = match console {
            Some((kept, top)) => (top, kept.domain, Some(kept.top)),
            None => (
                memory.allocate().ok_or(Refusal::Memory)?,
                state.next_domain,
                None,
            ),
        };
        for &(page, perm) in pages {
            unit::map(memory, &state.caps, top, page, page, perm).map_err(Refusal::Map)?;
        }
        let attached = if reserved.is_some() {
            unit::switch_root(memory, state.root, function, top);
            Ok(())
        } else if cfg!(absd_mutant_vtd_grant_device_wide) {
            (0..8).try_for_each(|number| {
                let sibling = Bdf {
                    function: number,
                    ..function
                };
                unit::attach(memory, &state.caps, state.root, sibling, domain, top)
            })
        } else {
            unit::attach(memory, &state.caps, state.root, function, domain, top)
        };
        attached.map_err(Refusal::Map)?;
        if reserved.is_none() {
            state.next_domain += 1;
        }
        let UnitState {
            registers,
            caps,
            how,
            ..
        } = state;
        if let Err(refusal) = how.all(registers, memory, caps, polls) {
            // The entry is withdrawn in memory; the unit may still hold
            // either form, and takes no more commands.
            unpublish(memory, state.root, function, reserved);
            state.lost = Some(refusal);
            // The context was published and the unit may have cached it
            // (Codex vtd-contain round 4, item 4): it is never granted,
            // and never reported withdrawn either.
            if !cfg!(absd_mutant_vtd_failed_grant_uncounted) {
                self.grants[slot] = Some(Granted {
                    function,
                    unit,
                    domain,
                    reserved,
                    live: false,
                    unconfirmed: true,
                });
            }
            return Err(Refusal::Sequence { unit, refusal });
        }
        self.grants[slot] = Some(Granted {
            function,
            unit,
            domain,
            reserved,
            live: true,
            unconfirmed: false,
        });
        Ok((unit, domain))
    }

    /// Withdraws the driver grant and invalidates, so that nothing
    /// cached lets the function reach its old grant. The function is not
    /// granted again this boot.
    pub fn revoke(&mut self, memory: &mut impl TableMemory, function: Bdf) -> Result<(), Refusal> {
        let granted = self
            .grants
            .iter_mut()
            .flatten()
            .find(|g| g.function == function && g.live)
            .ok_or(Refusal::NotGranted)?;
        granted.live = false;
        // Until the unit confirms, the withdrawal is not (round 3, item 6).
        granted.unconfirmed = true;
        let unit = granted.unit;
        let polls = self.polls;
        let state = self.units[usize::from(unit)]
            .as_mut()
            .ok_or(Refusal::NotPlanned)?;
        let memory = &mut Visible::new(memory, &state.caps);
        // Withdrawn in memory whatever the unit's state.
        unpublish(memory, state.root, function, granted.reserved);
        if state.lost.is_some() {
            return Err(Refusal::UnitLost { unit });
        }
        if cfg!(absd_mutant_vtd_revoke_no_invalidate) {
            return Ok(());
        }
        let UnitState {
            registers,
            caps,
            how,
            ..
        } = state;
        if let Err(refusal) = how.all(registers, memory, caps, polls) {
            state.lost = Some(refusal);
            return Err(Refusal::Sequence { unit, refusal });
        }
        if let Some(granted) = self
            .grants
            .iter_mut()
            .flatten()
            .find(|g| g.function == function)
        {
            granted.unconfirmed = false;
        }
        Ok(())
    }

    /// The terminal transition's half in the units (Codex vtd-contain round
    /// 2, item 6): every live grant's context is withdrawn from memory,
    /// whatever its unit's state, and each unit that still takes commands
    /// invalidates once. Translation stays on: turning it off would pass
    /// every requester, the target included, untranslated. A function whose
    /// bus mastering reads back on then reaches nothing but the kept
    /// regions, and a unit that did not confirm is counted, not assumed.
    pub fn withdraw_all(&mut self, memory: &mut impl TableMemory) -> Withdrawal {
        let mut result = Withdrawal::default();
        if cfg!(absd_mutant_vtd_terminal_contexts_kept) {
            return result;
        }
        let polls = self.polls;
        // Grants revoked earlier whose invalidation never completed: their
        // unit may still translate them, so they are not withdrawn.
        if !cfg!(absd_mutant_vtd_failed_revoke_uncounted) {
            result.unconfirmed += self
                .grants
                .iter()
                .flatten()
                .filter(|g| !g.live && g.unconfirmed)
                .count() as u8;
        }
        for (index, slot) in self.units.iter_mut().enumerate() {
            let Some(state) = slot else { continue };
            let mut count = 0u8;
            // The grants detached in this pass, by slot: unconfirmed until the
            // unit's invalidation completes (Codex review r1 #1: a context
            // gone from memory is not withdrawn while the unit may still
            // hold it cached).
            let mut detached = [false; MAX_TARGETS];
            {
                let memory = &mut Visible::new(&mut *memory, &state.caps);
                for (slot, granted) in self.grants.iter_mut().enumerate() {
                    let Some(granted) = granted else { continue };
                    if granted.live && usize::from(granted.unit) == index {
                        unpublish(memory, state.root, granted.function, granted.reserved);
                        granted.live = false;
                        // Mutant: a detached context counts as withdrawn
                        // before the unit confirmed it.
                        granted.unconfirmed = !cfg!(absd_mutant_vtd_withdrawal_assumed_confirmed);
                        detached[slot] = true;
                        count += 1;
                    }
                }
            }
            if count == 0 {
                continue;
            }
            let confirmed = state.lost.is_none() && {
                let UnitState {
                    registers,
                    caps,
                    how,
                    ..
                } = state;
                let memory = &mut Visible::new(&mut *memory, caps);
                match how.all(registers, memory, caps, polls) {
                    Ok(()) => true,
                    Err(refusal) => {
                        state.lost = Some(refusal);
                        false
                    }
                }
            };
            if confirmed {
                for (slot, granted) in self.grants.iter_mut().enumerate() {
                    if let Some(granted) = granted.as_mut().filter(|_| detached[slot]) {
                        granted.unconfirmed = false;
                    }
                }
            }
            if confirmed {
                result.withdrawn += count;
            } else {
                result.unconfirmed += count;
            }
        }
        result
    }

    /// What R3 left for `function`'s grant, as its record says it (Codex
    /// review r1 #1): `None` if it was never granted; otherwise whether its
    /// driver mappings are unpublished, and whether the unit confirmed the
    /// invalidation that withdraws it from the unit's caches.
    pub fn withdrawal(&self, function: Bdf) -> Option<(bool, bool)> {
        self.grants
            .iter()
            .flatten()
            .find(|g| g.function == function)
            .map(|g| (!g.live, !g.live && !g.unconfirmed))
    }

    /// The live target a fault came from, if it came from one.
    pub fn fault_target(&self, unit: u8, fault: &Fault) -> Option<Bdf> {
        self.grants
            .iter()
            .flatten()
            .find(|g| {
                (g.live || cfg!(absd_mutant_vtd_fault_any_grant))
                    && g.unit == unit
                    && requester(g.function) == fault.requester
            })
            .map(|g| g.function)
    }

    /// Whether any unit's fault status shows Primary Fault Overflow. Reads
    /// that one register and clears nothing: the records stay for `drain`.
    pub fn overflow_pending(&mut self) -> bool {
        self.units
            .iter_mut()
            .flatten()
            .any(|state| state.registers.read32(FAULT_STATUS) & FAULT_STATUS_OVERFLOW != 0)
    }

    /// Reads and clears every unit's fault records into `sink`. A unit whose
    /// fault status shows an invalidation queue error is lost.
    pub fn drain(&mut self, mut sink: impl FnMut(u8, Fault)) -> unit::FaultSummary {
        let mut total = unit::FaultSummary::default();
        for (index, state) in self.units.iter_mut().enumerate() {
            let Some(state) = state else { continue };
            let summary = unit::drain_faults(&mut state.registers, &state.caps, |fault| {
                sink(index as u8, fault)
            });
            total.records += summary.records;
            total.overflow |= summary.overflow;
            if state.registers.read32(FAULT_STATUS) & FAULT_STATUS_QUEUE != 0
                && state.lost.is_none()
                && !cfg!(absd_mutant_vtd_queue_fault_unit_kept)
            {
                state.lost = Some(SequenceRefusal::QueueFault);
            }
        }
        total
    }
}

#[cfg(test)]
mod tests;
