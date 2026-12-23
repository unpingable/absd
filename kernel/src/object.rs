//! Kernel objects reached through handles. The first is the cell: a 64-bit
//! value with a version that only advances through a conditional
//! transition ("change it only if it is still at the version I saw").
//!
//! Cells live in a fixed table and are reference counted by handles; the
//! last close (explicit, or implicit at process termination) frees the
//! slot. Freed slots get a new generation so a stale reference cannot alias
//! a later cell.
//!
//! Every live handle holds exactly one reference on its object, taken with
//! the rights that handle was issued with, and release is called with those
//! same rights. Creating an object issues its first handle reference; there
//! is no separate temporary creation reference.

use absd_abi::syscall::{RIGHT_READ, RIGHT_WRITE};

const HANDLE_READ: u32 = RIGHT_READ as u32;
const HANDLE_WRITE: u32 = RIGHT_WRITE as u32;

pub const MAX_CELLS: usize = 32;

/// Identifies one issue of a cell slot: index plus generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CellId {
    index: u16,
    generation: u32,
}

impl CellId {
    /// An identifier that never resolves; only for handle-table tests.
    #[cfg(test)]
    pub const fn for_tests(index: u16) -> Self {
        Self {
            index,
            generation: u32::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cell {
    refs: u32,
    generation: u32,
    version: u64,
    value: u64,
}

impl Cell {
    const EMPTY: Self = Self {
        refs: 0,
        generation: 0,
        version: 0,
        value: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CellError {
    /// No live cell matches the identifier.
    Gone,
    /// The table is full.
    Full,
    /// The cell moved on; `current` is its version now.
    Stale { current: u64 },
}

pub struct CellTable {
    cells: [Cell; MAX_CELLS],
    live: usize,
}

impl CellTable {
    pub const fn new() -> Self {
        Self {
            cells: [Cell::EMPTY; MAX_CELLS],
            live: 0,
        }
    }
    pub fn live(&self) -> usize {
        self.live
    }
    fn slot(&self, id: CellId) -> Result<usize, CellError> {
        let index = id.index as usize;
        if index >= MAX_CELLS
            || self.cells[index].refs == 0
            || self.cells[index].generation != id.generation
        {
            return Err(CellError::Gone);
        }
        Ok(index)
    }
    /// Creates a cell at version 0 holding `value`, counting the first
    /// handle issued with `rights` as its one reference.
    pub fn create(&mut self, value: u64, _rights: u32) -> Result<CellId, CellError> {
        let index = self
            .cells
            .iter()
            .position(|cell| cell.refs == 0)
            .ok_or(CellError::Full)?;
        let cell = &mut self.cells[index];
        cell.refs = 1;
        cell.version = 0;
        cell.value = value;
        self.live += 1;
        Ok(CellId {
            index: index as u16,
            generation: cell.generation,
        })
    }
    /// Adds a reference (a second handle to the same cell).
    pub fn retain(&mut self, id: CellId) -> Result<(), CellError> {
        let index = self.slot(id)?;
        self.cells[index].refs += 1;
        Ok(())
    }
    /// Drops a reference; returns true if that freed the cell.
    pub fn release(&mut self, id: CellId) -> Result<bool, CellError> {
        let index = self.slot(id)?;
        let cell = &mut self.cells[index];
        cell.refs -= 1;
        if cell.refs != 0 {
            return Ok(false);
        }
        cell.generation = cell.generation.wrapping_add(1);
        cell.version = 0;
        cell.value = 0;
        self.live -= 1;
        Ok(true)
    }
    /// Current `(version, value)`.
    pub fn read(&self, id: CellId) -> Result<(u64, u64), CellError> {
        let index = self.slot(id)?;
        Ok((self.cells[index].version, self.cells[index].value))
    }
    /// Stores `value` only if the cell is still at `expected`; returns the
    /// new version. A mismatch changes nothing and reports the version now.
    pub fn transition(&mut self, id: CellId, expected: u64, value: u64) -> Result<u64, CellError> {
        let index = self.slot(id)?;
        let cell = &mut self.cells[index];
        if cell.version != expected {
            return Err(CellError::Stale {
                current: cell.version,
            });
        }
        cell.version += 1;
        cell.value = value;
        Ok(cell.version)
    }
}

impl Default for CellTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_requires_the_expected_version() {
        let mut table = CellTable::new();
        let id = table.create(5, HANDLE_READ | HANDLE_WRITE).unwrap();
        assert_eq!(table.read(id), Ok((0, 5)));
        assert_eq!(table.transition(id, 0, 6), Ok(1));
        assert_eq!(table.read(id), Ok((1, 6)));
        assert_eq!(
            table.transition(id, 0, 7),
            Err(CellError::Stale { current: 1 })
        );
        assert_eq!(table.read(id), Ok((1, 6)));
        assert_eq!(table.transition(id, 1, 7), Ok(2));
        assert_eq!(table.read(id), Ok((2, 7)));
    }

    #[test]
    fn references_free_the_slot_and_stale_ids_do_not_alias() {
        let mut table = CellTable::new();
        let first = table.create(1, HANDLE_READ | HANDLE_WRITE).unwrap();
        assert_eq!(table.retain(first), Ok(()));
        assert_eq!(table.release(first), Ok(false));
        assert_eq!(table.live(), 1);
        assert_eq!(table.release(first), Ok(true));
        assert_eq!(table.live(), 0);
        assert_eq!(table.read(first), Err(CellError::Gone));
        assert_eq!(table.release(first), Err(CellError::Gone));
        let second = table.create(2, HANDLE_READ | HANDLE_WRITE).unwrap();
        assert_eq!(second.index, first.index);
        assert_ne!(second, first);
        assert_eq!(table.read(first), Err(CellError::Gone));
        assert_eq!(table.read(second), Ok((0, 2)));
    }

    #[test]
    fn table_is_bounded() {
        let mut table = CellTable::new();
        for _ in 0..MAX_CELLS {
            assert!(table.create(0, HANDLE_READ | HANDLE_WRITE).is_ok());
        }
        assert_eq!(
            table.create(0, HANDLE_READ | HANDLE_WRITE),
            Err(CellError::Full)
        );
        assert_eq!(table.live(), MAX_CELLS);
    }
}

// Admitted global ceiling. The served profile assigns 414 objects.
// Its remaining 98 entries have no allocation class and are inaccessible.
pub const MAX_PIPES: usize = 512;
pub const PIPE_CAPACITY: usize = 1024;
pub const FSD_RING_BYTES: usize = 4 * 1024;
pub const FSD_RING_POOL: usize = 128;
#[cfg(not(test))]
static mut FSD_RINGS: [[u8; FSD_RING_BYTES]; FSD_RING_POOL] = [[0; FSD_RING_BYTES]; FSD_RING_POOL];
#[cfg(not(test))]
static mut FSD_RING_USED: [bool; FSD_RING_POOL] = [false; FSD_RING_POOL];
#[cfg(test)]
std::thread_local! {
    static TEST_ACTIVE_TABLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_RING_USED: std::cell::Cell<[bool; FSD_RING_POOL]> = const { std::cell::Cell::new([false; FSD_RING_POOL]) };
    static TEST_FSD_RINGS: std::cell::RefCell<std::boxed::Box<[[u8; FSD_RING_BYTES]; FSD_RING_POOL]>> = std::cell::RefCell::new(unsafe { std::boxed::Box::new_zeroed().assume_init() });
}
/// Request and reply pipes for each of the primary and standby FSD channels.
pub(crate) const FSD_CONTROL_PIPE_COUNT: usize = 4;

/// Identifies one issue of a pipe slot: index plus generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PipeId {
    index: u16,
    generation: u32,
}

impl PipeId {
    pub const fn generation(self) -> u64 {
        self.generation as u64
    }
    /// An identifier that never resolves; only for handle-table tests.
    #[cfg(test)]
    pub const fn for_tests(index: u16) -> Self {
        Self {
            index,
            generation: u32::MAX,
        }
    }
}

/// Physical-object classes for the six-account served profile. There is no
/// fallback class for the unassigned part of the global table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PipeClass {
    Baseline,
    FsdControl,
    Fsd,
    Ordinary,
    Foreground,
    Session,
    Network,
    Startup,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PipeCharge {
    pub class: PipeClass,
    pub account: Option<crate::fsd_escrow::AccountRef>,
    pub reservation: Option<crate::fsd_escrow::ReservationRef>,
}
impl PipeClass {
    /// Each account's quota of this class (the envelope `class_limit`
    /// multiplies by the account count). Observation reads it; nothing
    /// else may size a charge from it.
    pub fn account_quota(self) -> usize {
        PipeCharge {
            class: self,
            account: None,
            reservation: None,
        }
        .account_limit()
    }
}
impl PipeCharge {
    fn valid(self) -> bool {
        match (self.class, self.reservation) {
            (PipeClass::Fsd, Some(reference))
                if usize::from(reference.slot) < crate::fsd_escrow::LEASES
                    && reference.issue != 0 => {}
            (PipeClass::Fsd, _) | (_, Some(_)) => return false,
            _ => {}
        }
        match (self.class, self.account) {
            (PipeClass::Baseline | PipeClass::FsdControl, None) => true,
            (PipeClass::Baseline | PipeClass::FsdControl, Some(_)) | (_, None) => false,
            (_, Some(account)) => {
                usize::from(account.slot) < crate::fsd_escrow::ACCOUNTS
                    && account.issue != 0
                    && account.root != 0
            }
        }
    }
    fn account_limit(self) -> usize {
        match self.class {
            PipeClass::Baseline => 32,
            PipeClass::FsdControl => FSD_CONTROL_PIPE_COUNT,
            PipeClass::Fsd | PipeClass::Foreground => 16,
            PipeClass::Ordinary => 24,
            PipeClass::Session => 2,
            PipeClass::Network => 4,
            PipeClass::Startup => 1,
        }
    }
    fn class_limit(self) -> usize {
        self.account_limit()
            * if self.account.is_some() {
                crate::fsd_escrow::ACCOUNTS
            } else {
                1
            }
    }
}

/// A bounded first-in first-out byte stream between processes. Handles
/// carrying the read right count as readers and those carrying the write
/// right as writers, so the pipe knows when to report end of file (no
/// writers left) or refuse a write (no readers left).
#[derive(Clone, Copy)]
struct Pipe {
    charge: Option<PipeCharge>,
    refs: u32,
    readers: u32,
    writers: u32,
    generation: u32,
    head: usize,
    len: usize,
    fsd_ring: u16,
    ring: [u8; PIPE_CAPACITY],
}

impl Pipe {
    const EMPTY: Self = Self {
        charge: None,
        refs: 0,
        readers: 0,
        writers: 0,
        generation: 0,
        head: 0,
        len: 0,
        fsd_ring: 0,
        ring: [0; PIPE_CAPACITY],
    };

    fn capacity(&self) -> usize {
        if self.fsd_ring == 0 {
            PIPE_CAPACITY
        } else {
            FSD_RING_BYTES
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PipeError {
    Gone,
    Full,
}

/// What one pipe looks like to a would-be reader or writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PipeStatus {
    pub available: usize,
    pub space: usize,
    pub readers: u32,
    pub writers: u32,
}

pub struct PipeTable {
    profile: bool,
    pipes: [Pipe; MAX_PIPES],
    live: usize,
}

impl PipeTable {
    #[cfg(not(test))]
    pub const fn new() -> Self {
        Self {
            profile: false,
            pipes: [Pipe::EMPTY; MAX_PIPES],
            live: 0,
        }
    }

    #[cfg(test)]
    pub fn new() -> Self {
        TEST_ACTIVE_TABLES.with(|active| active.set(active.get() + 1));
        Self {
            profile: false,
            pipes: [Pipe::EMPTY; MAX_PIPES],
            live: 0,
        }
    }
    /// Host controls construct this large static-table equivalent directly on
    /// the heap, rather than moving several half-megabyte values on test stacks.
    #[cfg(test)]
    pub(crate) fn boxed_for_test() -> std::boxed::Box<Self> {
        TEST_ACTIVE_TABLES.with(|active| active.set(active.get() + 1));
        let mut table = std::boxed::Box::<Self>::new_uninit();
        let pointer = table.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*pointer).profile).write(false);
            core::ptr::addr_of_mut!((*pointer).live).write(0);
            let pipes = core::ptr::addr_of_mut!((*pointer).pipes).cast::<Pipe>();
            for index in 0..MAX_PIPES {
                pipes.add(index).write(Pipe::EMPTY);
            }
            table.assume_init()
        }
    }
    pub fn live(&self) -> usize {
        self.live
    }
    fn take_fsd_ring(&mut self) -> Option<u16> {
        #[cfg(not(test))]
        let index = (0..FSD_RING_POOL).find(|&index| unsafe { !FSD_RING_USED[index] })?;
        #[cfg(not(test))]
        unsafe {
            FSD_RING_USED[index] = true;
        }
        #[cfg(test)]
        let index = TEST_RING_USED.with(|used| {
            let mut state = used.get();
            let index = state.iter().position(|used| !*used)?;
            state[index] = true;
            used.set(state);
            Some(index)
        })?;
        Some(index as u16 + 1)
    }
    fn drop_fsd_ring(&mut self, index: u16) {
        if index == 0 {
            return;
        }
        #[cfg(not(test))]
        unsafe {
            FSD_RING_USED[usize::from(index - 1)] = false;
        }
        #[cfg(test)]
        TEST_RING_USED.with(|used| {
            let mut state = used.get();
            state[usize::from(index - 1)] = false;
            used.set(state);
        });
    }
    fn slot(&self, id: PipeId) -> Result<usize, PipeError> {
        let index = id.index as usize;
        if index >= MAX_PIPES
            || self.pipes[index].refs == 0
            || self.pipes[index].generation != id.generation
        {
            return Err(PipeError::Gone);
        }
        Ok(index)
    }
    /// Creates an empty pipe, counting the first handle and its rights.
    pub fn create(&mut self, rights: u32) -> Result<PipeId, PipeError> {
        if self.profile {
            return Err(PipeError::Full);
        }
        self.create_inner(rights, None)
    }
    /// Enter the served profile only after every existing object has an
    /// actual class. Unknown bootstrap objects prevent activation.
    pub fn enable_profile(&mut self) -> bool {
        if !self.can_enable_profile() {
            return false;
        }
        self.profile = true;
        true
    }
    pub fn can_enable_profile(&self) -> bool {
        !self
            .pipes
            .iter()
            .any(|pipe| pipe.refs != 0 && pipe.charge.is_none())
    }
    pub fn profile_active(&self) -> bool {
        self.profile
    }
    pub fn charged(&self, charge: PipeCharge) -> usize {
        self.pipes
            .iter()
            .filter(|pipe| {
                pipe.refs != 0
                    && pipe.charge.is_some_and(|held| {
                        held.class == charge.class && held.account == charge.account
                    })
            })
            .count()
    }
    /// Physical objects still owned by the exact lease generation, including
    /// all server/temporary/zero-right references before and after pair move.
    pub fn lease_live(
        &self,
        account: crate::fsd_escrow::AccountRef,
        reference: crate::fsd_escrow::ReservationRef,
    ) -> usize {
        self.pipes
            .iter()
            .filter(|pipe| {
                pipe.refs != 0
                    && pipe.charge.is_some_and(|held| {
                        held.account == Some(account) && held.reservation == Some(reference)
                    })
            })
            .count()
    }
    pub fn account_live(&self, account: crate::fsd_escrow::AccountRef) -> usize {
        self.pipes
            .iter()
            .filter(|pipe| {
                pipe.refs != 0
                    && pipe
                        .charge
                        .is_some_and(|charge| charge.account == Some(account))
            })
            .count()
    }
    pub fn charge_of(&self, id: PipeId) -> Result<Option<PipeCharge>, PipeError> {
        Ok(self.pipes[self.slot(id)?].charge)
    }
    /// Before FINISH each private transport has exactly one server and child
    /// reference, no extra zero-right keeper, and no pre-publication payload.
    pub fn validate_fsd_pair(
        &self,
        account: crate::fsd_escrow::AccountRef,
        reference: crate::fsd_escrow::ReservationRef,
        ids: [PipeId; 2],
    ) -> Result<(), PipeError> {
        if ids[0] == ids[1] {
            return Err(PipeError::Gone);
        }
        let charge = PipeCharge {
            class: PipeClass::Fsd,
            account: Some(account),
            reservation: Some(reference),
        };
        for id in ids {
            let pipe = &self.pipes[self.slot(id)?];
            if pipe.charge != Some(charge)
                || pipe.refs != 2
                || pipe.readers != 1
                || pipe.writers != 1
                || pipe.len != 0
            {
                return Err(PipeError::Gone);
            }
        }
        Ok(())
    }
    /// Caller derives the class/account from actual issuer or staged process
    /// authority. This physical table checks bounds, not syscall authority.
    pub fn create_charged(&mut self, rights: u32, charge: PipeCharge) -> Result<PipeId, PipeError> {
        if !charge.valid()
            || self.charged(charge) >= charge.account_limit()
            || self
                .pipes
                .iter()
                .filter(|pipe| {
                    pipe.refs != 0 && pipe.charge.is_some_and(|held| held.class == charge.class)
                })
                .count()
                >= charge.class_limit()
        {
            return Err(PipeError::Full);
        }
        if let (Some(account), Some(reference)) = (charge.account, charge.reservation)
            && self.lease_live(account, reference) >= 2
        {
            return Err(PipeError::Full);
        }
        self.create_inner(rights, Some(charge))
    }
    fn create_inner(
        &mut self,
        rights: u32,
        charge: Option<PipeCharge>,
    ) -> Result<PipeId, PipeError> {
        let index = self
            .pipes
            .iter()
            .position(|pipe| pipe.refs == 0)
            .ok_or(PipeError::Full)?;
        let fsd_ring = if charge
            .is_some_and(|charge| matches!(charge.class, PipeClass::Fsd | PipeClass::FsdControl))
        {
            self.take_fsd_ring().ok_or(PipeError::Full)?
        } else {
            0
        };
        let pipe = &mut self.pipes[index];
        pipe.fsd_ring = fsd_ring;
        pipe.charge = charge;
        pipe.refs = 1;
        pipe.readers = (rights & HANDLE_READ != 0) as u32;
        pipe.writers = (rights & HANDLE_WRITE != 0) as u32;
        pipe.head = 0;
        pipe.len = 0;
        self.live += 1;
        Ok(PipeId {
            index: index as u16,
            generation: pipe.generation,
        })
    }
    /// Counts a new handle with the given read/write capabilities.
    pub fn retain(&mut self, id: PipeId, reads: bool, writes: bool) -> Result<(), PipeError> {
        let index = self.slot(id)?;
        let pipe = &mut self.pipes[index];
        pipe.refs += 1;
        pipe.readers += reads as u32;
        pipe.writers += writes as u32;
        Ok(())
    }
    /// Drops a handle; returns the pipe's status afterwards, or `None` if
    /// that was the last reference and the pipe is gone.
    pub fn release(
        &mut self,
        id: PipeId,
        reads: bool,
        writes: bool,
    ) -> Result<Option<PipeStatus>, PipeError> {
        let index = self.slot(id)?;
        let pipe = &mut self.pipes[index];
        pipe.refs -= 1;
        pipe.readers -= reads as u32;
        pipe.writers -= writes as u32;
        if pipe.refs != 0 {
            return Ok(Some(self.status(id)?));
        }
        pipe.charge = None;
        pipe.generation = pipe.generation.wrapping_add(1);
        pipe.head = 0;
        pipe.len = 0;
        let fsd_ring = pipe.fsd_ring;
        pipe.fsd_ring = 0;
        self.drop_fsd_ring(fsd_ring);
        self.live -= 1;
        Ok(None)
    }
    pub fn status(&self, id: PipeId) -> Result<PipeStatus, PipeError> {
        let index = self.slot(id)?;
        let pipe = &self.pipes[index];
        Ok(PipeStatus {
            available: pipe.len,
            space: pipe.capacity() - pipe.len,
            readers: pipe.readers,
            writers: pipe.writers,
        })
    }
    /// A graphical supervisor withdrawing the sole events writer can discard
    /// bytes the child has yet to read. The caller closes that writer before
    /// leaving the kernel lock. Already completed reads cannot be withdrawn.
    pub fn discard_foreground_input(&mut self, id: PipeId) -> bool {
        let Ok(index) = self.slot(id) else {
            return false;
        };
        let pipe = &mut self.pipes[index];
        if pipe.writers != 1
            || pipe
                .charge
                .is_some_and(|charge| charge.class != PipeClass::Foreground)
        {
            return false;
        }
        pipe.head = 0;
        pipe.len = 0;
        true
    }

    /// Appends as much of `bytes` as fits; returns the count taken.
    pub fn write(&mut self, id: PipeId, bytes: &[u8]) -> Result<usize, PipeError> {
        let index = self.slot(id)?;
        let cap = self.pipes[index].capacity();
        let (head, len, fsd_ring) = {
            let pipe = &self.pipes[index];
            (pipe.head, pipe.len, pipe.fsd_ring)
        };
        let count = bytes.len().min(cap - len);
        if fsd_ring == 0 {
            let pipe = &mut self.pipes[index];
            for (offset, &byte) in bytes[..count].iter().enumerate() {
                pipe.ring[(head + len + offset) % cap] = byte;
            }
        } else {
            #[cfg(not(test))]
            let ring = unsafe { &mut FSD_RINGS[usize::from(fsd_ring - 1)] };
            #[cfg(not(test))]
            for (offset, &byte) in bytes[..count].iter().enumerate() {
                ring[(head + len + offset) % cap] = byte;
            }
            #[cfg(test)]
            TEST_FSD_RINGS.with(|rings| {
                let mut rings = rings.borrow_mut();
                let ring = &mut rings[usize::from(fsd_ring - 1)];
                for (offset, &byte) in bytes[..count].iter().enumerate() {
                    ring[(head + len + offset) % cap] = byte;
                }
            });
        }
        self.pipes[index].len += count;
        Ok(count)
    }
    /// Removes up to `buffer.len()` bytes in order; returns the count.
    pub fn read(&mut self, id: PipeId, buffer: &mut [u8]) -> Result<usize, PipeError> {
        let index = self.slot(id)?;
        let (cap, head, fsd_ring) = {
            let pipe = &self.pipes[index];
            (pipe.capacity(), pipe.head, pipe.fsd_ring)
        };
        let count = buffer.len().min(self.pipes[index].len);
        let mut next_head = head;
        if fsd_ring == 0 {
            let pipe = &mut self.pipes[index];
            for slot in buffer[..count].iter_mut() {
                *slot = pipe.ring[next_head];
                next_head = (next_head + 1) % cap;
            }
        } else {
            #[cfg(not(test))]
            let ring = unsafe { &FSD_RINGS[usize::from(fsd_ring - 1)] };
            #[cfg(not(test))]
            for slot in buffer[..count].iter_mut() {
                *slot = ring[next_head];
                next_head = (next_head + 1) % cap;
            }
            #[cfg(test)]
            TEST_FSD_RINGS.with(|rings| {
                let rings = rings.borrow();
                let ring = &rings[usize::from(fsd_ring - 1)];
                for slot in buffer[..count].iter_mut() {
                    *slot = ring[next_head];
                    next_head = (next_head + 1) % cap;
                }
            });
        }
        self.pipes[index].head = next_head;
        self.pipes[index].len -= count;
        Ok(count)
    }
}

#[cfg(test)]
impl Drop for PipeTable {
    fn drop(&mut self) {
        TEST_ACTIVE_TABLES.with(|active| {
            let remaining = active.get() - 1;
            active.set(remaining);
            if remaining == 0 {
                TEST_RING_USED.with(|used| used.set([false; FSD_RING_POOL]));
            }
        });
    }
}

impl Default for PipeTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod pipe_tests {
    extern crate std;
    use super::*;

    #[test]
    fn fsd_reservation_census_tracks_temporary_duplicates_independently() {
        use crate::fsd_escrow::{AccountRef, ReservationRef};
        let account = AccountRef {
            slot: 0,
            issue: 7,
            root: 100,
        };
        let old = ReservationRef { slot: 0, issue: 10 };
        let other = ReservationRef { slot: 1, issue: 11 };
        let reused = ReservationRef { slot: 0, issue: 12 };
        let charge = |reservation| PipeCharge {
            class: PipeClass::Fsd,
            account: Some(account),
            reservation: Some(reservation),
        };
        let mut table = PipeTable::boxed_for_test();
        let a = [
            table.create_charged(HANDLE_WRITE, charge(old)).unwrap(),
            table.create_charged(HANDLE_WRITE, charge(old)).unwrap(),
        ];
        assert_eq!(table.create_charged(0, charge(old)), Err(PipeError::Full));
        let b = [
            table.create_charged(HANDLE_WRITE, charge(other)).unwrap(),
            table.create_charged(HANDLE_WRITE, charge(other)).unwrap(),
        ];
        assert_eq!(table.charged(charge(old)), 4);
        assert_eq!(table.lease_live(account, old), 2);
        assert_eq!(table.lease_live(account, other), 2);
        assert_eq!(table.lease_live(account, reused), 0);
        assert_eq!(
            table.lease_live(
                AccountRef {
                    issue: 8,
                    ..account
                },
                old
            ),
            0
        );
        table.retain(a[0], false, false).unwrap();
        table.release(a[0], false, true).unwrap();
        table.release(a[1], false, true).unwrap();
        assert_eq!(table.lease_live(account, old), 1);
        table.release(a[0], false, false).unwrap();
        assert_eq!(table.lease_live(account, old), 0);
        assert_eq!(table.lease_live(account, other), 2);
        let next = table.create_charged(0, charge(reused)).unwrap();
        assert_eq!(table.lease_live(account, old), 0);
        assert_eq!(table.lease_live(account, reused), 1);
        assert_eq!(table.charge_of(next), Ok(Some(charge(reused))));
        for id in b {
            table.release(id, false, true).unwrap();
        }
        table.release(next, false, false).unwrap();
        assert_eq!(table.account_live(account), 0);
    }

    #[test]
    fn classified_envelope_reserves_both_control_pipe_pairs() {
        let mut table = PipeTable::boxed_for_test();
        assert!(table.enable_profile());
        assert_eq!(table.create(0), Err(PipeError::Full));
        let mut expected = 0;
        for (class, limit) in [(PipeClass::Baseline, 32), (PipeClass::FsdControl, 4)] {
            let charge = PipeCharge {
                reservation: None,
                class,
                account: None,
            };
            for _ in 0..limit {
                table.create_charged(HANDLE_READ, charge).unwrap();
            }
            assert_eq!(table.create_charged(0, charge), Err(PipeError::Full));
            expected += limit;
        }
        for slot in 0..6 {
            let account = crate::fsd_escrow::AccountRef {
                slot,
                issue: 1 + u64::from(slot),
                root: 100 + u64::from(slot),
            };
            for (class, limit) in [
                (PipeClass::Fsd, 16),
                (PipeClass::Ordinary, 24),
                (PipeClass::Foreground, 16),
                (PipeClass::Session, 2),
                (PipeClass::Network, 4),
                (PipeClass::Startup, 1),
            ] {
                let mut charge = PipeCharge {
                    reservation: None,
                    class,
                    account: Some(account),
                };
                for object in 0..limit {
                    if class == PipeClass::Fsd {
                        charge.reservation = Some(crate::fsd_escrow::ReservationRef {
                            slot: slot * 8 + (object / 2) as u8,
                            issue: 1,
                        });
                    }
                    table.create_charged(HANDLE_READ, charge).unwrap();
                }
                assert_eq!(table.charged(charge), limit);
                // A fresh reservation cannot bypass an exhausted account class.
                if class == PipeClass::Fsd {
                    charge.reservation = Some(crate::fsd_escrow::ReservationRef {
                        slot: 47,
                        issue: 99,
                    });
                }
                assert_eq!(table.create_charged(0, charge), Err(PipeError::Full));
                expected += limit;
            }
        }
        // Baseline high water: two pairs (logger and inspector), three
        // FSD capture/startup pipes, worker streams/startup/service and
        // display channels, logger startup and four SSH construction pipes.
        // CONTROL and standby are charged separately above.
        let baseline_peak = 4 + 3 + 10 + 3 + 4;
        assert!(
            baseline_peak
                <= PipeCharge {
                    reservation: None,
                    class: PipeClass::Baseline,
                    account: None
                }
                .account_limit()
        );
        assert_eq!(expected, 414);
        assert_eq!(table.live(), expected);
        assert_eq!(MAX_PIPES - table.live(), 98);
        assert_eq!(table.create(0), Err(PipeError::Full));
    }

    #[test]
    fn unclassified_bootstrap_and_invalid_charge_cannot_enter_profile() {
        let mut table = PipeTable::boxed_for_test();
        let old = table.create(0).unwrap();
        assert!(!table.enable_profile());
        assert_eq!(table.live(), 1);
        assert_eq!(table.charge_of(old), Ok(None));
        table.release(old, false, false).unwrap();
        assert!(table.enable_profile());
        let account = crate::fsd_escrow::AccountRef {
            slot: 0,
            issue: 1,
            root: 9,
        };
        for charge in [
            PipeCharge {
                reservation: None,
                class: PipeClass::Fsd,
                account: Some(account),
            },
            PipeCharge {
                reservation: Some(crate::fsd_escrow::ReservationRef { slot: 48, issue: 1 }),
                class: PipeClass::Fsd,
                account: Some(account),
            },
            PipeCharge {
                reservation: Some(crate::fsd_escrow::ReservationRef { slot: 0, issue: 0 }),
                class: PipeClass::Fsd,
                account: Some(account),
            },
            PipeCharge {
                reservation: Some(crate::fsd_escrow::ReservationRef { slot: 0, issue: 1 }),
                class: PipeClass::Ordinary,
                account: Some(account),
            },
            PipeCharge {
                reservation: None,
                class: PipeClass::Startup,
                account: None,
            },
            PipeCharge {
                reservation: None,
                class: PipeClass::Baseline,
                account: Some(account),
            },
            PipeCharge {
                reservation: None,
                class: PipeClass::FsdControl,
                account: Some(account),
            },
            PipeCharge {
                reservation: None,
                class: PipeClass::Startup,
                account: Some(crate::fsd_escrow::AccountRef {
                    issue: 0,
                    ..account
                }),
            },
            PipeCharge {
                reservation: None,
                class: PipeClass::Startup,
                account: Some(crate::fsd_escrow::AccountRef { slot: 6, ..account }),
            },
            PipeCharge {
                reservation: None,
                class: PipeClass::Startup,
                account: Some(crate::fsd_escrow::AccountRef { root: 0, ..account }),
            },
        ] {
            assert_eq!(table.create_charged(0, charge), Err(PipeError::Full));
            assert_eq!(table.live(), 0);
        }
    }

    #[test]
    fn physical_charge_survives_zero_right_copy_until_final_reference() {
        let mut table = PipeTable::boxed_for_test();
        let account = crate::fsd_escrow::AccountRef {
            slot: 0,
            issue: 19,
            root: 77,
        };
        let charge = PipeCharge {
            reservation: None,
            class: PipeClass::Startup,
            account: Some(account),
        };
        let id = table
            .create_charged(HANDLE_READ | HANDLE_WRITE, charge)
            .unwrap();
        table.retain(id, false, false).unwrap();
        table.release(id, true, true).unwrap();
        assert_eq!(table.charged(charge), 1);
        assert_eq!(table.charge_of(id), Ok(Some(charge)));
        assert_eq!(table.create_charged(0, charge), Err(PipeError::Full));
        table.release(id, false, false).unwrap();
        assert_eq!(table.charged(charge), 0);
        assert_eq!(table.charge_of(id), Err(PipeError::Gone));
        let replacement = table.create_charged(0, charge).unwrap();
        assert_ne!(id, replacement);
    }

    #[test]
    fn bytes_come_out_in_order_across_the_wrap() {
        let mut table = PipeTable::boxed_for_test();
        let id = table.create(HANDLE_READ | HANDLE_WRITE).unwrap();
        let mut out = [0u8; 700];
        for round in 0..5u8 {
            let mut chunk = [0u8; 700];
            for (index, byte) in chunk.iter_mut().enumerate() {
                *byte = round.wrapping_mul(31).wrapping_add(index as u8);
            }
            assert_eq!(table.write(id, &chunk), Ok(700));
            assert_eq!(table.status(id).unwrap().available, 700);
            assert_eq!(table.read(id, &mut out), Ok(700));
            assert_eq!(out, chunk);
        }
        assert_eq!(table.read(id, &mut out), Ok(0));
    }

    #[test]
    fn writes_are_bounded_by_capacity() {
        let mut table = PipeTable::boxed_for_test();
        let id = table.create(HANDLE_READ | HANDLE_WRITE).unwrap();
        let big = [7u8; PIPE_CAPACITY + 100];
        assert_eq!(table.write(id, &big), Ok(PIPE_CAPACITY));
        assert_eq!(table.write(id, &big), Ok(0));
        let status = table.status(id).unwrap();
        assert_eq!((status.available, status.space), (PIPE_CAPACITY, 0));
        let mut out = [0u8; 100];
        assert_eq!(table.read(id, &mut out), Ok(100));
        assert_eq!(table.write(id, &big), Ok(100));
    }

    #[test]
    fn foreground_revocation_discards_unread_bytes_for_all_reader_aliases() {
        let mut table = PipeTable::boxed_for_test();
        let id = table.create(HANDLE_WRITE).unwrap();
        table.retain(id, true, false).unwrap();
        table.retain(id, true, false).unwrap();
        table.write(id, b"held key").unwrap();
        assert!(table.discard_foreground_input(id));
        let status = table.release(id, false, true).unwrap().unwrap();
        assert_eq!(
            (status.available, status.readers, status.writers),
            (0, 2, 0)
        );
        assert_eq!(table.read(id, &mut [0; 16]), Ok(0));
    }

    #[test]
    fn foreground_revocation_refuses_other_classes_and_shared_writers() {
        let mut table = PipeTable::boxed_for_test();
        let ordinary = table
            .create_charged(
                HANDLE_READ | HANDLE_WRITE,
                PipeCharge {
                    class: PipeClass::Baseline,
                    account: None,
                    reservation: None,
                },
            )
            .unwrap();
        let shared = table.create(HANDLE_READ | HANDLE_WRITE).unwrap();
        table.retain(shared, false, true).unwrap();
        for id in [ordinary, shared] {
            table.write(id, b"queued").unwrap();
            assert!(!table.discard_foreground_input(id));
            assert_eq!(table.status(id).unwrap().available, 6);
        }
    }

    #[test]
    fn reader_and_writer_counts_follow_handle_rights() {
        let mut table = PipeTable::boxed_for_test();
        let id = table.create(HANDLE_READ | HANDLE_WRITE).unwrap();
        table.retain(id, true, false).unwrap();
        table.retain(id, false, true).unwrap();
        let status = table.status(id).unwrap();
        assert_eq!((status.readers, status.writers), (2, 2));
        let after = table.release(id, true, true).unwrap().unwrap();
        assert_eq!((after.readers, after.writers), (1, 1));
        let after = table.release(id, false, true).unwrap().unwrap();
        assert_eq!((after.readers, after.writers), (1, 0));
        assert_eq!(table.release(id, true, false), Ok(None));
        assert_eq!(table.live(), 0);
        assert_eq!(table.status(id), Err(PipeError::Gone));
        let again = table.create(HANDLE_READ | HANDLE_WRITE).unwrap();
        assert_ne!(again, id);
        assert_eq!(table.status(id), Err(PipeError::Gone));
    }

    #[test]
    fn table_is_bounded() {
        let mut table = PipeTable::boxed_for_test();
        for _ in 0..MAX_PIPES {
            assert!(table.create(0).is_ok());
        }
        assert_eq!(table.create(0), Err(PipeError::Full));
    }

    #[test]
    fn operator_services_and_sessions_leave_pipeline_headroom() {
        let mut table = PipeTable::boxed_for_test();
        //40 FSD pipes +3 worker +2 FSD capture +1 local +2 logger;
        // six terminals with merged stdio/control; six two-stage redirected
        // pipelines use at most5 pipes each plus one startup pipe per shell.
        let needed = 40 + 3 + 2 + 1 + 2 + 6 * 4 + 6 * 5 + 6;
        let mut owned = std::vec::Vec::new();
        for _ in 0..needed {
            owned.push(
                table
                    .create(HANDLE_READ | HANDLE_WRITE)
                    .expect("operator pipe headroom"),
            );
        }
        for id in owned {
            assert_eq!(table.release(id, true, true), Ok(None));
        }
        assert_eq!(table.live(), 0);
    }

    #[test]
    fn arbitrary_handle_sequences_keep_pipe_reference_counts_balanced() {
        const SLOTS: usize = 32;
        let mut table = PipeTable::boxed_for_test();
        let id = table.create(HANDLE_READ).unwrap();
        let mut handles = [None; SLOTS];
        handles[0] = Some((true, false));
        let mut random = 0x6d2b_79f5u32;

        for _ in 0..512 {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            let count = handles.iter().filter(|entry| entry.is_some()).count();
            let add = count == 1 || (count < SLOTS && random & 1 == 0);
            if add {
                let slot = handles.iter().position(Option::is_none).unwrap();
                let reads = random & 2 != 0;
                let writes = random & 4 != 0;
                table.retain(id, reads, writes).unwrap();
                handles[slot] = Some((reads, writes));
            } else {
                let mut ordinal = random as usize % count;
                let slot = handles
                    .iter()
                    .position(|entry| {
                        if entry.is_some() {
                            if ordinal == 0 {
                                return true;
                            }
                            ordinal -= 1;
                        }
                        false
                    })
                    .unwrap();
                let (reads, writes) = handles[slot].take().unwrap();
                assert!(table.release(id, reads, writes).unwrap().is_some());
            }

            let refs = handles.iter().filter(|entry| entry.is_some()).count() as u32;
            let readers = handles.iter().flatten().filter(|(reads, _)| *reads).count() as u32;
            let writers = handles
                .iter()
                .flatten()
                .filter(|(_, writes)| *writes)
                .count() as u32;
            let status = table.status(id).unwrap();
            assert_eq!(table.pipes[id.index as usize].refs, refs);
            assert_eq!((status.readers, status.writers), (readers, writers));
        }

        let mut remaining = handles.iter().flatten().copied().peekable();
        while let Some((reads, writes)) = remaining.next() {
            let result = table.release(id, reads, writes).unwrap();
            assert_eq!(result.is_some(), remaining.peek().is_some());
        }
        assert_eq!(table.live(), 0);
        assert_eq!(table.status(id), Err(PipeError::Gone));
    }
}

#[cfg(test)]
mod full_pipe_capacity_tests {
    use super::*;
    #[test]
    fn all_global_pipes_exhaust_free_reuse_and_reclaim_exactly() {
        let mut table = PipeTable::boxed_for_test();
        let mut held = std::vec::Vec::new();
        for _ in 0..MAX_PIPES {
            held.push(table.create(HANDLE_READ | HANDLE_WRITE).unwrap());
        }
        assert_eq!(held.last().unwrap().index as usize, MAX_PIPES - 1);
        assert_eq!(table.create(HANDLE_READ), Err(PipeError::Full));
        let stale = held.remove(42);
        assert_eq!(table.release(stale, true, true), Ok(None));
        let replacement = table.create(HANDLE_READ | HANDLE_WRITE).unwrap();
        assert_ne!(stale, replacement);
        assert_eq!(table.create(HANDLE_READ), Err(PipeError::Full));
        held.push(replacement);
        for id in held {
            assert_eq!(table.release(id, true, true), Ok(None));
        }
        assert_eq!(table.live(), 0);
    }

    #[test]
    fn ring_pool_exhaustion_is_explicit() {
        let mut table = PipeTable::boxed_for_test();
        let mut rings = std::vec::Vec::new();
        for _ in 0..FSD_RING_POOL {
            rings.push(table.take_fsd_ring().unwrap());
        }
        assert_eq!(table.take_fsd_ring(), None);
        for ring in rings {
            table.drop_fsd_ring(ring);
        }
    }

    #[test]
    fn nested_tables_have_disjoint_live_rings() {
        let charge = PipeCharge {
            class: PipeClass::FsdControl,
            account: None,
            reservation: None,
        };
        let mut first = PipeTable::new();
        let a = first
            .create_charged(HANDLE_READ | HANDLE_WRITE, charge)
            .unwrap();
        let mut second = PipeTable::new();
        let b = second
            .create_charged(HANDLE_READ | HANDLE_WRITE, charge)
            .unwrap();
        assert_ne!(
            first.pipes[a.index as usize].fsd_ring,
            second.pipes[b.index as usize].fsd_ring
        );
        first.write(a, b"first").unwrap();
        second.write(b, b"second").unwrap();
        let mut a_bytes = [0; 5];
        let mut b_bytes = [0; 6];
        assert_eq!(first.read(a, &mut a_bytes), Ok(5));
        assert_eq!(second.read(b, &mut b_bytes), Ok(6));
        assert_eq!(&a_bytes, b"first");
        assert_eq!(&b_bytes, b"second");
    }

    #[test]
    fn parallel_tables_have_disjoint_ring_storage() {
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for byte in [0x11, 0x22] {
                let barrier = &barrier;
                scope.spawn(move || {
                    let charge = PipeCharge {
                        class: PipeClass::FsdControl,
                        account: None,
                        reservation: None,
                    };
                    let mut table = PipeTable::boxed_for_test();
                    let pipe = table
                        .create_charged(HANDLE_READ | HANDLE_WRITE, charge)
                        .unwrap();
                    table.write(pipe, &vec![byte; FSD_RING_BYTES]).unwrap();
                    barrier.wait();
                    let mut actual = vec![0; FSD_RING_BYTES];
                    table.read(pipe, &mut actual).unwrap();
                    assert!(actual.iter().all(|actual| *actual == byte));
                });
            }
        });
    }

    #[test]
    fn released_ring_is_reused_with_generation() {
        let mut table = PipeTable::boxed_for_test();
        let charge = PipeCharge {
            class: PipeClass::FsdControl,
            account: None,
            reservation: None,
        };
        let first = table
            .create_charged(HANDLE_READ | HANDLE_WRITE, charge)
            .unwrap();
        let first_generation = first.generation();
        table.release(first, true, true).unwrap();
        let second = table
            .create_charged(HANDLE_READ | HANDLE_WRITE, charge)
            .unwrap();
        assert_ne!(second.generation(), first_generation);
        assert_eq!(table.status(second).unwrap().space, FSD_RING_BYTES);
        table.release(second, true, true).unwrap();
    }
}

#[cfg(test)]
mod fsd_finish_census_tests {
    use super::*;
    #[test]
    fn finish_requires_exact_fresh_two_reference_transport_objects() {
        let mut pipes = PipeTable::boxed_for_test();
        let account = crate::fsd_escrow::AccountRef {
            slot: 0,
            issue: 1,
            root: 100,
        };
        let reference = crate::fsd_escrow::ReservationRef { slot: 0, issue: 2 };
        let charge = PipeCharge {
            class: PipeClass::Fsd,
            account: Some(account),
            reservation: Some(reference),
        };
        let a = pipes.create_charged(HANDLE_READ, charge).unwrap();
        pipes.retain(a, false, true).unwrap();
        let b = pipes.create_charged(HANDLE_WRITE, charge).unwrap();
        pipes.retain(b, true, false).unwrap();
        assert_eq!(pipes.validate_fsd_pair(account, reference, [a, b]), Ok(()));
        pipes.retain(a, false, false).unwrap();
        assert!(pipes.validate_fsd_pair(account, reference, [a, b]).is_err());
        pipes.release(a, false, false).unwrap();
        assert_eq!(pipes.validate_fsd_pair(account, reference, [a, b]), Ok(()));
        assert!(pipes.validate_fsd_pair(account, reference, [a, a]).is_err());
        assert!(
            pipes
                .validate_fsd_pair(
                    account,
                    crate::fsd_escrow::ReservationRef {
                        issue: 3,
                        ..reference
                    },
                    [a, b]
                )
                .is_err()
        );
        pipes.write(a, b"stray").unwrap();
        assert!(pipes.validate_fsd_pair(account, reference, [a, b]).is_err());
    }
}
