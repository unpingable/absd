//! The AHCI block backend's pure rules (absd-coord #45, #123 step 3): which
//! disk a boot selects, the command FIS and header for each ATA command the
//! backend issues, how a finished command is judged, and what follows a
//! failed one. Host-tested here; src/ahci_block.rs does the register and
//! DMA work and asks these functions every decision.
//!
//! The backend issues four commands and nothing else: IDENTIFY DEVICE (0xEC)
//! to find the declared disk, READ DMA EXT (0x25), WRITE DMA EXT (0x35) and
//! FLUSH CACHE EXT (0xEA). One command slot, one PRDT entry, no NCQ.

pub const ATA_IDENTIFY_DEVICE: u8 = 0xec;
pub const ATA_READ_DMA_EXT: u8 = 0x25;
pub const ATA_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_FLUSH_CACHE_EXT: u8 = 0xea;

/// Installer census: an implemented port may have a device even before its
/// link is ready or its signature is available. Only DET=0 proves absence.
pub fn installer_port_present(ssts: u32) -> bool {
    ssts & 0xf != 0
}

/// PxIS.PCS: the port saw a connect change (mirrors PxSERR.DIAG.X).
pub const IS_PCS: u32 = 1 << 6;
/// PxIS.PRCS: PhyRdy changed (mirrors PxSERR.DIAG.N).
pub const IS_PRCS: u32 = 1 << 22;
/// PxSERR.DIAG.N (PhyRdy change) and DIAG.X (exchanged: COMINIT seen).
pub const SERR_DIAG_N: u32 = 1 << 16;
pub const SERR_DIAG_X: u32 = 1 << 26;

/// The native installer's write authority is one continuous link session
/// (Igner install plan S2, review of S1): it ends when the port latched a
/// connect or PhyRdy change, or when DET no longer reads "device present,
/// communication established" (3). A disk swapped on the same port, or a
/// COMRESET, breaks it; the bits are latched, so a change between two
/// commands is still seen at the next one.
pub fn link_changed(is: u32, serr: u32, ssts: u32) -> bool {
    is & (IS_PCS | IS_PRCS) != 0 || serr & (SERR_DIAG_N | SERR_DIAG_X) != 0 || ssts & 0xf != 3
}

/// Recovery once an installer link session has been armed on the port: never
/// a restart, so nothing re-arms the engine after the session ended (a failed
/// command, a reset, or a latched change). A restart becomes a retirement
/// whose buffers are not reused; a retirement stays as judged.
pub fn installer_recovery(session_armed: bool, recovery: Recovery) -> Recovery {
    match recovery {
        Recovery::Restart if session_armed => Recovery::Retire {
            buffers_reusable: false,
        },
        other => other,
    }
}

pub const SECTOR_BYTES: u32 = 512;
/// The bounce buffer is one page: at most eight sectors per command.
pub const MAX_SECTORS: u32 = 8;
const LBA48_LIMIT: u64 = 1 << 48;

/// PxIS.TFES, and the PxTFD status bits the backend reads.
pub const IS_TFES: u32 = 1 << 30;
pub const TFD_ERR: u32 = 1;
pub const TFD_DRQ: u32 = 1 << 3;
/// Device Fault: independent of ERR, and never a success.
pub const TFD_DF: u32 = 1 << 5;
pub const TFD_BSY: u32 = 1 << 7;

/// Which disk this boot uses: the `ahci-disk=SERIAL` (read-only) or
/// `ahci-write=SERIAL` (read-write) boot option. Without either the AHCI
/// backend is never probed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection<'a> {
    pub serial: &'a [u8],
    /// Request a transition for an installed partition. Never evidence.
    pub installed: bool,
    pub writable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionError {
    /// The option was present with an empty or all-blank value.
    EmptySerial,
    /// `ahci-disk=` and `ahci-write=` named different disks.
    Conflict,
}

/// The selection from the two options. `writes_built` is false in the
/// `block-read-only` build, where `ahci-write=` names the disk read-only.
pub fn select<'a>(
    disk: Option<&'a [u8]>,
    write: Option<&'a [u8]>,
    writes_built: bool,
) -> Result<Option<Selection<'a>>, SelectionError> {
    let disk = disk.map(trim);
    let write = write.map(trim);
    if disk.is_some_and(<[u8]>::is_empty) || write.is_some_and(<[u8]>::is_empty) {
        return Err(SelectionError::EmptySerial);
    }
    match (disk, write) {
        (None, None) => Ok(None),
        (Some(a), Some(b)) if a != b => Err(SelectionError::Conflict),
        (_, Some(serial)) => Ok(Some(Selection {
            installed: false,
            serial,
            writable: writes_built,
        })),
        (Some(serial), None) => Ok(Some(Selection {
            installed: false,
            serial,
            writable: false,
        })),
    }
}

/// ATA serial numbers are space padded on either side (QEMU pads on the
/// right, many drives on the left); NUL padding is treated the same.
pub fn trim(field: &[u8]) -> &[u8] {
    let start = field
        .iter()
        .position(|&byte| byte != b' ' && byte != 0)
        .unwrap_or(field.len());
    let end = field
        .iter()
        .rposition(|&byte| byte != b' ' && byte != 0)
        .map_or(start, |last| last + 1);
    &field[start..end]
}

/// Whether an IDENTIFY serial is the selected one. A blank serial never
/// matches anything.
pub fn serial_matches(identified: &[u8], selected: &[u8]) -> bool {
    let identified = trim(identified);
    !identified.is_empty() && identified == trim(selected)
}

/// Compare a second IDENTIFY with the selected (serial, model, sectors).
/// Only the newly decoded serial can still have leading ATA padding.
pub fn same_disk(selected: (&[u8], &[u8], u64), current: (&[u8], &[u8], u64)) -> bool {
    let (serial, model, sectors) = current;
    (trim(serial), model, sectors) == selected
}

/// Why an identified ATA device cannot be the block device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceRefusal {
    /// IDENTIFY word 0 bit 2: power-up in standby, the words are partial.
    Incomplete,
    /// No 48-bit address feature set: READ/WRITE DMA EXT are not available.
    NoLba48,
    /// Logical sectors other than 512 bytes (or an impossible size).
    SectorSize(Option<u32>),
    NoSectors,
}

/// Checks the facts the backend needs from IDENTIFY: complete words, LBA48,
/// 512-byte logical sectors and a nonzero capacity. Returns the capacity.
pub fn admit_device(words: &[u16; 256]) -> Result<u64, DeviceRefusal> {
    use crate::survey_facts as facts;
    if facts::ata_identify_incomplete(words) {
        return Err(DeviceRefusal::Incomplete);
    }
    if !facts::ata_identify_lba48(words) {
        return Err(DeviceRefusal::NoLba48);
    }
    match facts::ata_identify_logical_sector_bytes(words) {
        Some(512) => {}
        other => return Err(DeviceRefusal::SectorSize(other)),
    }
    match facts::ata_identify_sectors(words) {
        0 => Err(DeviceRefusal::NoSectors),
        sectors => Ok(sectors),
    }
}

/// One command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Op {
    Identify,
    Read { lba: u64, sectors: u32 },
    Write { lba: u64, sectors: u32 },
    Flush,
}

impl Op {
    pub fn command(self) -> u8 {
        match self {
            Op::Identify => ATA_IDENTIFY_DEVICE,
            Op::Read { .. } => ATA_READ_DMA_EXT,
            Op::Write { .. } => ATA_WRITE_DMA_EXT,
            Op::Flush => ATA_FLUSH_CACHE_EXT,
        }
    }

    /// Bytes the one PRDT entry describes (0: no data phase).
    pub fn bytes(self) -> u32 {
        match self {
            Op::Identify => SECTOR_BYTES,
            Op::Read { sectors, .. } | Op::Write { sectors, .. } => sectors * SECTOR_BYTES,
            Op::Flush => 0,
        }
    }

    /// Whether the read-only build may issue it.
    pub fn reads_only(self) -> bool {
        matches!(self, Op::Identify | Op::Read { .. })
    }

    /// A transfer of 1..=8 sectors inside the 48-bit address space.
    pub fn valid(self) -> bool {
        match self {
            Op::Read { lba, sectors } | Op::Write { lba, sectors } => {
                (1..=MAX_SECTORS).contains(&sectors)
                    && lba
                        .checked_add(u64::from(sectors))
                        .is_some_and(|end| end <= LBA48_LIMIT)
            }
            Op::Identify | Op::Flush => true,
        }
    }
}

/// Command header dword 0: CFL = 5 dwords (a register H2D FIS), W for a
/// write, PRDTL = 1 when there is a data phase. Port multiplier 0.
pub fn header_dw0(op: Op) -> u32 {
    let write = if matches!(op, Op::Write { .. }) {
        1 << 6
    } else {
        0
    };
    let prdtl = if op.bytes() == 0 { 0 } else { 1 << 16 };
    5 | write | prdtl
}

/// PRDT entry dword 3: DBC, the zero-based byte count (I clear: no
/// interrupt on completion of the entry). None without a data phase.
pub fn prdt_dbc(op: Op) -> Option<u32> {
    op.bytes().checked_sub(1)
}

/// Page size of the backend's buffers.
pub const PAGE_BYTES: u64 = 4096;

/// Whether a raw READ DMA EXT (the AMD-Vi self-check and oracle, #123) may
/// be issued: 1..=8 sectors, a dword-aligned data base address (one PRDT
/// entry, AHCI 1.3 §4.2.3.3 DBA), and a transfer that stays inside the page
/// the address starts in. Nothing about whether the address is granted:
/// that is the domain's decision alone.
pub fn raw_read_shape(sectors: u32, dba: u64) -> bool {
    (1..=MAX_SECTORS).contains(&sectors)
        && dba & 3 == 0
        && (dba & (PAGE_BYTES - 1)) + u64::from(sectors) * u64::from(SECTOR_BYTES) <= PAGE_BYTES
}

/// The 20-byte register host-to-device FIS: type 0x27, C set, the command,
/// LBA mode with the 48-bit address and count for the EXT commands.
pub fn register_fis(op: Op) -> [u8; 20] {
    let mut fis = [0u8; 20];
    fis[0] = 0x27;
    fis[1] = 1 << 7;
    fis[2] = op.command();
    if let Op::Read { lba, sectors } | Op::Write { lba, sectors } = op {
        let lba = lba.to_le_bytes();
        fis[4] = lba[0];
        fis[5] = lba[1];
        fis[6] = lba[2];
        fis[7] = 1 << 6;
        fis[8] = lba[3];
        fis[9] = lba[4];
        fis[10] = lba[5];
        fis[12] = sectors as u8;
        fis[13] = (sectors >> 8) as u8;
    }
    fis
}

/// How a command ended, from the port registers once the poll stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Done,
    /// PxIS.TFES, PxTFD.ERR or PxTFD.DF: the device reported an error or
    /// a fault. `tfd` is PxTFD (status in bits 7:0, error in bits 15:8).
    TaskFile {
        tfd: u32,
    },
    /// The slot completed but moved a different byte count (PRDBC).
    ShortTransfer {
        moved: u32,
        wanted: u32,
    },
    /// PxCI still set at the bound.
    Timeout,
}

/// `issued_clear`: PxCI bit 0 read clear before the bound; `is`/`tfd`: PxIS
/// and PxTFD after the poll; `prdbc`: command header dword 1.
pub fn judge(op: Op, issued_clear: bool, is: u32, tfd: u32, prdbc: u32) -> Completion {
    if is & IS_TFES != 0 || (issued_clear && tfd & (TFD_ERR | TFD_DF) != 0) {
        return Completion::TaskFile { tfd };
    }
    if !issued_clear {
        return Completion::Timeout;
    }
    if prdbc != op.bytes() {
        return Completion::ShortTransfer {
            moved: prdbc,
            wanted: op.bytes(),
        };
    }
    Completion::Done
}

/// Whether the port's engine was shown stopped after a failed command:
/// PxCMD.CR read clear within the bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    Confirmed,
    Failed,
}

/// What follows a failed command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    /// Engine stopped, errors cleared, device idle: start the engine again
    /// and keep serving. This command still fails.
    Restart,
    /// Out of service for the rest of the boot, bus mastering off at once.
    /// `buffers_reusable` false: the engine may still own the command list,
    /// FIS area and bounce page, which nothing may hand to a device again.
    Retire { buffers_reusable: bool },
}

/// The recovery rule (the census's `ahci_after_stop`, applied to a serving
/// port). A failed stop retires the port and its buffers. A timeout retires
/// the port even after a confirmed stop: what the device did with the
/// command is unknown, and so does a Device Fault. A device error on an
/// engine shown stopped restarts only if the device is idle (PxTFD BSY and
/// DRQ clear) and reports no fault; otherwise recovery would need a
/// COMRESET, which this backend does not issue.
pub fn recover(completion: Completion, stop: Stop, tfd_after_stop: u32) -> Recovery {
    if stop == Stop::Failed {
        return Recovery::Retire {
            buffers_reusable: false,
        };
    }
    match completion {
        Completion::Timeout => Recovery::Retire {
            buffers_reusable: true,
        },
        Completion::TaskFile { tfd } if tfd & TFD_DF != 0 => Recovery::Retire {
            buffers_reusable: true,
        },
        Completion::TaskFile { .. } | Completion::ShortTransfer { .. }
            if tfd_after_stop & (TFD_BSY | TFD_DRQ | TFD_DF) == 0 =>
        {
            Recovery::Restart
        }
        _ => Recovery::Retire {
            buffers_reusable: true,
        },
    }
}

/// What a failed command's recovery does first (Codex review r1 #2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryPlan {
    /// Under enforcement: the port retires and the stop authority's token
    /// is asked for before PxCMD is written; the engines stop only inside
    /// its closure. A command error that would have restarted the engine
    /// retires the port instead.
    RetireUnderToken,
    /// No enforcement in the boot: the engine stops, then [`recover`]
    /// judges (and may restart it).
    StopThenJudge,
}

pub fn recovery_plan(enforced: bool) -> RecoveryPlan {
    // Mutant: the engine is stopped before the token, as at 8f187308.
    if enforced && !cfg!(absd_mutant_ahci_stop_before_token) {
        RecoveryPlan::RetireUnderToken
    } else {
        RecoveryPlan::StopThenJudge
    }
}

/// Pages in one port's buffer set: command list, received FIS, command
/// table, bounce page (`amdvi::AHCI_ROLES` order).
pub const SET_PAGES: usize = 4;
const _: () = assert!(SET_PAGES == crate::amdvi::AHCI_ROLES.len());

/// The most candidate ports one controller's grant can give a set of their
/// own: the AHCI grant's page limit over a set's pages (8 with 32-page
/// grants). A bound from the grant's capacity, not from a port count.
pub const PORT_SETS: usize = if crate::amdvi::MAX_GRANT < crate::amdvi::MAX_TARGET_GRANT {
    crate::amdvi::MAX_GRANT
} else {
    crate::amdvi::MAX_TARGET_GRANT
} / SET_PAGES;

/// Four separate static sets for unenforced probes across the entire boot.
pub const UNENFORCED_PORT_SETS: usize = 4;

/// Latch the serving-port buffers out of reuse when settlement is absent.
pub fn retain_unsettled(
    retired: &core::sync::atomic::AtomicBool,
    outcome: crate::stop_authority::Outcome,
) {
    if !outcome.pages_reusable() {
        retired.store(true, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The buffer set one candidate port is given.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortSet {
    /// Under enforcement: the `n`th candidate's own set, granted with the
    /// controller and never given to another port. A port that is not kept
    /// is stopped on it and the set stays retained for the boot.
    Own(usize),
    /// A never-exposed set from the unenforced boot budget. Reserved for
    /// the rest of the boot once issued, even if the command completed.
    Unenforced(usize),
    /// No fresh set is left for this port. It is not tried.
    Exhausted,
}

/// The page plan for a controller's probe.
pub enum PortSets<'a> {
    /// Each port gets its own set within the enforced grant.
    Enforced { granted: usize, given: usize },
    /// A monotonic reservation count shared by all unenforced walks this boot.
    Unenforced(&'a core::sync::atomic::AtomicUsize),
}

impl PortSets<'_> {
    /// `candidates` ports with an ATA signature; `capacity` sets the grant
    /// can hold ([`PORT_SETS`] when the probe builds the grant itself, 1
    /// when another session's grant holds only the probe's set).
    pub fn enforced(candidates: usize, capacity: usize) -> Self {
        Self::Enforced {
            granted: candidates.clamp(1, capacity.max(1)),
            given: 0,
        }
    }

    /// Sets to grant with the controller.
    pub fn granted(&self) -> usize {
        match self {
            Self::Enforced { granted, .. } => *granted,
            Self::Unenforced(_) => 0,
        }
    }

    /// The next candidate port's set.
    pub fn give(&mut self) -> PortSet {
        let (granted, given) = match self {
            Self::Enforced { granted, given } => (granted, given),
            Self::Unenforced(reserved) => {
                use core::sync::atomic::Ordering::Relaxed;

                return reserved
                    .fetch_update(Relaxed, Relaxed, |n| {
                        (n < UNENFORCED_PORT_SETS).then(|| n + 1)
                    })
                    .map_or(PortSet::Exhausted, PortSet::Unenforced);
            }
        };
        // Mutant: every later port is pointed at the first port's pages.
        if cfg!(absd_mutant_ahci_probe_reuses_pages) && *given > 0 {
            return PortSet::Own(0);
        }
        if *given < *granted {
            let set = PortSet::Own(*given);
            *given += 1;
            set
        } else {
            PortSet::Exhausted
        }
    }
}

/// Permission to stop one candidate port that is not kept, with the
/// controller still granted: only a port that ran on its own set (which
/// stays granted and retained for the boot, and is never given to another
/// port) gets one. Not a function-level stop: the next port runs on its own
/// set, so no page reaches two ports without a `Stopped` decision.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "a candidate release is consumed by the release it authorizes"]
pub struct CandidateRelease {
    set: usize,
}

impl CandidateRelease {
    pub fn set(&self) -> usize {
        self.set
    }
}

/// The only source of a [`CandidateRelease`]: a port on its own set.
pub fn candidate_release(set: PortSet) -> Option<CandidateRelease> {
    match set {
        PortSet::Own(set) => Some(CandidateRelease { set }),
        PortSet::Unenforced(_) | PortSet::Exhausted => None,
    }
}

/// What `acquire` does with a port's command register as it finds it
/// (Codex review r2 (b), C20).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcquirePlan {
    /// No enforcement: stop the engines (ST, then FRE), then take the port.
    StopThenTake,
    /// Under enforcement, every engine bit clear (the takeover stopped them
    /// before the arm): take the port with no stop write.
    Take,
    /// Under enforcement an engine bit is set after the arm: no bare stop
    /// is written; the probe ends through the stop authority.
    Refuse,
}

pub fn acquire_plan(enforced: bool, cmd: u32) -> AcquirePlan {
    let running = cmd & (CMD_ST | CMD_FRE | CMD_FR | CMD_CR) != 0;
    match (enforced, running) {
        (false, _) => AcquirePlan::StopThenTake,
        (true, false) => AcquirePlan::Take,
        // Mutant: the post-arm stop is written bare (C20 at 88062b62).
        (true, true) if cfg!(absd_mutant_ahci_acquire_bare_stop) => AcquirePlan::StopThenTake,
        (true, true) => AcquirePlan::Refuse,
    }
}

/// The failed-stage record's Bus Master Enable words, from the bit as read
/// back after the fence (Codex review r2 (e): before, "bus mastering off"
/// was printed whatever the fence left).
pub fn fence_record(bus_master: bool) -> &'static str {
    // Mutant: the record assumes the fence cleared the bit.
    if bus_master && !cfg!(absd_mutant_ahci_fence_record_assumed_off) {
        ": bus mastering on"
    } else {
        ": bus mastering off"
    }
}

/// Whether a candidate port is recorded RELEASED: only when its engines
/// were confirmed stopped under the port permit (Codex review r2 (e):
/// before, a failed stop printed `RELEASED ... stop=failed`).
pub fn release_recorded(confirmed: bool) -> bool {
    // Mutant: a failed stop is still recorded released.
    confirmed || cfg!(absd_mutant_ahci_release_recorded_unconfirmed)
}

/// The NOT-RELEASED record's words after the stop under the port permit
/// (Codex review r3, the (e) wording): what the engines and the bases are
/// now. A confirmed stop restored the firmware's bases (`release`), so a
/// port whose next step the custody re-check then refused no longer has
/// its bases on its own set; only a stop that was not confirmed leaves
/// them there.
pub fn not_released_words(halted: bool) -> &'static str {
    // Mutant: the record says the bases stayed on the set whatever the
    // stop did (3a7a253c).
    if halted && !cfg!(absd_mutant_ahci_bases_word_assumed) {
        "stop=confirmed custody=not-held bases=restored"
    } else {
        "stop=unconfirmed bases=on-own-set"
    }
}

/// What trying one candidate port on its set left.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortTry {
    /// The selected disk: the probe keeps the port.
    Kept,
    /// Not the selected disk, released with its engines shown stopped (on
    /// its own set under enforcement, which stays retained).
    Released,
    /// The probe ends here (a refusal, a failed stop, a fence).
    Ended,
}

/// How a controller's port walk ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Walk {
    Kept {
        port: u8,
        set: PortSet,
    },
    /// No set was left for `port`: it and every later port were not tried.
    Exhausted {
        port: u8,
    },
    Ended {
        port: u8,
    },
    /// Every candidate was released: no selected disk on this controller.
    NoneKept,
}

/// The probe's walk over candidate `ports` in order: each is tried on the
/// set [`PortSets::give`] gives it, and the walk ends at the first port
/// kept or ended, or when no set is left.
pub fn walk(
    ports: impl IntoIterator<Item = u8>,
    sets: &mut PortSets<'_>,
    mut try_port: impl FnMut(u8, PortSet) -> PortTry,
) -> Walk {
    for port in ports {
        let set = sets.give();
        if set == PortSet::Exhausted {
            return Walk::Exhausted { port };
        }
        match try_port(port, set) {
            PortTry::Kept => return Walk::Kept { port, set },
            PortTry::Released => {}
            PortTry::Ended => return Walk::Ended { port },
        }
    }
    Walk::NoneKept
}

/// What a port's firmware state allows before the controller's bus
/// mastering is armed, from PxCMD, PxCI and PxSACT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortState {
    /// Command engine and FIS receive off, nothing issued.
    Idle,
    /// An engine (command list or FIS receive) left running with nothing
    /// issued according to PxCI and PxSACT. After eligibility, takeover
    /// requests BME clear and then requests the engine stops. CR and FR
    /// report the device's engine state.
    Running,
    /// A command issued (PxCI) or queued (PxSACT): not idle, so the whole
    /// controller is refused before anything controller-wide is written.
    Pending,
}

pub const CMD_ST: u32 = 1;
pub const CMD_FRE: u32 = 1 << 4;
pub const CMD_FR: u32 = 1 << 14;
pub const CMD_CR: u32 = 1 << 15;

pub fn port_state(cmd: u32, ci: u32, sact: u32) -> PortState {
    if ci != 0 || sact != 0 {
        PortState::Pending
    } else if cmd & (CMD_ST | CMD_CR | CMD_FRE | CMD_FR) != 0 {
        PortState::Running
    } else {
        PortState::Idle
    }
}

/// A pending signature or ATAPI link may receive a fresh FIS in the
/// contained inventory. This predicate never authorizes a command.
pub fn probe_link(ssts: u32, switching: bool, signature: u32, allow_pending: bool) -> bool {
    ssts & 0xf0f == 0x103
        && !switching
        && (signature == 0x101 || (allow_pending && matches!(signature, u32::MAX | 0xeb140101)))
}

/// After initial FIS reception, before ST. A port without a usable
/// signature may release only through the ordinary checked stop path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialFis {
    Identify,
    Release,
}

pub fn initial_fis(ssts: u32, switching: bool, signature: u32) -> InitialFis {
    if probe_link(ssts, switching, signature, false) {
        InitialFis::Identify
    } else {
        InitialFis::Release
    }
}

/// R4 must see the original set of ports, each with both engines off.
pub fn inventory_idle(
    expected: u32,
    live: u32,
    mut read: impl FnMut(u32) -> (u32, u32, u32),
) -> bool {
    expected != 0
        && live == expected
        && (0..32).filter(|i| expected & (1 << i) != 0).all(|i| {
            let (cmd, ci, sact) = read(i);
            port_state(cmd, ci, sact) == PortState::Idle
        })
}

/// Diagnostic only. Intel VMD device numbers also cover firmware that
/// does not advertise RAID class. Never infer a usable AHCI path here.
pub fn intel_raid(vendor: u16, device: u16, class: u32) -> bool {
    vendor == 0x8086
        && (class >> 8 == 0x0104
            || RST_RAID_IDS.contains(&(vendor, device))
            || matches!(
                device,
                0x201d
                    | 0x28c0
                    | 0x28c1
                    | 0x467f
                    | 0x4c3d
                    | 0xa77f
                    | 0x7d0b
                    | 0xad0b
                    | 0x9a0b
                    | 0xb60b
                    | 0xb06f
                    | 0xb07f
                    | 0xd70b
                    | 0xd73b
            ))
}

/// Intel Rapid Storage RAID-mode device ids: refused by id as well as by
/// class, in case a firmware setting presents one as 01.06. Firmware RAID
/// owns these disks: no driver takes the controller, and the conditional
/// quiesce never stops it (`bind_plan::stop_sequence`).
pub const RST_RAID_IDS: [(u16, u16); 3] = [(0x8086, 0x2822), (0x8086, 0x282a), (0x8086, 0x2826)];

pub const EMULATED_CONTROLLER: (u16, u16, u32) = (0x8086, 0x2922, 0x1100_1af4);
/// The model QEMU's `ide-hd` reports.
pub const EMULATED_MODEL: &[u8] = b"QEMU HARDDISK";

/// Whether the controller is QEMU's emulated one: in this slice, the only
/// controller the backend takes over in either access mode, checked from
/// PCI configuration reads before anything is written, so neither a
/// physical controller nor one passed through to a VM gets bus mastering
/// before AMD-Vi containment (#123). Identity fields can be forged; this
/// stops operator error, not an adversary.
pub fn emulated_controller(vendor: u16, device: u16, subsystem: u32) -> bool {
    (vendor, device, subsystem) == EMULATED_CONTROLLER
}

/// Whether a disk is QEMU's `ide-hd`: required, as well, before a disk is
/// served writable.
pub fn emulated_disk(model: &[u8]) -> bool {
    trim(model) == EMULATED_MODEL
}

/// Whether `ahci-write=` may serve this disk writable. A physical disk only
/// from inside a live containment domain for its controller, and the owner names
/// it by serial (the fungible disk of `docs/hardware/IGNER-CONTAINMENT.md`).
pub fn write_admitted(model: &[u8], contained: bool) -> bool {
    emulated_disk(model) || contained || cfg!(absd_mutant_ahci_write_uncontained)
}

/// Whether a failed contained probe clears the controller's Bus Master
/// Enable (Codex bind-migrate r4, high 4): only when the driver could have
/// set it itself, that is the surface was exposed (an arm needs the live
/// registration) or the bit was clear as found and is set now. A controller
/// refused by the ownership checks (BOHC.BOS, GHC.AE, pending commands)
/// before any write keeps it as found: cleanup is not exempt from the
/// checks that refused the takeover.
pub fn contained_cleanup_clears(as_found: bool, exposed: bool, now: bool) -> bool {
    // Mutant: the error path clears whatever it finds.
    now && (exposed || !as_found || cfg!(absd_mutant_bind_cleanup_clears_refused))
}

/// Keep both sides of COMRESET observable. The only acknowledgement is
/// inside the reset sequence itself. In particular the arm has no W1C step.
pub fn reactivate<T>(
    session: &core::sync::atomic::AtomicU8,
    changed: impl Fn() -> bool,
    acquire: impl FnOnce() -> Option<T>,
) -> Option<T> {
    use core::sync::atomic::Ordering::Relaxed;
    if session.load(Relaxed) != 0 || changed() {
        return None;
    }
    let result = acquire()?;
    if changed() || session.compare_exchange(0, 1, Relaxed, Relaxed).is_err() {
        return None;
    }
    Some(result)
}

#[test]
fn scanned_arm_never_clears_pre_reset_or_late_phyrdy_latches() {
    use core::{cell::Cell, sync::atomic::AtomicU8};
    for (before, after) in [(true, false), (false, true), (false, false)] {
        let session = AtomicU8::new(0);
        let reset = Cell::new(false);
        let changed = || {
            let latched = if reset.get() { after } else { before };
            link_changed(0, if latched { SERR_DIAG_N } else { 0 }, 3)
        };
        let armed = reactivate(&session, changed, || {
            reset.set(true);
            Some(())
        });
        assert_eq!(reset.get(), !before);
        assert_eq!(armed.is_some(), !before && !after);
        if armed.is_some() {
            assert_eq!(
                reactivate(&session, changed, || panic!("second reset")),
                None::<()>
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    /// Codex r4 high 4: a named AHCI target that reports BOHC.BOS is left
    /// as found, Bus Master Enable included; one the driver armed is
    /// cleared.
    #[test]
    fn a_refused_contained_controller_keeps_its_bus_mastering() {
        // BIOS-owned, refused before any write: firmware's bit stays.
        assert!(!contained_cleanup_clears(true, false, true));
        // Armed inside the domain, then failed: cleared.
        assert!(contained_cleanup_clears(true, true, true));
        assert!(contained_cleanup_clears(false, false, true));
        // Nothing set: nothing to clear.
        assert!(!contained_cleanup_clears(true, true, false));
    }

    #[test]
    fn an_armed_session_never_restarts_the_engine() {
        // A timeout with PxCI still set, then the link change: the recovery
        // rule already retires; the session keeps it retired.
        let timeout = recover(Completion::Timeout, Stop::Confirmed, 0);
        assert!(matches!(timeout, Recovery::Retire { .. }));
        assert_eq!(installer_recovery(true, timeout), timeout);
        // Any restart the ordinary rule would allow becomes a retirement
        // with no buffer reuse once a session was armed.
        let restart = Recovery::Restart;
        assert_eq!(
            installer_recovery(true, restart),
            Recovery::Retire {
                buffers_reusable: false
            }
        );
        assert_eq!(installer_recovery(false, restart), Recovery::Restart);
    }

    #[test]
    fn a_link_session_ends_on_any_latched_change() {
        assert!(!link_changed(0, 0, 0x123));
        assert!(!link_changed(IS_TFES, 0, 0x113));
        for (is, serr, ssts) in [
            (IS_PCS, 0, 0x123),
            (IS_PRCS, 0, 0x123),
            (0, SERR_DIAG_N, 0x123),
            (0, SERR_DIAG_X, 0x123),
            (0, 0, 0x120),
            (0, 0, 0x121),
            (0, 0, 0x124),
        ] {
            assert!(link_changed(is, serr, ssts), "{is:x} {serr:x} {ssts:x}");
        }
    }

    #[test]
    fn selection_needs_a_serial_and_one_disk() {
        assert_eq!(select(None, None, true), Ok(None));
        assert_eq!(
            select(Some(b"absd"), None, true),
            Ok(Some(Selection {
                installed: false,
                serial: b"absd",
                writable: false
            }))
        );
        assert_eq!(
            select(None, Some(b"absd"), true),
            Ok(Some(Selection {
                installed: false,
                serial: b"absd",
                writable: true
            }))
        );
        assert_eq!(
            select(Some(b"absd"), Some(b" absd "), true),
            Ok(Some(Selection {
                installed: false,
                serial: b"absd",
                writable: true
            }))
        );
        // The read-only build names the disk but never makes it writable.
        assert_eq!(
            select(None, Some(b"absd"), false),
            Ok(Some(Selection {
                installed: false,
                serial: b"absd",
                writable: false
            }))
        );
        assert_eq!(
            select(Some(b"one"), Some(b"two"), true),
            Err(SelectionError::Conflict)
        );
        assert_eq!(
            select(Some(b""), None, true),
            Err(SelectionError::EmptySerial)
        );
        assert_eq!(
            select(None, Some(b"   "), true),
            Err(SelectionError::EmptySerial)
        );
    }

    #[test]
    fn raw_reads_stay_in_one_page_and_dword_aligned() {
        assert!(raw_read_shape(1, 0x10_0000));
        assert!(raw_read_shape(8, 0x10_0000));
        assert!(raw_read_shape(1, 0x10_0e00));
        assert!(raw_read_shape(4, 0x10_0604));
        assert!(!raw_read_shape(4, 0x10_0804));
        assert!(!raw_read_shape(0, 0x10_0000));
        assert!(!raw_read_shape(9, 0x10_0000));
        assert!(!raw_read_shape(2, 0x10_0e04));
        assert!(!raw_read_shape(8, 0x10_0004));
        assert!(!raw_read_shape(1, 0x10_0002));
        assert!(!raw_read_shape(1, 0x10_0001));
    }

    #[test]
    fn serials_match_exactly_after_padding() {
        assert!(serial_matches(b"absd                ", b"absd"));
        assert!(serial_matches(b"      S3Z9NB0K123456", b"S3Z9NB0K123456"));
        assert!(!serial_matches(b"absd2", b"absd"));
        assert!(!serial_matches(b"absd", b"absd2"));
        assert!(!serial_matches(b"not-absd", b"absd"));
        assert!(!serial_matches(b"ABSD", b"absd"));
        assert!(!serial_matches(b"                    ", b""));
        assert!(!serial_matches(b"", b""));
    }

    fn identify(lba48: bool, sectors: u64, w106: u16, words_per_sector: u32) -> [u16; 256] {
        let mut words = [0u16; 256];
        words[83] = if lba48 { 0x4000 | (1 << 10) } else { 0x4000 };
        for i in 0..4 {
            words[100 + i] = (sectors >> (16 * i)) as u16;
        }
        words[60] = sectors as u16;
        words[61] = (sectors >> 16) as u16;
        words[106] = w106;
        words[117] = words_per_sector as u16;
        words[118] = (words_per_sector >> 16) as u16;
        words
    }

    #[test]
    fn device_admission() {
        assert_eq!(admit_device(&identify(true, 4096, 0, 0)), Ok(4096));
        assert_eq!(
            admit_device(&identify(false, 4096, 0, 0)),
            Err(DeviceRefusal::NoLba48)
        );
        assert_eq!(
            admit_device(&identify(true, 0, 0, 0)),
            Err(DeviceRefusal::NoSectors)
        );
        // Word 106 valid with the long-logical-sector bit: 2048 words.
        assert_eq!(
            admit_device(&identify(true, 4096, 0x5000, 2048)),
            Err(DeviceRefusal::SectorSize(Some(4096)))
        );
        assert_eq!(
            admit_device(&identify(true, 4096, 0x5000, 16)),
            Err(DeviceRefusal::SectorSize(None))
        );
        let mut standby = identify(true, 4096, 0, 0);
        standby[0] = 1 << 2;
        assert_eq!(admit_device(&standby), Err(DeviceRefusal::Incomplete));
    }

    #[test]
    fn command_encoding() {
        let read = Op::Read {
            lba: 0x0000_1234_5678_9abc,
            sectors: 8,
        };
        let fis = register_fis(read);
        assert_eq!(
            fis[..14],
            [
                0x27, 0x80, 0x25, 0, 0xbc, 0x9a, 0x78, 0x40, 0x56, 0x34, 0x12, 0, 8, 0
            ]
        );
        assert!(fis[14..].iter().all(|&b| b == 0));
        assert_eq!(header_dw0(read), 5 | (1 << 16));
        assert_eq!(prdt_dbc(read), Some(4095));

        let write = Op::Write { lba: 7, sectors: 1 };
        assert_eq!(register_fis(write)[2], 0x35);
        assert_eq!(register_fis(write)[7], 0x40);
        assert_eq!(header_dw0(write), 5 | (1 << 6) | (1 << 16));
        assert_eq!(prdt_dbc(write), Some(511));

        assert_eq!(register_fis(Op::Flush)[..4], [0x27, 0x80, 0xea, 0]);
        assert_eq!(register_fis(Op::Flush)[7], 0);
        assert_eq!(header_dw0(Op::Flush), 5);
        assert_eq!(prdt_dbc(Op::Flush), None);

        assert_eq!(register_fis(Op::Identify)[2], 0xec);
        assert_eq!(header_dw0(Op::Identify), 5 | (1 << 16));
    }

    #[test]
    fn transfer_bounds() {
        assert!(Op::Read { lba: 0, sectors: 1 }.valid());
        assert!(Op::Write { lba: 0, sectors: 8 }.valid());
        assert!(!Op::Write { lba: 0, sectors: 9 }.valid());
        assert!(!Op::Read { lba: 0, sectors: 0 }.valid());
        assert!(
            Op::Read {
                lba: LBA48_LIMIT - 8,
                sectors: 8
            }
            .valid()
        );
        assert!(
            !Op::Read {
                lba: LBA48_LIMIT - 7,
                sectors: 8
            }
            .valid()
        );
        assert!(
            !Op::Read {
                lba: u64::MAX,
                sectors: 1
            }
            .valid()
        );
        assert!(Op::Read { lba: 0, sectors: 1 }.reads_only());
        assert!(Op::Identify.reads_only());
        assert!(!Op::Write { lba: 0, sectors: 1 }.reads_only());
        assert!(!Op::Flush.reads_only());
    }

    #[test]
    fn completion_judgement() {
        let read = Op::Read { lba: 0, sectors: 2 };
        assert_eq!(judge(read, true, 0, 0x50, 1024), Completion::Done);
        assert_eq!(
            judge(read, true, 0, 0x50, 512),
            Completion::ShortTransfer {
                moved: 512,
                wanted: 1024
            }
        );
        assert_eq!(judge(read, false, 0, 0x80, 0), Completion::Timeout);
        // TFES wins over a still-set PxCI: the HBA stopped on the error.
        assert_eq!(
            judge(read, false, IS_TFES, 0x0451, 0),
            Completion::TaskFile { tfd: 0x0451 }
        );
        assert_eq!(
            judge(read, true, 0, 0x0451, 1024),
            Completion::TaskFile { tfd: 0x0451 }
        );
        assert_eq!(judge(Op::Flush, true, 0, 0x50, 0), Completion::Done);
        // Device Fault without ERR or TFES is still a failure, above all
        // for a flush, which has no byte count to catch it.
        assert_eq!(
            judge(Op::Flush, true, 0, 0x70, 0),
            Completion::TaskFile { tfd: 0x70 }
        );
        assert_eq!(
            judge(read, true, 0, 0x70, 1024),
            Completion::TaskFile { tfd: 0x70 }
        );
    }

    #[test]
    fn only_the_emulated_target_is_taken() {
        assert!(emulated_controller(0x8086, 0x2922, 0x1100_1af4));
        // igner's FCH SATA, a passed-through Intel part.
        assert!(!emulated_controller(0x1022, 0x7901, 0x1100_1af4));
        assert!(!emulated_controller(0x1022, 0x7901, 0x7901_1022));
        assert!(!emulated_controller(0x8086, 0x2922, 0x2922_8086));
        assert!(emulated_disk(b"QEMU HARDDISK"));
        assert!(emulated_disk(b"QEMU HARDDISK   "));
        assert!(!emulated_disk(b"Samsung SSD 870 EVO"));
        assert!(!emulated_disk(b"QEMU HARDDISK2"));
    }

    #[test]
    fn a_real_disk_is_writable_only_inside_a_live_containment_domain() {
        assert!(write_admitted(b"QEMU HARDDISK", false));
        assert!(write_admitted(b"QEMU HARDDISK", true));
        assert!(write_admitted(b"Samsung SSD 870 EVO", true));
        assert!(!write_admitted(b"Samsung SSD 870 EVO", false));
    }

    #[test]
    fn port_admission() {
        assert_eq!(port_state(0, 0, 0), PortState::Idle);
        assert_eq!(port_state(CMD_FRE | CMD_FR, 0, 0), PortState::Running);
        assert_eq!(port_state(CMD_FR, 0, 0), PortState::Running);
        // SeaBIOS leaves an idle port like this (cmd=0000c017).
        assert_eq!(port_state(0xc017, 0, 0), PortState::Running);
        assert_eq!(port_state(CMD_CR, 0, 0), PortState::Running);
        assert_eq!(port_state(CMD_ST | CMD_FRE, 1, 0), PortState::Pending);
        assert_eq!(port_state(0, 1 << 5, 0), PortState::Pending);
        assert_eq!(port_state(CMD_ST, 0, 1), PortState::Pending);
    }

    #[test]
    fn recovery_never_reuses_after_a_failed_stop() {
        let error = Completion::TaskFile { tfd: 0x0451 };
        assert_eq!(recover(error, Stop::Confirmed, 0x51), Recovery::Restart);
        assert_eq!(
            recover(error, Stop::Confirmed, 0x51 | TFD_BSY),
            Recovery::Retire {
                buffers_reusable: true
            }
        );
        assert_eq!(
            recover(error, Stop::Confirmed, 0x58),
            Recovery::Retire {
                buffers_reusable: true
            }
        );
        assert_eq!(
            recover(Completion::Timeout, Stop::Confirmed, 0x50),
            Recovery::Retire {
                buffers_reusable: true
            }
        );
        let fault = Completion::TaskFile { tfd: 0x71 };
        assert_eq!(
            recover(fault, Stop::Confirmed, 0x50),
            Recovery::Retire {
                buffers_reusable: true
            }
        );
        assert_eq!(
            recover(error, Stop::Confirmed, 0x51 | TFD_DF),
            Recovery::Retire {
                buffers_reusable: true
            }
        );
        let short = Completion::ShortTransfer {
            moved: 0,
            wanted: 512,
        };
        assert_eq!(recover(short, Stop::Confirmed, 0x50), Recovery::Restart);
        for completion in [error, short, Completion::Timeout, Completion::Done] {
            assert_eq!(
                recover(completion, Stop::Failed, 0x50),
                Recovery::Retire {
                    buffers_reusable: false
                }
            );
        }
    }

    /// Codex review r1 #2: under enforcement a failed command's recovery
    /// writes no engine register before the stop authority's token, and a
    /// released port's pages are not reused for another port (C19 below).
    /// Does not compile at 8f187308.
    #[test]
    fn under_enforcement_no_engine_stop_precedes_the_token_and_no_page_is_reused() {
        assert_eq!(recovery_plan(true), RecoveryPlan::RetireUnderToken);
        assert_eq!(recovery_plan(false), RecoveryPlan::StopThenJudge);
    }

    /// C19 (the coordinator's ruling on 893c7a0c): under enforcement the
    /// selected disk on port 2 of 2 is found, each port runs on its own set,
    /// and no set is given twice. Fails at 9e9a81f3, where the first port
    /// decided and the probe ended (`probe_next_port`).
    #[test]
    fn the_selected_disk_on_the_second_port_is_found_on_its_own_pages() {
        let mut sets = PortSets::enforced(2, PORT_SETS);
        assert_eq!(sets.granted(), 2);
        let mut tried = Vec::new();
        let walk = walk([0u8, 1], &mut sets, |port, set| {
            tried.push((port, set));
            if port == 1 {
                PortTry::Kept
            } else {
                PortTry::Released
            }
        });
        assert_eq!(
            walk,
            Walk::Kept {
                port: 1,
                set: PortSet::Own(1)
            }
        );
        assert_eq!(tried, [(0, PortSet::Own(0)), (1, PortSet::Own(1))]);
    }

    /// Past the grant's capacity a port is not tried, and nothing is
    /// reused. A session whose grant holds one set gives only the first port one.
    #[test]
    fn a_port_with_no_set_left_is_refused_not_given_another_ports_pages() {
        assert_eq!(PORT_SETS, 8);
        let mut sets = PortSets::enforced(PORT_SETS + 1, PORT_SETS);
        assert_eq!(sets.granted(), PORT_SETS);
        let mut given = Vec::new();
        let ports: Vec<u8> = (0..=PORT_SETS as u8).collect();
        let end = walk(ports, &mut sets, |_, set| {
            given.push(set);
            PortTry::Released
        });
        assert_eq!(
            end,
            Walk::Exhausted {
                port: PORT_SETS as u8
            }
        );
        let own: Vec<PortSet> = (0..PORT_SETS).map(PortSet::Own).collect();
        assert_eq!(given, own);
        let mut one = PortSets::enforced(3, 1);
        assert_eq!(
            walk([0u8, 2], &mut one, |_, _| PortTry::Released),
            Walk::Exhausted { port: 2 }
        );
        assert_eq!(PortSets::enforced(0, PORT_SETS).granted(), 1);
        assert_eq!(candidate_release(PortSet::Own(3)).map(|r| r.set()), Some(3));
        assert_eq!(candidate_release(PortSet::Unenforced(0)), None);
        assert_eq!(candidate_release(PortSet::Exhausted), None);
    }

    #[test]
    fn device_reported_retirement_latches_ahci_buffers() {
        use crate::stop_authority::{self, Custody, Outcome, Path, Settled};
        use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

        let retired = AtomicBool::new(false);
        let enforced = Custody::Enforced(Settled {
            exposed: true,
            unit_usable: true,
            dte_blocked: true,
        });
        let stopped = stop_authority::authorize(Path::AhciRetire, 0, enforced)
            .unwrap()
            .finish(true, true, enforced)
            .0;
        retain_unsettled(&retired, stopped);
        assert!(!retired.load(Relaxed));

        let unenforced = Custody::Unenforced;
        let reported = stop_authority::authorize(Path::AhciRetire, 0, unenforced)
            .unwrap()
            .finish(true, true, unenforced)
            .0;
        assert_eq!(reported, Outcome::StoppedDeviceReported);
        retain_unsettled(&retired, reported);
        assert!(retired.load(Relaxed));
    }

    #[test]
    fn an_unsettled_probe_never_passes_its_set_to_the_next_candidate() {
        use core::sync::atomic::AtomicUsize;

        let reserved = AtomicUsize::new(0);
        let mut sets = PortSets::Unenforced(&reserved);
        let mut tried = Vec::new();
        let result = walk([0, 1], &mut sets, |port, set| {
            tried.push(set);
            if port == 0 {
                // The IDENTIFY did not finish, but the device reported its
                // engines stopped. The walk may advance on fresh pages.
                PortTry::Released
            } else {
                PortTry::Kept
            }
        });
        assert_eq!(tried, [PortSet::Unenforced(0), PortSet::Unenforced(1)]);
        assert_eq!(
            result,
            Walk::Kept {
                port: 1,
                set: PortSet::Unenforced(1),
            }
        );
    }

    #[test]
    fn unenforced_probe_budget_exhausts_across_controller_walks() {
        use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        let reserved = AtomicUsize::new(0);
        let ports = 0..UNENFORCED_PORT_SETS as u8;
        let first = walk(
            ports.clone(),
            &mut PortSets::Unenforced(&reserved),
            |port, set| {
                assert_eq!(set, PortSet::Unenforced(port.into()));
                PortTry::Released
            },
        );
        assert_eq!(first, Walk::NoneKept);
        assert_eq!(
            walk([0], &mut PortSets::Unenforced(&reserved), |_, _| {
                panic!("exhausted walk must not touch a candidate");
            }),
            Walk::Exhausted { port: 0 }
        );
        assert_eq!(reserved.load(Relaxed), UNENFORCED_PORT_SETS);
    }

    /// Codex review r2 (b), C20: under enforcement `acquire` writes no
    /// stop; a port whose engine bits are set after the arm is refused,
    /// and one with every bit clear is taken without a PxCMD stop write.
    /// Does not compile at 88062b62 (`acquire` always stopped first).
    #[test]
    fn records_say_what_the_readback_and_the_stop_showed() {
        assert_eq!(fence_record(true), ": bus mastering on");
        assert_eq!(fence_record(false), ": bus mastering off");
        assert!(release_recorded(true));
        assert!(!release_recorded(false));
    }

    /// Codex review r3, (e) wording: a confirmed stop whose custody
    /// re-check failed is not recorded as leaving the bases on the set.
    /// Does not compile at 3a7a253c (no `not_released_words`).
    #[test]
    fn a_stop_refused_only_by_custody_says_the_bases_were_restored() {
        assert_eq!(
            not_released_words(true),
            "stop=confirmed custody=not-held bases=restored"
        );
        assert_eq!(
            not_released_words(false),
            "stop=unconfirmed bases=on-own-set"
        );
    }

    #[test]
    fn under_enforcement_acquire_writes_no_bare_stop() {
        for bit in [CMD_ST, CMD_FRE, CMD_FR, CMD_CR] {
            assert_eq!(acquire_plan(true, bit), AcquirePlan::Refuse);
            assert_eq!(acquire_plan(false, bit), AcquirePlan::StopThenTake);
        }
        assert_eq!(acquire_plan(true, 0), AcquirePlan::Take);
        assert_eq!(acquire_plan(true, 1 << 2), AcquirePlan::Take);
        assert_eq!(acquire_plan(false, 0), AcquirePlan::StopThenTake);
    }
}

#[cfg(test)]
mod inventory_tests {
    use super::*;

    #[test]
    fn inventory_pending_signature_allows_receive_but_never_identify() {
        assert!(probe_link(0x113, false, u32::MAX, true));
        assert!(!probe_link(0x113, false, u32::MAX, false));
        assert!(!probe_link(0x113, true, u32::MAX, true));
        assert!(!probe_link(0, false, u32::MAX, true));
        assert!(probe_link(0x113, false, 0xeb140101, true));
        assert!(!probe_link(0x113, false, 0xeb140101, false));
        assert!(probe_link(0x123, false, 0x101, false));
    }

    #[test]
    fn unusable_initial_fis_releases_only_its_port() {
        for sig in [u32::MAX, 0x96690101, 0xc33c0101, 0xeb140101, 0] {
            assert_eq!(initial_fis(0x113, false, sig), InitialFis::Release);
        }
        assert_eq!(initial_fis(0x113, false, 0x101), InitialFis::Identify);
        assert_eq!(initial_fis(0, false, 0x101), InitialFis::Release);
        assert_eq!(initial_fis(0x113, true, 0x101), InitialFis::Release);
    }

    #[test]
    fn inventory_stop_checks_every_implemented_port() {
        for (cmd, ci, sact) in [
            (CMD_CR, 0, 0),
            (CMD_FR, 0, 0),
            (CMD_FRE, 0, 0),
            (CMD_ST, 0, 0),
            (0, 1, 0),
            (0, 0, 1),
            (u32::MAX, 0, 0),
        ] {
            assert!(!inventory_idle(5, 5, |i| if i == 2 {
                (cmd, ci, sact)
            } else {
                (0, 0, 0)
            }));
        }
        assert!(!inventory_idle(5, 1, |_| (0, 0, 0)));
        assert!(!inventory_idle(0, 0, |_| (0, 0, 0)));
        assert!(inventory_idle(5, 5, |i| {
            assert!(i == 0 || i == 2);
            (0, 0, 0)
        }));
    }

    #[test]
    fn report_intel_raid_and_vmd_without_calling_ahci_raid() {
        assert!(intel_raid(0x8086, 0x1234, 0x010400));
        assert!(intel_raid(0x8086, 0x9a0b, 0x088000));
        assert!(intel_raid(0x8086, 0x2822, 0x010601));
        assert!(!intel_raid(0x8086, 0x2922, 0x010601));
        assert!(!intel_raid(0x1022, 0x9a0b, 0x010400));
    }
}
