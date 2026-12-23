//! One NVMe namespace as the block device: polled, one command at a time.
//!
//! The controller is found by PCI class (mass storage, NVM, NVMe), reset,
//! and enabled with one admin queue pair and one I/O queue pair in static,
//! page-aligned kernel memory (identity-mapped, so each static's address is
//! its bus address). Every transfer is one to eight 512-byte logical blocks
//! through a single PRP entry into a static bounce page (one page, so PRP1
//! alone describes it). Completion is polled on the
//! completion queue's phase tag; interrupts stay masked. A command that
//! does not complete within its bound is a timeout, never a hang.
//!
//! Contract with the block layer (src/block.rs): a write returns only after
//! its completion entry reports success, which QEMU posts after the host
//! `pwrite` returned; `flush` issues an NVMe FLUSH for the namespace and
//! returns only after it completes (QEMU: host `fdatasync`), so every write
//! completed before it is stable. Only 512-byte LBA formats without
//! metadata are accepted; anything else is refused by name.
//!
//! Raw selection requires `nvme-write=SERIAL`. Portable inventory keeps
//! every queue read-only until the chosen namespace is re-identified.
//! Its installed binding gates the extra reset for local recovery.
//!
//! Contained (lane nvme-contain-20261203): in an AMD-Vi `dma-contain` boot
//! the operator names the function (`contain::named`), and the probe runs
//! `absd_kernel::nvme_contain`'s order: the controller disabled, then the
//! operator's take, the set prepared, the grant (`absd_kernel::nvme_grant`:
//! exactly this set, each page with its direction) exposed and admitted,
//! and only then bus mastering and CC.EN. A refusal at any of these ends
//! the probe; nothing falls back to an uncontained arm.

use core::fmt::Write;
use core::sync::atomic::{Ordering, fence};

use absd_kernel::amdvi::scope::Driver;
use absd_kernel::dma_policy;
use absd_kernel::native_installer::storage::Cause;
use absd_kernel::nvme_contain::{self, Sequence, Step};
use absd_kernel::nvme_ready;
use absd_kernel::pci_interrupt::{
    self, ConfigSpace, ConfigSpaceWrite, NvmePolledError, NvmePolledMask,
};
use absd_kernel::stop_authority::{self as authority, Basis, Path};
use absd_kernel::syscall::BLOCK_SECTOR_BYTES;

use crate::{mmio, pci};

const CLASS_MASS_STORAGE: u8 = 0x01;
const SUBCLASS_NVM: u8 = 0x08;
const INTERFACE_NVME: u8 = 0x02;

const REG_CAP: u64 = 0x00;
const REG_VS: u64 = 0x08;
const REG_INTMS: u64 = 0x0c;
const REG_CC: u64 = 0x14;
const REG_CSTS: u64 = 0x1c;
const REG_AQA: u64 = 0x24;
const REG_ASQ: u64 = 0x28;
const REG_ACQ: u64 = 0x30;
const REG_CRTO: u64 = 0x68;
const DOORBELLS: u64 = 0x1000;

const CC_ENABLE: u32 = 1;
/// I/O completion entries are 16 bytes (2^4), submission entries 64 (2^6).
const CC_QUEUE_ENTRY_SIZES: u32 = (4 << 20) | (6 << 16);
const CSTS_READY: u32 = 1;
const CSTS_FATAL: u32 = 1 << 1;

const ADMIN_CREATE_SQ: u8 = 0x01;
const ADMIN_CREATE_CQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;
const IO_FLUSH: u8 = 0x00;
const IO_WRITE: u8 = 0x01;
const IO_READ: u8 = 0x02;

const IDENTIFY_NAMESPACE: u32 = 0;
const IDENTIFY_CONTROLLER: u32 = 1;
const IDENTIFY_ACTIVE_NAMESPACES: u32 = 2;

const QUEUE_ENTRIES: u16 = 16;
const IO_QUEUE: u16 = 1;
const PAGE: usize = 4096;
/// Polls of the phase tag before each wait for the next timer tick.
const SPIN_LIMIT: u32 = 50_000;
/// Timer ticks (~1 ms) an admin or I/O command may take.
const COMMAND_TICKS: u64 = 5_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Another driver owns the function.
    Claim(pci::ClaimError),
    InterruptCapabilities(pci_interrupt::Error),
    InterruptMode(pci_interrupt::NvmePolledRefusal),
    Bar(pci::BarError),
    Map {
        error: mmio::MapError,
        bar: u64,
    },
    /// The DMA seam refused bus mastering.
    Dma(crate::dma::Refused),
    /// The binding planner binds no NVMe function in this boot
    /// (`bind::choose` printed why); nothing was claimed or touched.
    Binding,
    /// No ABSD domain contains the function now (#116 `read_raw`).
    NotContained,
    /// CAP.CSS lacks the NVM command set.
    NoNvmCommandSet,
    /// The controller cannot use 4 KiB memory pages.
    PageSize,
    NoNamespace,
    /// Only 512-byte LBAs without metadata are supported.
    LbaFormat {
        lba_bytes: u64,
        metadata_bytes: u16,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NvmeError {
    Absent,
    Refused(Refusal),
    /// CSTS.RDY never reached the expected value, or a command never
    /// completed, within its bound.
    Timeout(&'static str),
    /// CSTS.CFS was set, or an earlier timeout left the queues unusable.
    Fatal,
    /// The CQ entry did not answer the outstanding command.
    OutcomeUnknown(&'static str),
    /// A matching completion with nonzero status (`SCT << 8 | SC`).
    Command {
        opcode: u8,
        status: u16,
    },
    /// A mutating command was refused before its doorbell: the device was
    /// never asked to do it, and the queues are no longer used.
    NotSubmitted,
    /// No `nvme-write=` option named this controller.
    ReadOnly,
    OutOfRange,
}

#[repr(C, align(4096))]
struct Page([u8; PAGE]);

/// The driver's whole DMA surface, per buffer set: admin SQ, admin CQ, I/O
/// SQ, I/O CQ, the identify page and the PRP bounce page. The AMD-Vi
/// restart path reserves a second set so it never reuses a revoked set.
/// Direct discovery instead assigns a distinct set to each inventoried
/// controller, including parked controllers.
pub const DMA_PAGES: usize = 6;
pub const DMA_SETS: usize = 2;
const _: () = assert!(DMA_PAGES == absd_kernel::nvme_grant::PAGES);
const _: () = assert!(
    ADMIN_SQ == absd_kernel::nvme_grant::ADMIN_SQ
        && ADMIN_CQ == absd_kernel::nvme_grant::ADMIN_CQ
        && IO_SQ == absd_kernel::nvme_grant::IO_SQ
        && IO_CQ == absd_kernel::nvme_grant::IO_CQ
        && IDENTIFY == absd_kernel::nvme_grant::IDENTIFY
        && BOUNCE == absd_kernel::nvme_grant::BOUNCE
);
const ADMIN_SQ: usize = 0;
const ADMIN_CQ: usize = 1;
const IO_SQ: usize = 2;
const IO_CQ: usize = 3;
const IDENTIFY: usize = 4;
const BOUNCE: usize = 5;

// The inventory never reuses a peer's queues, even after a confirmed stop.
const INVENTORY_SETS: usize = crate::storage_scan::CONTROLLERS;
const _: () = assert!(INVENTORY_SETS == absd_kernel::amdvi::FAMILY_BANKS);
static mut DMA: [[Page; DMA_PAGES]; INVENTORY_SETS] =
    [const { [const { Page([0; PAGE]) }; DMA_PAGES] }; INVENTORY_SETS];

fn page(set: usize, index: usize) -> *mut Page {
    unsafe { core::ptr::addr_of_mut!(DMA[set][index]) }
}

fn address(page: *mut Page) -> u64 {
    page as u64
}

/// The physical (= bus) addresses of buffer set `set`, in the order above:
/// the driver's declared grant (#116).
pub fn dma_pages(set: usize) -> [u64; DMA_PAGES] {
    core::array::from_fn(|index| address(page(set, index)))
}

#[derive(Clone, Copy, Debug)]
struct Queue {
    id: u16,
    submission: u64,
    completion: u64,
    entries: u16,
    tail: u16,
    head: u16,
    phase: u32,
}

impl Queue {
    const fn new(id: u16, submission: u64, completion: u64, entries: u16) -> Self {
        Self {
            id,
            submission,
            completion,
            entries,
            tail: 0,
            head: 0,
            phase: 1,
        }
    }
}

/// What the controller and namespace said about themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub pci: pci::Function,
    pub vendor: u16,
    pub device: u16,
    pub version: u32,
    pub serial: [u8; 20],
    pub model: [u8; 40],
    pub volatile_write_cache: bool,
    pub namespace: u32,
    pub sectors: u64,
    pub writable: bool,
    pub reset_checked: bool,
}

impl Identity {
    /// The serial number without its trailing space padding.
    pub fn serial(&self) -> &[u8] {
        trim(&self.serial)
    }

    pub fn model(&self) -> &[u8] {
        trim(&self.model)
    }
}

fn trim(field: &[u8]) -> &[u8] {
    let end = field
        .iter()
        .rposition(|&byte| byte != b' ' && byte != 0)
        .map_or(0, |last| last + 1);
    &field[..end]
}

#[derive(Clone, Copy, Debug)]
struct Controller {
    registers: u64,
    stride: u64,
    admin: Queue,
    io: Queue,
    next_command: u16,
    identity: Identity,
    /// Set by a timeout or a completion for the wrong command: the queue
    /// positions are no longer known, so every later command fails at once.
    failed: bool,
    local: bool,
    // Stays with the queue, even while another controller is inspected.
    inspected: Option<nvme_ready::Media>,
    bar: u64,
    ready_limit: u64,
    /// The buffer set this controller instance uses.
    set: usize,
}

static mut CONTROLLER: Option<Controller> = None;
/// R1 of a contained controller's revocation (or the operator's terminal
/// transition): nothing is submitted and no register is touched through
/// the driver again; only [`contain_stop`] (R4) reaches the controller.
static QUARANTINED: [core::sync::atomic::AtomicBool; INVENTORY_SETS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; INVENTORY_SETS];
/// The probe brought this controller up inside an operator domain.
static CONTAINED: [core::sync::atomic::AtomicBool; INVENTORY_SETS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; INVENTORY_SETS];
/// Commands completed successfully, and FLUSH commands among them.
static mut COMPLETED: u64 = 0;
static mut FLUSHES: u64 = 0;

fn controller() -> Option<&'static mut Controller> {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe { (*core::ptr::addr_of_mut!(CONTROLLER)).as_mut() }
        .filter(|c| !QUARANTINED[c.set].load(Ordering::Acquire))
}

/// `(completed commands, completed FLUSH commands)` since boot.
pub fn completed() -> (u64, u64) {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!(COMPLETED)),
            core::ptr::read_volatile(core::ptr::addr_of!(FLUSHES)),
        )
    }
}

/// Command and ready bounds run on the installer's millisecond clock when
/// this boot calibrated one (see `tick_wait::storage_clock`).
fn ticks() -> u64 {
    absd_kernel::tick_wait::storage_clock(
        crate::xhci::milliseconds(),
        crate::timer_ticks.load(core::sync::atomic::Ordering::Relaxed),
    )
}

/// The controller's registers as the stop sequences read them.
struct StopRegs<'a>(&'a Controller);

impl absd_kernel::device_stop::Regs for StopRegs<'_> {
    fn read32(&mut self, offset: u32) -> u32 {
        self.0.read32(u64::from(offset))
    }
    fn write32(&mut self, offset: u32, value: u32) {
        self.0.write32(u64::from(offset), value)
    }
    fn delay_ms(&mut self, milliseconds: u32) -> bool {
        crate::i219_device::delay_ms(milliseconds)
    }
}

impl Controller {
    fn read32(&self, offset: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.registers + offset) as *const u32) }
    }

    /// Every register store, doorbells included, through the device gate
    /// (`device_mmio`, Codex review r3).
    fn write32(&self, offset: u64, value: u32) {
        crate::device_mmio::write32(self.identity.pci, self.registers + offset, value);
    }

    fn read64(&self, offset: u64) -> u64 {
        u64::from(self.read32(offset)) | (u64::from(self.read32(offset + 4)) << 32)
    }

    fn write64(&self, offset: u64, value: u64) {
        self.write32(offset, value as u32);
        self.write32(offset + 4, (value >> 32) as u32);
    }

    fn wait_ready(&self, ready: bool, limit: u64) -> Result<(), NvmeError> {
        crate::smp_startup::first_poll(crate::kernel_lock::WaitSite::Nvme);
        let start = ticks();
        let mut reported = 0;
        loop {
            let status = self.read32(REG_CSTS);
            if status & CSTS_FATAL != 0 && ready {
                return Err(NvmeError::Fatal);
            }
            if (status & CSTS_READY != 0) == ready {
                return Ok(());
            }
            let elapsed = ticks().wrapping_sub(start);
            if elapsed > limit {
                return Err(NvmeError::Timeout(if ready { "enable" } else { "disable" }));
            }
            if limit > 127_500 && elapsed.saturating_sub(reported) >= 30_000 {
                let _ = core::fmt::write(
                    &mut crate::serial::Serial,
                    format_args!(
                        "NVME READY WAIT target={} elapsed_ticks={elapsed} limit_ticks={limit} csts={status:08x}\n",
                        u8::from(ready)
                    ),
                );
                reported = elapsed;
            }
            if !crate::block::poll_for_tick(crate::kernel_lock::WaitSite::Nvme) {
                return Err(NvmeError::Timeout("clock stalled"));
            }
        }
    }

    /// Do not change EN while an inherited enable is still in progress.
    /// Disabled-but-still-ready is also a transition: wait before page reuse.
    ///
    /// Codex bind-migrate r4, high 5: an enabled controller firmware left
    /// is shut down normally first (CC.SHN, CSTS.SHST complete), so a
    /// firmware write still in a volatile cache is flushed, then disabled:
    /// the one sequence the unbound stop runs (`device_stop::nvme`). A
    /// controller in fatal state, or whose shutdown does not complete, is
    /// refused and not reset.
    ///
    /// Bus Master Enable is cleared only after the shutdown and disable
    /// (`device_stop::nvme_handoff`, Codex r5 high 4); a refusal leaves it
    /// as firmware left it.
    fn disable_before_probe(
        &self,
        limits: nvme_ready::Timeouts,
        function: pci::Function,
    ) -> Result<(), NvmeError> {
        // A takeover, not a stop: the controller was never given DMA by
        // this boot. Bus Master Enable is cleared only through the
        // takeover's permission, once the shutdown and disable confirmed
        // the controller idle (`nvme_handoff` calls this only then).
        let takeover = crate::contain::takeover(
            authority::TakeoverPath::NvmeHandoff,
            function,
            Some(absd_kernel::dma_contain::Name::Nvme),
            // NVMe has no firmware-ownership signal (src/device_stop.rs).
            true,
        )
        .ok_or(NvmeError::Refused(Refusal::NotContained))?;
        absd_kernel::device_stop::nvme_handoff(&mut StopRegs(self), || {
            if let Some(quiet) = takeover.quiet(true) {
                pci::clear_bus_master(function, quiet);
            }
        })
        .map_err(|failure| match failure {
            absd_kernel::device_stop::Failure::FirmwareOwned(why)
            | absd_kernel::device_stop::Failure::Unconfirmed(why) => NvmeError::Timeout(why),
        })?;
        self.wait_ready(false, limits.with_media)
    }

    /// Any end of this controller after its probe began (a failed bring-up,
    /// a failed first read, the oracle's revocation, the operator's end),
    /// through the one stop authority (lane
    /// generic-contain-consolidate-20261204). The caller has closed
    /// submission (R1). [`crate::contain::stop`] runs R2 and R3 now in a
    /// contain boot (registration dropped, DTE or context entry blocked and
    /// the invalidation waited for) and gives a token only when that
    /// completed on a usable unit; `nvme_contain::undo`'s order, for every
    /// driver. Returns whether the stop was confirmed.
    fn abandon(&self, path: Path, ready_limit: u64) -> bool {
        self.stop_with(crate::contain::stop(path, self.identity.pci), ready_limit)
    }

    /// R4 with what the stop authority decided. With a token: CC.EN cleared
    /// only after RDY=1 was observed (EN=1/RDY=0 may be an enable in
    /// progress, and clearing EN then has undefined results), RDY=0 waited
    /// within the controller's bound, and Bus Master Enable cleared through
    /// the token once that was confirmed (`contain::run`). Refused: no
    /// register access at all. Under enforcement the end is recorded and
    /// the set's pages are kept unless it is outcome (i): BME-off is not
    /// cancellation of pending DMA.
    fn stop_with(
        &self,
        decided: Result<authority::Stop, authority::Outcome>,
        ready_limit: u64,
    ) -> bool {
        let pci = self.identity.pci;
        let enforced = !matches!(&decided, Ok(token) if token.basis() == Basis::Unenforced);
        let mut status = 0;
        let (outcome, reclaim) = match decided {
            Ok(token) => crate::contain::run(token.for_set(self.set_id()), pci, || {
                status = self.read32(REG_CSTS);
                status & CSTS_READY != 0 && {
                    self.write32(REG_CC, 0);
                    self.wait_ready(false, ready_limit).is_ok()
                }
            }),
            Err(outcome) => (outcome, None),
        };
        let stopped = outcome.device_stopped();
        crate::serial::write("NVME PROBE CLEANUP csts=");
        crate::serial::hex_digits(u64::from(status), 8);
        crate::serial::write(if status & CSTS_READY != 0 {
            " reset=requested stop="
        } else {
            " reset=skipped stop="
        });
        crate::serial::write(match outcome {
            authority::Outcome::Stopped => "confirmed",
            authority::Outcome::StoppedDeviceReported => "device-reported",
            _ => "unconfirmed",
        });
        if outcome == authority::Outcome::Lost {
            crate::serial::write(" r4=skipped");
        }
        crate::serial::write(" ");
        crate::serial::write(authority::bme_readback_word(pci::bus_master(pci)));
        crate::serial::write("\n");
        if enforced {
            finish(Some((pci, self.set)), outcome, reclaim);
        }
        stopped
    }

    fn set_id(&self) -> u64 {
        set_id(self.set)
    }

    fn command_outcome_unknown(&mut self, reason: &'static str, error: NvmeError) -> NvmeError {
        self.failed = true;
        let _ = writeln!(
            crate::serial::Serial,
            "NVME COMMAND outcome-unknown reason={reason}"
        );
        retire_contained(self);
        error
    }

    /// Submits one command on `io` (or the admin queue) and polls for its
    /// completion. Returns completion dword 0.
    fn execute(&mut self, io: bool, mut command: [u32; 16]) -> Result<u32, NvmeError> {
        if self.failed || QUARANTINED[self.set].load(Ordering::Acquire) {
            return Err(NvmeError::Fatal);
        }
        self.check_session()?;
        // The read-only build submits nothing but these, on either queue:
        // no write, flush, format, or any other command can reach a device.
        if !crate::block::WRITES_BUILT
            && !matches!(
                (io, command[0] as u8),
                (false, ADMIN_IDENTIFY | ADMIN_CREATE_CQ | ADMIN_CREATE_SQ) | (true, IO_READ)
            )
        {
            return Err(NvmeError::ReadOnly);
        }
        let identifier = self.next_command;
        self.next_command = self.next_command.wrapping_add(1);
        let opcode = command[0] as u8;
        command[0] = u32::from(opcode) | (u32::from(identifier) << 16);
        let stride = self.stride;
        let registers = self.registers;
        let pci = self.identity.pci;
        let queue = if io { &mut self.io } else { &mut self.admin };
        let slot = (queue.submission + u64::from(queue.tail) * 64) as *mut u32;
        for (index, word) in command.iter().enumerate() {
            unsafe { core::ptr::write_volatile(slot.add(index), *word) };
        }
        queue.tail = (queue.tail + 1) % queue.entries;
        // The entry must be in memory before the controller sees the tail.
        fence(Ordering::SeqCst);
        let doorbell = registers + DOORBELLS + u64::from(2 * queue.id) * stride;
        if io && opcode != IO_READ && crate::storage_scan::requested() {
            let submitted = crate::dma::with_contain_submission(|| {
                !QUARANTINED[self.set].load(Ordering::Acquire)
                    && crate::ahci_block::InstallerPath::for_disk(pci, true)
                        .is_some_and(|path| path.live())
                    && crate::device_mmio::write32(pci, doorbell, u32::from(queue.tail))
            });
            if !submitted {
                self.failed = true;
                return Err(NvmeError::NotSubmitted);
            }
        } else {
            crate::device_mmio::write32(pci, doorbell, u32::from(queue.tail));
        }
        crate::smp_fixture::device_first_poll(crate::kernel_lock::WaitSite::Nvme);

        let entry = (queue.completion + u64::from(queue.head) * 16) as *const u32;
        let start = ticks();
        let mut spins = 0u32;
        let status_word = loop {
            let word = unsafe { core::ptr::read_volatile(entry.add(3)) };
            if (word >> 16) & 1 == queue.phase {
                break word;
            }
            if spins < SPIN_LIMIT {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            if ticks().wrapping_sub(start) > COMMAND_TICKS {
                return Err(self.command_outcome_unknown("timeout", NvmeError::Timeout("command")));
            }
            if !crate::block::poll_for_tick(crate::kernel_lock::WaitSite::Nvme) {
                return Err(self.command_outcome_unknown(
                    "clock-stalled",
                    NvmeError::Timeout("clock stalled"),
                ));
            }
            // Quarantined while waiting (R1): no doorbell write follows.
            if QUARANTINED[self.set].load(Ordering::Acquire) {
                self.failed = true;
                crate::serial::write("NVME COMMAND outcome-unknown reason=quarantined\n");
                return Err(NvmeError::Fatal);
            }
        };
        fence(Ordering::SeqCst);
        if QUARANTINED[self.set].load(Ordering::Acquire) {
            self.failed = true;
            crate::serial::write("NVME COMMAND outcome-unknown reason=quarantined\n");
            return Err(NvmeError::Fatal);
        }
        let Some(status) = nvme_contain::completion_status(identifier, status_word) else {
            return Err(self.command_outcome_unknown(
                "command-id-mismatch",
                NvmeError::OutcomeUnknown("command-id-mismatch"),
            ));
        };
        let result = unsafe { core::ptr::read_volatile(entry) };
        queue.head = (queue.head + 1) % queue.entries;
        if queue.head == 0 {
            queue.phase ^= 1;
        }
        let doorbell = registers + DOORBELLS + u64::from(2 * queue.id + 1) * stride;
        crate::device_mmio::write32(pci, doorbell, u32::from(queue.head));
        self.check_session()?;
        if status != 0 {
            return Err(NvmeError::Command { opcode, status });
        }
        unsafe {
            *core::ptr::addr_of_mut!(COMPLETED) += 1;
            if io && opcode == IO_FLUSH {
                *core::ptr::addr_of_mut!(FLUSHES) += 1;
            }
        }
        Ok(result)
    }

    fn domain_live(&self) -> bool {
        let f = self.identity.pci;
        crate::contain::flash()[self.set] == Some(f)
            && crate::contain::enforced(f)
            && crate::contain::flash_exposed(f)
            && crate::contain::installer_holds()
    }

    fn path_live(&self) -> bool {
        let id = &self.identity;
        let f = id.pci;
        !self.failed
            && !QUARANTINED[self.set].load(Ordering::Acquire)
            && !crate::contain::remapper_identity_lost()
            && (if crate::storage_scan::requested() {
                crate::ahci_block::InstallerPath::for_disk(f, true).is_some_and(|p| p.live())
                    && (crate::storage_scan::direct() || self.domain_live())
            } else if crate::contain::enforced(f) {
                self.domain_live()
            } else {
                !crate::dma::enforced() && crate::bind::installed_uncontained(f)
            })
            && pci::ids(f) == (id.vendor, id.device)
            && pci::read32(f, 8) >> 8 == 0x010802
            && pci::memory_bar0(f).ok() == Some(self.bar)
            && pci::memory_enabled(f)
            && pci::bus_master(f)
    }

    // Use the same sticky failure as timeouts. A later good sample cannot
    // revive the session after any observed loss.
    fn check_session(&mut self) -> Result<(), NvmeError> {
        if self.local
            && !(self.path_live() && nvme_ready::online(self.read32(REG_CC), self.read32(REG_CSTS)))
        {
            return Err(self.command_outcome_unknown("session-lost", NvmeError::Fatal));
        }
        Ok(())
    }

    fn report_sharing(reason: &str) {
        crate::serial::write("NVME FENCE unavailable: ");
        crate::serial::write(reason);
        crate::serial::write(". Cannot resume writes after an unclean shutdown.\n");
    }

    fn confirm_local(
        &mut self,
        limits: nvme_ready::Timeouts,
        clock: u64,
        prepare: impl FnOnce(&Controller),
        first: nvme_ready::Media,
    ) -> Result<bool, NvmeError> {
        if let Some(reason) = first.sharing {
            Self::report_sharing(reason);
            return Ok(false);
        }
        // Probe owns the unpublished controller. All Identify completions
        // have been consumed synchronously. No I/O queue exists yet.
        let quiet = self.admin.head == self.admin.tail && self.io.head == self.io.tail;
        let mut start = None;
        let mut rebuild = Some(prepare);
        let mut stalled = false;
        let reset = nvme_ready::reset(quiet, limits, clock, |action| {
            if (stalled && action.is_none()) || !self.path_live() {
                return None;
            }
            if let Some(enable) = action {
                if enable {
                    self.admin = Queue::new(
                        0,
                        self.admin.submission,
                        self.admin.completion,
                        self.admin.entries,
                    );
                    rebuild.take()?(self);
                }
                start = Some(crate::tsc_ordered());
                let cc = CC_QUEUE_ENTRY_SIZES | u32::from(enable);
                if !crate::device_mmio::write32(self.identity.pci, self.registers + REG_CC, cc) {
                    return None;
                }
            } else if start.is_some() {
                // A stalled poll may still leave a usable controller.
                // Take one last sample, with no credit and no more waits.
                stalled = !crate::block::poll_for_tick(crate::kernel_lock::WaitSite::Nvme);
                if !self.path_live() {
                    return None;
                }
            }
            let cc = self.read32(REG_CC);
            let status = self.read32(REG_CSTS);
            Some((
                cc,
                status,
                if stalled {
                    u64::MAX
                } else {
                    start.map_or(0, |t| crate::tsc_ordered().wrapping_sub(t))
                },
            ))
        });
        let mut checked = match reset {
            nvme_ready::Reset::Checked => true,
            nvme_ready::Reset::Plain => {
                crate::serial::write(
                    "NVME FENCE unavailable: reset timing unconfirmed. Reprobing.\n",
                );
                false
            }
            nvme_ready::Reset::Failed => {
                crate::serial::write("NVME RECOVERY REFUSED unsafe reset state\n");
                return Err(NvmeError::Fatal);
            }
        };
        // A completed Identify with bad status or unusable data can be
        // retried once. Never revive an unknown command or a lost session.
        let second = match self.identify_media() {
            Err(NvmeError::Command { .. } | NvmeError::Refused(_)) if checked => {
                self.check_session()?;
                crate::serial::write("NVME FENCE unavailable: Identify failed. Reprobing.\n");
                checked = false;
                self.identify_media()?
            }
            result => result?,
        };
        self.check_session()?;
        if crate::storage_scan::requested() && first != second {
            crate::serial::write("NVME RECOVERY REFUSED identity changed during reset\n");
            return Err(NvmeError::Fatal);
        }
        if !first.matches(&second) {
            crate::serial::write("NVME FENCE unavailable: identity changed. Read-only.\n");
            self.identity.namespace = second.nsid;
            self.identity.sectors = second.sectors;
            self.identity.writable = false;
            checked = false;
        }
        if let Some(reason) = second.sharing {
            Self::report_sharing(reason);
            return Ok(false);
        }
        if checked {
            crate::serial::write("NVME RESET RDY=1->0->1 identity matched\n");
        } else {
            crate::serial::quiet_notice(
                "NVMe recovery fence unavailable. Cannot resume writes after an unclean shutdown.\n",
            );
        }
        Ok(checked)
    }

    fn identify_media(&mut self) -> Result<nvme_ready::Media, NvmeError> {
        let controller_data = self.identify(IDENTIFY_CONTROLLER, 0)?;
        self.identity
            .serial
            .copy_from_slice(&controller_data[4..24]);
        self.identity
            .model
            .copy_from_slice(&controller_data[24..64]);
        // Copy CMIC before the next command reuses the Identify page.
        let cmic = controller_data[76];
        self.identity.volatile_write_cache = controller_data[525] & 1 != 0;

        // The first active namespace; controllers older than NVMe 1.1 may not
        // list them, and then namespace 1 is tried.
        let mut single = false;
        let namespace = match self.identify(IDENTIFY_ACTIVE_NAMESPACES, 0) {
            Ok(list) => {
                single = list[4..8] == [0; 4];
                u32::from_le_bytes([list[0], list[1], list[2], list[3]])
            }
            Err(NvmeError::Command { .. })
                if !self.local || self.identity.version < 0x0001_0100 =>
            {
                1
            }
            Err(other) => return Err(other),
        };
        if namespace == 0 {
            return Err(NvmeError::Refused(Refusal::NoNamespace));
        }
        let data = self.identify(IDENTIFY_NAMESPACE, namespace)?;
        let sectors = u64::from_le_bytes(data[0..8].try_into().unwrap_or([0; 8]));
        if sectors == 0 {
            return Err(NvmeError::Refused(Refusal::NoNamespace));
        }
        // FLBAS bits 3:0 select the format, and bits 6:5 extend the index when
        // the namespace offers more than 16 formats (NLBAF is zero-based).
        let flbas = data[26];
        let format = usize::from(flbas & 0xf) | (usize::from((flbas >> 5) & 3) << 4);
        if format > usize::from(data[25]) {
            return Err(NvmeError::Refused(Refusal::LbaFormat {
                lba_bytes: 0,
                metadata_bytes: 0,
            }));
        }
        let descriptor = 128 + 4 * format;
        let metadata_bytes = u16::from_le_bytes([data[descriptor], data[descriptor + 1]]);
        let lba_shift = data[descriptor + 2];
        if lba_shift != 9 || metadata_bytes != 0 {
            return Err(NvmeError::Refused(Refusal::LbaFormat {
                lba_bytes: 1u64.checked_shl(u32::from(lba_shift)).unwrap_or(0),
                metadata_bytes,
            }));
        }
        Ok(nvme_ready::Media {
            serial: self.identity.serial,
            model: self.identity.model,
            nsid: namespace,
            sectors,
            capacity: u64::from_le_bytes(data[8..16].try_into().unwrap()),
            format: flbas,
            single,
            sharing: nvme_ready::sharing(cmic, data[30]),
        })
    }

    fn identify(
        &mut self,
        structure: u32,
        namespace: u32,
    ) -> Result<&'static [u8; PAGE], NvmeError> {
        let mut command = [0u32; 16];
        command[0] = u32::from(ADMIN_IDENTIFY);
        command[1] = namespace;
        zero(page(self.set, IDENTIFY));
        let data = address(page(self.set, IDENTIFY));
        command[6] = data as u32;
        command[7] = (data >> 32) as u32;
        command[10] = structure;
        self.execute(false, command)?;
        Ok(unsafe { &(*page(self.set, IDENTIFY)).0 })
    }

    /// One I/O command over `sectors` logical blocks from `lba`, staged in
    /// the one bounce page (so at most a page, which PRP1 alone covers).
    fn transfer(&mut self, opcode: u8, lba: u64, sectors: usize) -> Result<(), NvmeError> {
        let mut command = [0u32; 16];
        command[0] = u32::from(opcode);
        command[1] = self.identity.namespace;
        if opcode != IO_FLUSH {
            if sectors == 0 || sectors * BLOCK_SECTOR_BYTES > PAGE {
                return Err(NvmeError::OutOfRange);
            }
            let data = address(page(self.set, BOUNCE));
            command[6] = data as u32;
            command[7] = (data >> 32) as u32;
            command[10] = lba as u32;
            command[11] = (lba >> 32) as u32;
            // Number of logical blocks, zero-based.
            command[12] = (sectors - 1) as u32;
        }
        self.execute(true, command).map(|_| ())
    }
}

fn zero(page: *mut Page) {
    unsafe {
        let bytes = page as *mut u8;
        for index in 0..PAGE {
            core::ptr::write_volatile(bytes.add(index), 0);
        }
    }
}

/// Finds, resets, and enables the first NVMe controller and its first
/// active namespace. `write_serial` is the `nvme-write=` option, if any.
pub fn prepare_qualification_mapping() -> Result<(), NvmeError> {
    assert!(crate::smp_startup::enabled());
    crate::kernel_lock::assert_bsp_device_access();
    let function =
        pci::find(CLASS_MASS_STORAGE, SUBCLASS_NVM, INTERFACE_NVME).ok_or(NvmeError::Absent)?;
    let bar =
        pci::memory_bar0(function).map_err(|error| NvmeError::Refused(Refusal::Bar(error)))?;
    // Both existing probe requests, including maximum DSTRD=15. Rounded
    // coverage may span two huge pages; finalize that before AP startup.
    mmio::map(bar, DOORBELLS + 4 * (4 << 15), mmio::Cache::Uncached)
        .map_err(|error| NvmeError::Refused(Refusal::Map { error, bar }))?;
    Ok(())
}
fn dma_refused(refused: crate::dma::Refused) -> NvmeError {
    NvmeError::Refused(Refusal::Dma(refused))
}

/// Admit a polled transport before touching controller MMIO or arming DMA.
/// BME is already off. This does not drain interrupts emitted before takeover
/// or claim ownership of their inherited destination (#153).
fn polled_interrupts(function: pci::Function) -> Result<NvmePolledMask, NvmeError> {
    struct Config(pci::Function);
    impl ConfigSpace for Config {
        fn read32(&mut self, offset: u8) -> u32 {
            pci::read32(self.0, offset)
        }
    }
    impl ConfigSpaceWrite for Config {
        fn write32(&mut self, offset: u8, value: u32) {
            pci::write32(self.0, offset, value);
        }
    }
    let observed = pci_interrupt::discover(&mut Config(function));
    let decision = observed
        .map_err(Refusal::InterruptCapabilities)
        .and_then(|caps| {
            caps.prepare_nvme_polled(&mut Config(function))
                .map_err(|error| match error {
                    NvmePolledError::Discovery(error) => Refusal::InterruptCapabilities(error),
                    NvmePolledError::Mode(reason) => Refusal::InterruptMode(reason),
                })
        });
    // serial::Serial retains this single newline-terminated record in KLOG.
    // MSI observation is Enable; MSI-X is (Enable, Function Mask). On a
    // discovery error neither observation is usable; decision carries why.
    let _ = core::fmt::write(
        &mut crate::serial::Serial,
        format_args!(
            "NVME INTERRUPT ADMISSION pci={:02x}:{:02x}.{:x} msi={:?} msix={:?} decision={decision:?} outcome={}\n",
            function.bus,
            function.device,
            function.function,
            observed
                .ok()
                .and_then(|caps| caps.msi)
                .map(|msi| msi.enabled),
            observed
                .ok()
                .and_then(|caps| caps.msix)
                .map(|msix| (msix.enabled, msix.function_masked)),
            if decision.is_ok() {
                if observed.ok().is_some_and(|caps| {
                    caps.nvme_polled_mask() == Err(pci_interrupt::NvmePolledRefusal::MsixUnmasked)
                }) {
                    "\"masked inherited MSI-X\""
                } else {
                    "admitted"
                }
            } else {
                "refused"
            },
        ),
    );
    decision.map_err(NvmeError::Refused)
}

pub struct Selection<'a> {
    pub write_serial: Option<&'a [u8]>,
    pub recovery_clock: Option<u64>,
}

// Serial selection can authorize a writer at probe. Inventory can only
// request a reset before queue creation and must always park read-only.
enum ProbeRequest<'a> {
    Serial(Selection<'a>),
    Inventory(Option<absd_kernel::root_binding::Request>),
}

/// Driver ownership still begins with probe's PCI claim.
pub fn probe(
    selection: Selection<'_>,
    refusals: &mut crate::block::Refusals,
) -> Result<Identity, NvmeError> {
    probe_at(ProbeRequest::Serial(selection), 0, None, refusals)
}

/// [`probe`] on buffer set `set`. A later set re-probes a controller this
/// driver already claimed (a restart after a revocation, #116).
pub fn probe_set(write_serial: Option<&[u8]>, set: usize) -> Result<Identity, NvmeError> {
    probe_at(
        ProbeRequest::Serial(Selection {
            write_serial,
            recovery_clock: None,
        }),
        set,
        None,
        &mut crate::block::Refusals::default(),
    )
}

// Like CONTROLLER, these slots are exclusively BSP-owned. Move a queue
// into its own slot only between driver calls. Only the selected controller
// returns to the active slot, with its original queue cursors and pages.
static mut STOP_VIEW: [Option<Controller>; INVENTORY_SETS] = [None; INVENTORY_SETS];
static mut PARKED: [Option<Controller>; INVENTORY_SETS] = [None; INVENTORY_SETS];

fn park() -> bool {
    crate::kernel_lock::assert_bsp_device_access();
    // SAFETY: boot inventory is serialized and holds no controller borrow.
    unsafe {
        let current = &mut *core::ptr::addr_of_mut!(CONTROLLER);
        if let Some(c) = current.as_ref() {
            let slot = &mut *core::ptr::addr_of_mut!(PARKED[c.set]);
            if slot.is_some() || c.identity.writable {
                return false;
            }
            *slot = current.take();
        }
    }
    true
}

pub fn probe_inventory(
    f: pci::Function,
    slot: usize,
    request: Option<absd_kernel::root_binding::Request>,
) -> Result<Identity, NvmeError> {
    let selection = ProbeRequest::Inventory(request);
    let refusals = &mut crate::block::Refusals::default();
    if crate::contain::flash().get(slot) != Some(&Some(f)) {
        return Err(NvmeError::Refused(Refusal::Binding));
    }
    if !park() {
        return Err(NvmeError::Refused(Refusal::Binding));
    }
    probe_at(selection, slot, Some(f), refusals)
}

fn activate_inventory(id: Identity) -> bool {
    if id.writable || !park() {
        return false;
    }
    // SAFETY: same exclusive boot ownership as park(). Remove the
    // controller from inventory before publishing it to the driver.
    unsafe {
        let slots = &mut *core::ptr::addr_of_mut!(PARKED);
        let Some(slot) = slots
            .iter_mut()
            .find(|c| c.is_some_and(|c| c.identity == id))
        else {
            return false;
        };
        *core::ptr::addr_of_mut!(CONTROLLER) = slot.take();
    }
    true
}

pub fn stop_direct() {
    crate::kernel_lock::assert_bsp_device_access();
    // SAFETY: terminal BSP path, after all driver borrows ended.
    let current = unsafe { (*core::ptr::addr_of_mut!(CONTROLLER)).take() };
    let parked = unsafe {
        core::mem::replace(
            &mut *core::ptr::addr_of_mut!(PARKED),
            [None; INVENTORY_SETS],
        )
    };
    for c in parked.into_iter().chain([current]).flatten() {
        if !crate::storage_scan::direct_endpoint(c.identity.pci, "nvme")
            || !c.abandon(Path::NvmeAbandon, c.ready_limit)
        {
            crate::contain::stop_incomplete();
        }
    }
}

fn probe_at(
    selection: ProbeRequest<'_>,
    set: usize,
    inventory: Option<pci::Function>,
    refusals: &mut crate::block::Refusals,
) -> Result<Identity, NvmeError> {
    crate::kernel_lock::assert_bsp_device_access();
    if set
        >= if inventory.is_some() {
            INVENTORY_SETS
        } else {
            DMA_SETS
        }
    {
        return Err(NvmeError::OutOfRange);
    }
    // A surface that did not end stopped and settled keeps its pages, and
    // once the unit is lost so does every set ever granted behind it
    // (steward ruling 2026-12-05 on outcome (iii), condition 3).
    if !authority::may_reuse(
        EXPOSED_SETS.load(Ordering::Acquire) & (1 << set) != 0,
        RETAINED_SETS.load(Ordering::Acquire) & (1 << set) == 0,
        crate::contain::unit(),
    ) {
        return Err(NvmeError::Refused(Refusal::NotContained));
    }
    // In a contain boot the operator's word names the function (the
    // planner's contained binding, or an explicit word checked against the
    // plan); nothing else is probed.
    let contained = crate::contain::active();
    let function = if let Some(at) = inventory {
        if !(if contained {
            crate::contain::flash()[set] == Some(at) && pci::read32(at, 0x08) >> 8 == 0x01_0802
        } else {
            crate::storage_scan::direct_endpoint(at, "nvme")
        }) {
            return Err(NvmeError::Refused(Refusal::Binding));
        }
        at
    } else if contained {
        match crate::contain::named(Driver::Nvme) {
            Some(function)
                if pci::read32(function, 0x08) >> 8
                    == u32::from_be_bytes([
                        0,
                        CLASS_MASS_STORAGE,
                        SUBCLASS_NVM,
                        INTERFACE_NVME,
                    ]) =>
            {
                function
            }
            _ => return Err(NvmeError::Absent),
        }
    } else {
        // The planner names the function, before anything is claimed or
        // written: the QEMU development profile, or this device's own
        // selection inside the experimental profile. A boot with no storage
        // word no longer takes the first NVMe function it finds.
        match refusals.choose(dma_policy::NVME.owner) {
            absd_kernel::bind_admit::Choice::Today => {
                pci::find(CLASS_MASS_STORAGE, SUBCLASS_NVM, INTERFACE_NVME)
                    .ok_or(NvmeError::Absent)?
            }
            absd_kernel::bind_admit::Choice::Bind(function) => function,
            absd_kernel::bind_admit::Choice::Absent => return Err(NvmeError::Absent),
            absd_kernel::bind_admit::Choice::Refused => {
                return Err(NvmeError::Refused(Refusal::Binding));
            }
        }
    };
    probe_controller(function, contained, selection, set, refusals).inspect_err(|error| {
        use crate::block::DriverRefusal;
        match *error {
            NvmeError::Refused(Refusal::Dma(refused)) => {
                refusals.dma("nvme", function, refused.reason);
            }
            NvmeError::Refused(reason) => {
                refusals.record(
                    "nvme",
                    function,
                    Cause::Controller(DriverRefusal::Nvme(reason)),
                );
            }
            _ => {}
        }
    })
}

fn probe_controller(
    function: pci::Function,
    contained: bool,
    selection: ProbeRequest<'_>,
    set: usize,
    refusals: &mut crate::block::Refusals,
) -> Result<Identity, NvmeError> {
    let (write_serial, recovery_clock, installed) = match selection {
        ProbeRequest::Serial(s) => (s.write_serial, s.recovery_clock, None),
        ProbeRequest::Inventory(request) => (
            None,
            request.and_then(|r| r.cycles_per_ms),
            request.map(|r| r.root),
        ),
    };
    let mut sequence = Sequence::new(contained);
    if contained && crate::contain::flash().get(set) != Some(&Some(function)) {
        // One buffer set per contained function: a restart would need a second
        // grant, which the operator does not give a target.
        return Err(NvmeError::OutOfRange);
    }
    let (vendor, device) = pci::ids(function);
    match pci::claim(function, "nvme") {
        Ok(()) => {}
        Err(pci::ClaimError::Owned("nvme"))
            if set > 0 && !contained && !crate::storage_scan::direct() => {}
        Err(error) => return Err(NvmeError::Refused(Refusal::Claim(error))),
    }
    // Ownership/DMA containment does not establish inherited MSI-X masking.
    // Mask inherited MSI-X (configuration space) or refuse, before
    // controller accesses. Bus Master Enable stays as firmware left it
    // until the controller is shut down (`disable_before_probe`, Codex r5
    // high 4): outstanding work keeps its bus access.
    let interrupt_mask = polled_interrupts(function)?;
    // An unassigned BAR may be given an address; any refusal below undoes it.
    let (bar, assigned) = pci::memory_bar_or_assign(function, 0, "nvme")
        .map_err(|error| NvmeError::Refused(Refusal::Bar(error)))?;
    let map = |length| {
        mmio::map(bar, length, mmio::Cache::Uncached)
            .map_err(|error| NvmeError::Refused(Refusal::Map { error, bar }))
    };
    let registers = map(DOORBELLS + 0x1000)?;
    // Firmware may have left commands and DMA descriptors active: they
    // complete before the shutdown does, and bus mastering is cleared only
    // after it.
    pci::enable_memory(function);
    let mut found = Controller {
        registers,
        stride: 4,
        admin: Queue::new(
            0,
            address(page(set, ADMIN_SQ)),
            address(page(set, ADMIN_CQ)),
            QUEUE_ENTRIES,
        ),
        io: Queue::new(
            IO_QUEUE,
            address(page(set, IO_SQ)),
            address(page(set, IO_CQ)),
            QUEUE_ENTRIES,
        ),
        next_command: 1,
        identity: Identity {
            pci: function,
            vendor,
            device,
            version: 0,
            serial: [b' '; 20],
            model: [b' '; 40],
            volatile_write_cache: false,
            namespace: 0,
            sectors: 0,
            writable: false,
            reset_checked: false,
        },
        failed: false,
        local: false,
        inspected: None,
        bar,
        ready_limit: 500,
        set,
    };
    let capabilities = found.read64(REG_CAP);
    if (capabilities >> 37) & 1 == 0 {
        return Err(NvmeError::Refused(Refusal::NoNvmCommandSet));
    }
    if (capabilities >> 48) & 0xf != 0 {
        return Err(NvmeError::Refused(Refusal::PageSize));
    }
    found.stride = 4 << ((capabilities >> 32) & 0xf);
    // Doorbells for the admin and one I/O queue pair. A larger request may
    // come back as a new alias, so the registers move to it.
    found.registers = map(DOORBELLS + 4 * found.stride)?;
    let entries = QUEUE_ENTRIES.min(((capabilities & 0xffff) as u16).saturating_add(1));
    found.admin.entries = entries;
    found.io.entries = entries;
    found.identity.version = found.read32(REG_VS);
    let crto = if nvme_ready::uses_crto(found.identity.version, capabilities) {
        Some(found.read32(REG_CRTO))
    } else {
        None
    };
    let limits = nvme_ready::Timeouts::from_registers(found.identity.version, capabilities, crto);
    let ready_limit = limits.with_media;
    found.ready_limit = ready_limit;

    // Reset: firmware may have left the controller enabled with its own
    // queues. Everything below is rebuilt from scratch.
    found.disable_before_probe(limits, function)?;
    sequence.advance(Step::Disabled);
    // Contained: the operator takes the function only now, with the
    // controller disabled (CC.EN=0, CSTS.RDY=0) and its DTE still blocked:
    // scope, Bus Master Enable cleared and read back, ordering corrected.
    if contained {
        if let Err(reason) = crate::contain::take_result(Driver::Nvme, function) {
            refusals.record("nvme", function, Cause::Containment(reason));
            sequence.refuse();
            return Err(NvmeError::Refused(Refusal::NotContained));
        }
        sequence.advance(Step::Taken);
    }
    let prepare = |found: &Controller| {
        for index in [ADMIN_SQ, ADMIN_CQ, IO_SQ, IO_CQ, BOUNCE] {
            zero(page(set, index));
        }
        if interrupt_mask == NvmePolledMask::Intms {
            found.write32(REG_INTMS, u32::MAX);
        }
        let size = u32::from(entries - 1);
        found.write32(REG_AQA, (size << 16) | size);
        found.write64(REG_ASQ, found.admin.submission);
        found.write64(REG_ACQ, found.admin.completion);
        fence(Ordering::SeqCst);
    };
    prepare(&found);
    sequence.advance(Step::Prepared);
    // One Result boundary owns every post-enable refusal, including ? and
    // early returns. Publish only after initialization has succeeded.
    let writes = absd_kernel::nvme_grant::write_capable(
        crate::block::WRITES_BUILT,
        write_serial,
        crate::storage_scan::requested(),
    );
    let initialized = (|| -> Result<(), NvmeError> {
        // Contained: the grant is exactly this set (nvme_grant), exposed
        // and admitted before bus mastering; a refusal ends the probe.
        if contained {
            let grant = absd_kernel::nvme_grant::grant(&dma_pages(set), writes)
                .map_err(|_| NvmeError::Refused(Refusal::NotContained))?;
            // Retained from before its exposure until outcome (i).
            retain_set(set);
            if let Err(reason) =
                crate::contain::expose_result(Driver::Nvme, function, grant.pages())
            {
                refusals.record("nvme", function, Cause::Containment(reason));
                sequence.refuse();
                return Err(NvmeError::Refused(Refusal::NotContained));
            }
            sequence.advance(Step::Exposed);
            if let Err(reason) = crate::contain::admit_result(Driver::Nvme, function) {
                refusals.record("nvme", function, Cause::Containment(reason));
                sequence.refuse();
                return Err(NvmeError::Refused(Refusal::NotContained));
            }
            sequence.advance(Step::Admitted);
        }
        if !sequence.advance(Step::Armed) {
            return Err(NvmeError::Refused(Refusal::NotContained));
        }
        crate::dma::arm(function, &dma_policy::NVME).map_err(dma_refused)?;
        found.write32(REG_CC, CC_QUEUE_ENTRY_SIZES | CC_ENABLE);
        found.wait_ready(true, ready_limit)?;
        sequence.advance(Step::Enabled);

        let degraded = !contained
            && crate::bind::installed_uncontained(function)
            && !crate::contain::enforced(function)
            && !crate::contain::remapper_identity_lost()
            && !crate::dma::enforced()
            && crate::bind::binds(dma_policy::NVME.owner, function);
        if degraded {
            crate::serial::write(
                "NVME RECOVERY DEGRADED no IOMMU reported. Controller uncontained. DMA isolation unavailable.\n",
            );
            crate::serial::quiet_notice("NVMe disk running without DMA memory protection.\n");
        }
        found.local = writes
            && (installed.is_some()
                || (recovery_clock.is_some() && (degraded || (contained && found.domain_live()))));
        let first = found.identify_media()?;
        found.identity.namespace = first.nsid;
        found.identity.sectors = first.sectors;
        found.identity.writable = writes && write_serial == Some(found.identity.serial());
        // DMA fetch permission is independent of this gate. No inventory
        // namespace becomes writable until its own queue is selected.
        let attempt = if let Some(root) = installed {
            found.inspected = Some(first);
            let id = crate::ahci_block::Identity::namespace(found.identity);
            first.single
                && recovery_clock.is_some_and(|clock| clock != 0)
                && root
                    .check_device(&crate::native_install::device(&id, true))
                    .is_ok()
                && crate::storage_scan::recovery_path(function, true)
        } else {
            found.identity.writable
        };
        if found.local && attempt {
            found.identity.reset_checked =
                found.confirm_local(limits, recovery_clock.unwrap_or(0), prepare, first)?;
        }

        let queue_size = u32::from(entries - 1) << 16;
        let mut create = [0u32; 16];
        create[0] = u32::from(ADMIN_CREATE_CQ);
        create[6] = found.io.completion as u32;
        create[7] = (found.io.completion >> 32) as u32;
        create[10] = queue_size | u32::from(IO_QUEUE);
        // Physically contiguous; interrupts disabled.
        create[11] = 1 | iocq_interrupt();
        found.execute(false, create)?;
        create[0] = u32::from(ADMIN_CREATE_SQ);
        create[6] = found.io.submission as u32;
        create[7] = (found.io.submission >> 32) as u32;
        create[11] = (u32::from(IO_QUEUE) << 16) | 1;
        found.execute(false, create)?;

        Ok(())
    })();
    if let Err(error) = initialized {
        found.abandon(Path::NvmeAbandon, ready_limit);
        return Err(error);
    }
    let identity = found.identity;
    if let Some(assigned) = assigned {
        assigned.keep();
    }
    if contained {
        // Freeze only the shutdown view. R4 can run while the live queue
        // is borrowed, so it must never look through CONTROLLER or PARKED.
        unsafe {
            *core::ptr::addr_of_mut!(STOP_VIEW[set]) = Some(found);
        }
    }
    CONTAINED[set].store(contained, Ordering::Release);
    unsafe {
        *core::ptr::addr_of_mut!(CONTROLLER) = Some(found);
    }
    Ok(identity)
}

/// A contained controller's command failed (timeout, stalled clock): its
/// surface is retired (R2 now: registration dropped, no register written;
/// R3 at the operator's next poll). The controller is not stopped here:
/// outcome (ii) at best, its pages kept (audit #15). Nothing in any other
/// boot.
fn retire_contained(c: &Controller) {
    if CONTAINED[c.set].load(Ordering::Acquire) {
        crate::contain::retire_flash(c.identity.pci);
    }
}

/// R1 (lane nvme-contain-20261203): the contained controller's I/O is
/// quarantined. Nothing more is submitted and no register is touched
/// through the driver; later block operations find no controller. Safe
/// from inside a driver operation: it only sets flags.
fn bank(function: pci::Function) -> Option<usize> {
    crate::contain::flash()
        .iter()
        .position(|f| *f == Some(function))
}

pub fn contain_close(function: pci::Function) {
    let Some(set) = bank(function) else {
        crate::contain::stop_incomplete();
        return;
    };
    if !QUARANTINED[set].swap(true, Ordering::AcqRel) && CONTAINED[set].load(Ordering::Acquire) {
        crate::serial::write("NVME CONTROLLER QUARANTINED reason=revoke\n");
    }
}

/// R4 of the operator's end of the NVMe target (`contain::end`), with what
/// the stop authority decided: the bounded controller disable only with
/// its token, no register access without one. Only after R1
/// ([`contain_close`]).
pub fn contain_stop(function: pci::Function, decided: Result<authority::Stop, authority::Outcome>) {
    // No longer counted as contained whatever the outcome (Kimi r1a).
    let Some(set) = bank(function) else {
        crate::contain::stop_incomplete();
        return;
    };
    if !QUARANTINED[set].load(Ordering::Acquire) || !CONTAINED[set].swap(false, Ordering::AcqRel) {
        return;
    }
    match unsafe { (*core::ptr::addr_of_mut!(STOP_VIEW[set])).take() }
        .filter(|c| c.identity.pci == function && c.set == set)
    {
        Some(found) => {
            found.stop_with(decided, found.ready_limit);
        }
        None => {
            finish(
                None,
                decided.err().unwrap_or(authority::Outcome::Blocked),
                None,
            );
        }
    }
}

/// Buffer sets whose granted pages are retained: every set exposed to a
/// contained controller, from its exposure. A later probe of such a set is
/// refused, so no queue, identify or bounce page is reused. Only
/// [`release_set`] gives one back, and only with the `Reclaim` that outcome
/// (i) alone carries (stopped with DMA settlement); (ii) and (iii) keep it
/// for the boot. Reuse is not representable without the reclaim.
static RETAINED_SETS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Every set ever exposed to a contained controller; never cleared.
static EXPOSED_SETS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

fn retain_set(set: usize) {
    RETAINED_SETS.fetch_or(1 << set, Ordering::AcqRel);
    EXPOSED_SETS.fetch_or(1 << set, Ordering::AcqRel);
}

fn set_id(set: usize) -> u64 {
    address(page(set, ADMIN_SQ))
}

fn release_set(pci: pci::Function, set: usize, reclaim: authority::Reclaim) -> bool {
    if !reclaim.releases(pci::requester(pci), set_id(set)) {
        return false;
    }
    RETAINED_SETS.fetch_and(!(1 << set), Ordering::AcqRel);
    true
}

/// The end of a contained surface, whichever path ended it (revoke,
/// terminal, failed bring-up), as the stop authority gave it: reported, and
/// the pages given back only with its reclaim. Never reports isolation
/// restored otherwise.
fn finish(
    target: Option<(pci::Function, usize)>,
    outcome: authority::Outcome,
    reclaim: Option<authority::Reclaim>,
) -> authority::Outcome {
    let reusable = target
        .zip(reclaim)
        .is_some_and(|((pci, set), reclaim)| release_set(pci, set, reclaim));
    crate::serial::write("NVME CONTAIN END outcome=");
    crate::serial::write(outcome.word());
    crate::serial::write(if reusable {
        " pages=reusable\n"
    } else {
        " pages=retained\n"
    });
    outcome
}

/// What the controller line says about containment: `amd-vi` only while a
/// live domain holds the function (`nvme_contain::containment`).
pub fn containment(function: pci::Function) -> nvme_contain::Containment {
    // A lost unit holds nothing, whatever the registry says (audit #5).
    let held = crate::contain::unit() == absd_kernel::stop_authority::Unit::Holding;
    nvme_contain::containment(
        crate::contain::active(),
        crate::dma::domain_for(function, dma_policy::NVME.owner).filter(|_| held),
    )
}

/// As on contained exit, take the serving queues away before disabling
/// the controller. No second attempt through a quarantined controller.
pub fn shutdown() {
    if !crate::contain::active()
        && let Some(found) = controller()
    {
        QUARANTINED[found.set].store(true, Ordering::Release);
        found.abandon(Path::NvmeExit, found.ready_limit);
    }
}

/// A proving read failed before the block backend became available. Withdraw
/// the private controller first; retain its PCI claim and static DMA pages.
pub fn withdraw_failed_probe() {
    crate::kernel_lock::assert_bsp_device_access();
    let previous = unsafe { (*core::ptr::addr_of_mut!(CONTROLLER)).take() };
    if let Some(found) = previous {
        found.abandon(Path::NvmeAbandon, found.ready_limit);
        crate::serial::write("NVME CONTROLLER WITHDRAWN reason=first-read\n");
    }
}

/// Revocation, R1 (#116, DESIGN §4): the controller is withdrawn, so
/// nothing more is submitted to it. The caller clears Bus Master Enable
/// (R2) and blocks the domain (R3) before [`Withdrawn::reset`] (R4). `None`
/// when there was no controller. Its buffer set stays retained.
pub fn withdraw() -> Option<Withdrawn> {
    crate::kernel_lock::assert_bsp_device_access();
    let previous = unsafe { (*core::ptr::addr_of_mut!(CONTROLLER)).take() }?;
    crate::serial::write("NVME CONTROLLER WITHDRAWN reason=revoke\n");
    Some(Withdrawn(previous))
}

/// A controller taken out of service by [`withdraw`] (R1): nothing more is
/// submitted to it. [`Withdrawn::reset`] is its R4.
pub struct Withdrawn(Controller);

impl Withdrawn {
    /// R4, only with the stop authority's token: requests the
    /// controller's disable (CC.EN=0) when it is ready, waits bounded for
    /// RDY=0, and clears Bus Master Enable through the token once that was
    /// confirmed. Returns whether the stop was confirmed. Register evidence
    /// only.
    pub fn reset(self, token: authority::Stop) -> bool {
        self.0.stop_with(Ok(token), self.0.ready_limit)
    }
}

/// Vector for the I/O completion queue's interrupt, if any (the AMD-Vi
/// two-device oracle boot, #116 ADD-7: MSI-X enabled with the function mask
/// set, the queue created IEN=1, the driver still polling). `u32::MAX`: no
/// interrupt (every other boot).
static IOCQ_VECTOR: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);

/// Creates later I/O completion queues with interrupts enabled on `vector`
/// (never unmasked by ABSD), or disabled with `None`.
pub fn iocq_interrupt_on(vector: Option<u16>) {
    IOCQ_VECTOR.store(vector.map_or(u32::MAX, u32::from), Ordering::Relaxed);
}

/// Create-I/O-CQ dword 11 bits: IEN (bit 1) and IV (31:16), or none.
fn iocq_interrupt() -> u32 {
    match IOCQ_VECTOR.load(Ordering::Relaxed) {
        u32::MAX => 0,
        vector => (1 << 1) | ((vector & 0xffff) << 16),
    }
}

/// The live I/O queue pair: its ID and entry count.
pub fn io_queue() -> Option<(u16, u16)> {
    controller().map(|found| (found.io.id, found.io.entries))
}

/// One READ of `blocks` (1..=8) logical blocks from `lba` through the real
/// queues, with PRP1 = `prp1` (`None`: this set's bounce page), for the
/// AMD-Vi two-device boot's oracle (#116). The address is not checked here:
/// only a function an ABSD domain contains right now may use it, and that
/// domain alone decides what the device reaches. Returns PRP1 and the
/// completion status (`SCT << 8 | SC`, 0 = success).
pub fn read_raw(lba: u64, blocks: usize, prp1: Option<u64>) -> Result<(u64, u16), NvmeError> {
    let found = controller().ok_or(NvmeError::Absent)?;
    if crate::dma::contained(found.identity.pci).is_none() {
        return Err(NvmeError::Refused(Refusal::NotContained));
    }
    if blocks == 0 || blocks * BLOCK_SECTOR_BYTES > PAGE {
        return Err(NvmeError::OutOfRange);
    }
    let data = prp1.unwrap_or_else(|| address(page(found.set, BOUNCE)));
    // PRP1 alone, PRP2 zero: the transfer must not cross PRP1's page, and
    // PRP1 must be dword aligned (NVMe base specification, PRP entry).
    if data & 3 != 0
        || (data & (PAGE as u64 - 1)) + (blocks * BLOCK_SECTOR_BYTES) as u64 > PAGE as u64
    {
        return Err(NvmeError::OutOfRange);
    }
    let mut command = [0u32; 16];
    command[0] = u32::from(IO_READ);
    command[1] = found.identity.namespace;
    command[6] = data as u32;
    command[7] = (data >> 32) as u32;
    command[10] = lba as u32;
    command[11] = (lba >> 32) as u32;
    command[12] = (blocks - 1) as u32;
    match found.execute(true, command) {
        Ok(_) => Ok((data, 0)),
        Err(NvmeError::Command { status, .. }) if status != 0xffff => Ok((data, status)),
        Err(other) => Err(other),
    }
}

/// The controller, once `bytes` worth of whole sectors from `lba` are
/// checked to lie inside the namespace; returns it with the sector count.
fn ready(lba: u64, bytes: usize) -> Result<(&'static mut Controller, usize), NvmeError> {
    let found = controller().ok_or(NvmeError::Absent)?;
    let sectors = crate::block::transfer_sectors(bytes).map_err(|_| NvmeError::OutOfRange)?;
    let end = lba
        .checked_add(sectors as u64)
        .ok_or(NvmeError::OutOfRange)?;
    if end > found.identity.sectors {
        return Err(NvmeError::OutOfRange);
    }
    Ok((found, sectors))
}

pub fn read_sector(lba: u64, buffer: &mut [u8; BLOCK_SECTOR_BYTES]) -> Result<(), NvmeError> {
    read_sectors(lba, buffer)
}

/// Reads `buffer.len() / 512` consecutive sectors from `lba` with one READ
/// command through the bounce page.
pub fn read_sectors(lba: u64, buffer: &mut [u8]) -> Result<(), NvmeError> {
    let (found, sectors) = ready(lba, buffer.len())?;
    found.transfer(IO_READ, lba, sectors)?;
    let bounce = unsafe { &*page(found.set, BOUNCE) };
    buffer.copy_from_slice(&bounce.0[..buffer.len()]);
    Ok(())
}

pub fn write_sector(lba: u64, buffer: &[u8; BLOCK_SECTOR_BYTES]) -> Result<(), NvmeError> {
    write_sectors(lba, buffer)
}

/// Writes `buffer.len() / 512` consecutive sectors from `lba` with one
/// WRITE command through the bounce page.
pub fn write_sectors(lba: u64, buffer: &[u8]) -> Result<(), NvmeError> {
    let (found, sectors) = ready(lba, buffer.len())?;
    if !found.identity.writable {
        return Err(NvmeError::ReadOnly);
    }
    let bounce = unsafe { &mut *page(found.set, BOUNCE) };
    bounce.0[..buffer.len()].copy_from_slice(buffer);
    found.transfer(IO_WRITE, lba, sectors)
}

pub fn flush() -> Result<(), NvmeError> {
    let found = controller().ok_or(NvmeError::Absent)?;
    if !found.identity.writable {
        return Err(NvmeError::ReadOnly);
    }
    found.transfer(IO_FLUSH, 0, 0)
}

/// A one-sector read with no range check, so qualification can see the
/// device's own refusal of an LBA past the namespace.
pub fn read_unchecked(lba: u64) -> Result<(), NvmeError> {
    controller()
        .ok_or(NvmeError::Absent)?
        .transfer(IO_READ, lba, 1)
}

// A portable installation uses the single active namespace only. Recheck
// the controller, active list and 512-byte format before enabling writes
// and again before the installer compares the token.
fn matches_namespace(
    c: &mut Controller,
    serial: &[u8],
    model: &[u8],
    sectors: u64,
) -> Result<bool, NvmeError> {
    let ns = c.identity.namespace;
    let d = c.identify(IDENTIFY_CONTROLLER, 0)?;
    if trim(&d[4..24]) != serial || trim(&d[24..64]) != model {
        return Ok(false);
    }
    let active = c.identify(IDENTIFY_ACTIVE_NAMESPACES, 0)?;
    if active[..4] != ns.to_le_bytes() || active[4..8] != [0; 4] {
        return Ok(false);
    }
    let d = c.identify(IDENTIFY_NAMESPACE, ns)?;
    let format = usize::from(d[26] & 15) | (usize::from((d[26] >> 5) & 3) << 4);
    let at = 128 + format * 4;
    Ok(d[..8] == sectors.to_le_bytes()
        && format <= usize::from(d[25])
        && d[at..at + 3] == [0, 0, 9])
}

pub fn select_namespace(
    id: Identity,
    inspected: Option<absd_kernel::root_binding::Inspected>,
) -> Option<absd_kernel::storage_fence::Fence> {
    use absd_kernel::storage_fence::{self, Backend, Declaration, Fence};
    let direct = crate::storage_scan::direct();
    if !activate_inventory(id) {
        return None;
    }
    let c = controller()?;
    if c.failed
        || c.identity != id
        || id.writable
        || !crate::block::WRITES_BUILT
        || !crate::ahci_block::InstallerPath::for_disk(id.pci, true).is_some_and(|p| p.live())
        || (!direct && !CONTAINED[c.set].load(Ordering::Acquire))
    {
        return None;
    }
    let local = if let Some(root) = inspected {
        let first = c.inspected?;
        c.check_session().ok()?;
        let current = c.identify_media().ok()?;
        if !first.single || first != current || c.identity != id || c.check_session().is_err() {
            c.failed = true;
            return None;
        }
        let fresh = crate::ahci_block::Identity::namespace(c.identity);
        c.local
            && c.identity.reset_checked
            && root
                .check(&crate::native_install::device(&fresh, true))
                .is_ok()
            && crate::storage_scan::recovery_path(id.pci, true)
    } else {
        if c.inspected.is_some()
            || !matches!(
                matches_namespace(c, id.serial(), id.model(), id.sectors),
                Ok(true)
            )
        {
            return None;
        }
        false
    };
    c.identity.writable = true;
    Some(if local {
        Fence::LocalNvme
    } else {
        storage_fence::classify(Backend::Nvme, true, Declaration::None, true)
    })
}

pub fn same_namespace(device: &absd_kernel::native_installer::Device<'_>) -> bool {
    controller().is_some_and(|c| {
        c.identity.writable
            && matches!(
                matches_namespace(c, device.serial, device.model, device.sectors),
                Ok(true)
            )
    })
}

pub fn session_intact() -> bool {
    controller()
        .is_some_and(|c| !c.failed && c.identity.writable && c.read32(REG_CSTS) & 3 == CSTS_READY)
}
