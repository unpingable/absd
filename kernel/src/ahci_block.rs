//! One SATA disk behind one AHCI port as the block device (absd-coord #45,
//! #123 step 3): polled, one command at a time, no NCQ.
//!
//! The portable profile walks the planner's admitted controllers and
//! records stopped candidate ports before activating one by GUID or choice.
//! The legacy profile names a disk by its IDENTIFY serial number:
//! `ahci-disk=SERIAL` (read-only) or `ahci-write=SERIAL` (read-write, the
//! legacy write option). Neither NVMe nor the ATA PIO
//! master is tried then, so a missing or refused disk leaves the boot with
//! no block device rather than a different one. The binding planner admits
//! a controller inside a live domain, the emulated ICH9 under `dev-vm`
//! with the hypervisor bit set, or the exact `dma-uncontained=ahci@BB:DD.F`
//! opt-in under `dma-experimental` where no backend can contain it. A disk
//! normally requires an emulated model or a live domain for writes. Installed
//! partitions can also use the unique uncontained HBA when no IOMMU is listed.
//! The emulated identity check stops operator error, not forgery.
//!
//! Exclusive takeover of a dedicated controller (owner decision, #123): the
//! backend owns the whole controller or none of it, never shares it with
//! firmware. A controller must first be shown available by configuration
//! and register reads alone, with nothing written: memory decoding must
//! already be on (turning it on would be a write), INTx and bus mastering
//! are left as found, and the ABAR is not yet sized
//! (sizing writes configuration space), with only the register span the
//! AHCI specification guarantees mapped. It is refused as the census
//! refuses (RAID class or Intel RST RAID ids, non-AHCI interfaces,
//! BIOS-owned HBAs, AHCI mode off), without 64-bit addressing when a buffer
//! needs it, with a port implemented beyond CAP.NP, and when any
//! implemented port is not idle (a command issued or queued, PxCI or
//! PxSACT). A controller refused there keeps its PCI command and port state
//! as found, and the refusal reports the configuration and AHCI register
//! writes counted since the checks began. Only then does the takeover write
//! anything: request BME clear and check its readback, size the ABAR and
//! require it to hold every implemented port, mask INTx, then request stops
//! for the idle engines firmware left running and check CR/FR. A failure
//! leaves the changed state as it stands. Stopped
//! engines stay stopped for the rest of the boot, whether or not a disk is
//! then served, because the controller is ABSD's alone. The HBA is never
//! reset and AHCI mode is never turned on. Each port with an active link,
//! an ATA signature and FIS-based switching off gets IDENTIFY DEVICE
//! through this module's static command list, FIS area, command table and
//! bounce page (identity-mapped, so each static's address is its bus
//! address). The first whose serial matches becomes the block device and
//! keeps those buffers with its engine running; every other probed port
//! gets the firmware's bases, interrupt enables and command bits back with
//! its engines off (only the PxIS/PxSERR status IDENTIFY cleared stays
//! cleared). The disk must report LBA48 and 512-byte logical sectors
//! (`ahci_command::admit_device`).
//!
//! Transfers are READ DMA EXT and WRITE DMA EXT of one to eight sectors
//! through the one bounce page (one PRDT entry), and FLUSH CACHE EXT for
//! `flush`. Completion is polled on PxCI and PxIS.TFES with the port's
//! interrupts off (PxIE = 0, INTx masked in the PCI command). Polls spin
//! and never halt, so the TSC backstop bounds every wait even if no
//! interrupt ever arrives; the tick bound applies while the timer runs. A
//! completed transfer must report the whole byte count (PRDBC), and Device
//! Fault is never a success.
//!
//! Failure (`ahci_command::recover`): the engine is stopped (ST off, CR
//! clear within the bound). A device error on an engine shown stopped,
//! with the device idle, restarts the engine and fails only that request.
//! A timeout, a device left busy, or a stop that cannot be shown retires
//! the port for the rest of the boot with bus mastering off before anything
//! is printed. After a failed stop the buffers are retired as well and
//! nothing is handed to a controller again, not even by a later probe (the
//! census's `survey_facts::ahci_after_stop` rule). Only installed entry uses COMRESET. There is
//! no restart of a retired port.
//!
//! Buffer sets and AMD-Vi containment (#123, docs/hardware/SATA-AHCI-BLOCK.md
//! "Containment"): the command list, received FIS, command table and
//! bounce page are one page each, in `DMA_SETS` sets of `DMA_PAGES`
//! (`dma_pages`). Unenforced probes take separate sets from a fixed boot
//! budget. The AMD-Vi boot
//! (`amdvi-enforce-test` or `amdvi-oracle=1` with `ahci-disk=`) grants one
//! set at a time to the controller's own domain, probes exactly the pinned
//! function (`probe_function`), and revokes as the NVMe driver does:
//! `withdraw` (R1: nothing more is issued), then, after the caller has
//! cleared bus mastering (R2) and blocked the domain (R3),
//! `Withdrawn::reset` (R4: ST then FRE off, bounded). A restart probes again
//! on the next set; a revoked set is never handed to a controller again.
//! The slice gates above apply unchanged in that boot too.
//!
//! Contract with the block layer (src/block.rs): a write returns after the
//! device reported the command complete (QEMU: after its host write
//! returned); `flush` returns after FLUSH CACHE EXT completed (QEMU: host
//! `fdatasync`), so every write completed before it is stable.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};

use absd_kernel::ahci_command::{self as rules, Completion, Op, Recovery, Selection, Stop};
use absd_kernel::amdvi::{self, scope::Driver};
use absd_kernel::dma_policy;
use absd_kernel::native_installer::storage::{self, Cause};
use absd_kernel::stop_authority::{self as authority, Path};
use absd_kernel::survey_facts as facts;
use absd_kernel::syscall::BLOCK_SECTOR_BYTES;

use crate::ahci::{
    ABAR, BOHC_BOS, CAP2_BOH, CLASS_MASS_STORAGE, CMD_CR, CMD_FR, CMD_FRE, CMD_ST, FBS_EN, GHC_AE,
    INTERFACE_AHCI, MAX_PORTS, PORT_BASE, PORT_STRIDE, PX_CI, PX_CLB, PX_CLBU, PX_CMD, PX_FB,
    PX_FBS, PX_FBU, PX_IS, PX_SERR, PX_SIG, PX_SSTS, PX_TFD, REG_BOHC, REG_CAP, REG_CAP2, REG_GHC,
    REG_PI, RST_RAID_IDS, STOP_TICKS, SUBCLASS_RAID, SUBCLASS_SATA, TSC_PER_TICK_BACKSTOP,
};
use crate::ahci::{poll_deadline, poll_expired};
use crate::block::{DriverRefusal, Refusals};
use crate::{mmio, pci, serial};
use absd_kernel::counter_deadline::PollDeadline;

const PX_IE: u64 = 0x14;
const PX_SACT: u64 = 0x34;
/// The ABAR register span for 32 ports: what is mapped before the BAR may
/// be sized.
const ABAR_SPAN: u64 = PORT_BASE + MAX_PORTS * PORT_STRIDE;
/// AHCI port register writes this boot (every one goes through
/// `Regs::write`): evidence that eligibility wrote nothing.
static AHCI_WRITES: AtomicU64 = AtomicU64::new(0);
const CAP_S64A: u32 = 1 << 31;
/// Ticks (~1 ms) a READ, WRITE or FLUSH may take; IDENTIFY gets the same
/// (a drive may spin up before it answers).
const COMMAND_TICKS: u64 = 10_000;
const PAGE: usize = 4096;

#[repr(C, align(4096))]
struct Page([u8; PAGE]);

/// Pages in one buffer set, in this order: command list, received FIS,
/// command table, bounce page. Each is a whole page so an AMD-Vi domain
/// can grant exactly these and nothing else (#123: the AHCI controller's
/// grant is its static DMA pages).
pub const DMA_PAGES: usize = rules::SET_PAGES;
/// Set 0 is the first enforced set; set 1 exists only for a restart after
/// a revocation in the AMD-Vi boot (a restart never reuses a revoked set).
pub const DMA_SETS: usize = 2;
/// Enforced sets: the [`DMA_SETS`], then the candidate ports' own sets of a
/// contain probe after its first (`rules::PortSets`, C19): set 0 is the
/// first candidate's, `DMA_SETS + n - 1` the `n`th's.
const ENFORCED_PAGE_SETS: usize =
    DMA_SETS + rules::PORT_SETS * crate::storage_scan::CONTROLLERS - 1;
const PAGE_SETS: usize = ENFORCED_PAGE_SETS + rules::UNENFORCED_PORT_SETS;
static UNENFORCED_RESERVED: AtomicUsize = AtomicUsize::new(0);
const COMMAND_LIST: usize = 0;
const RECEIVED_FIS: usize = 1;
const COMMAND_TABLE: usize = 2;
const BOUNCE: usize = 3;

/// The backend's whole DMA surface: nothing else is ever handed to a
/// controller, and the takeover leaves no other port's command engine or
/// FIS receive running while its bus mastering is on.
static mut DMA: [[Page; DMA_PAGES]; PAGE_SETS] =
    [const { [const { Page([0; PAGE]) }; DMA_PAGES] }; PAGE_SETS];
/// Latches all sets out of later probes after a retirement with unsettled
/// custody or a failed engine stop. Unenforced candidate sets are reserved
/// independently as soon as the walk assigns them.
static BUFFERS_RETIRED: AtomicBool = AtomicBool::new(false);

/// Qualification fixtures (src/ahci_check.rs only), each consumed once:
/// the next command is judged a timeout after it completed, and the next
/// recovery's stop is judged failed. QEMU's engine always completes and
/// always stops, so these are the only way to drive those paths there.
static PRETEND_TIMEOUT: AtomicBool = AtomicBool::new(false);
static PRETEND_STUCK_STOP: AtomicBool = AtomicBool::new(false);
/// Qualification fixture (`ahci-pretend-pending=N`): admission judges port N
/// not idle, so QEMU, whose firmware leaves no command issued, exercises the
/// refusal before any controller-wide write. Consumed by the first
/// controller admitted.
static PRETEND_PENDING_PORT: AtomicU64 = AtomicU64::new(u64::MAX);
/// Qualification fixture (`ahci-pretend-decode-off`): admission judges the
/// controller's memory decoding off (SeaBIOS leaves it on).
static PRETEND_DECODE_OFF: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Selection(rules::SelectionError),
    /// Every AHCI-class function was refused (RAID, mode, ownership, claim).
    NoController,
    /// No probed port's IDENTIFY serial matched the selection.
    NotFound,
    Device(rules::DeviceRefusal),
    /// Outside a VM, before AMD-Vi containment (#123): no controller is
    /// taken over in either access mode.
    OutsideVm,
    /// `ahci-write=` naming a disk that is not QEMU's, outside a containment
    /// domain (`ahci_command::write_admitted`).
    WriteNotEmulated,
    /// [`read_raw`] on a function no ABSD AMD-Vi domain contains now.
    NotContained,
    /// The binding planner binds no AHCI controller in this boot
    /// (`bind::choose` printed why); nothing was claimed or touched.
    Binding,
    /// Every static unenforced probe set has been reserved this boot.
    DmaRetainedBudgetExhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AhciError {
    /// No SATA or RAID mass-storage function at all.
    Absent,
    Refused(Refusal),
    /// The device failed this command; the port recovered and still serves.
    Command(Completion),
    /// A submitted write or protected flush has an unconfirmed media outcome.
    WriteUncertain,
    /// The port is out of service for the rest of the boot.
    Retired,
    /// The disk was not selected with `ahci-write=`.
    ReadOnly,
    OutOfRange,
    /// The installer's link session ended (`arm_link_session`): nothing is
    /// issued on this port for the rest of the boot.
    LinkChanged,
    /// Protected installer submission was refused before setting PxCI.
    ContainmentLost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub pci: pci::Function,
    pub vendor: u16,
    pub device: u16,
    pub port: u8,
    pub namespace: Option<u32>,
    serial: [u8; 20],
    serial_length: usize,
    model: [u8; 40],
    model_length: usize,
    pub sectors: u64,
    pub writable: bool,
    pub reset_checked: bool,
    fixture_reset: bool,
}

impl Identity {
    pub fn namespace(id: crate::nvme::Identity) -> Self {
        Self {
            pci: id.pci,
            vendor: id.vendor,
            device: id.device,
            port: 0,
            namespace: Some(id.namespace),
            serial: id.serial,
            serial_length: id.serial().len(),
            model: id.model,
            model_length: id.model().len(),
            sectors: id.sectors,
            reset_checked: false,
            fixture_reset: false,
            writable: crate::block::WRITES_BUILT,
        }
    }
    pub fn serial(&self) -> &[u8] {
        &self.serial[..self.serial_length]
    }

    pub fn model(&self) -> &[u8] {
        &self.model[..self.model_length]
    }
}

/// One port's registers.
#[derive(Clone, Copy)]
struct Regs {
    /// The controller's function: every store asks the device gate for it
    /// (`device_mmio`, Codex review r3).
    function: pci::Function,
    registers: u64,
    index: u64,
}

impl Regs {
    fn read(&self, offset: u64) -> u32 {
        let at = self.registers + PORT_BASE + self.index * PORT_STRIDE + offset;
        unsafe { core::ptr::read_volatile(at as *const u32) }
    }

    fn write(&self, offset: u64, value: u32) {
        self.try_write(offset, value);
    }

    fn try_write(&self, offset: u64, value: u32) -> bool {
        AHCI_WRITES.fetch_add(1, Ordering::Relaxed);
        let at = self.registers + PORT_BASE + self.index * PORT_STRIDE + offset;
        crate::device_mmio::write32(self.function, at, value)
    }

    /// Polls until `done` for at most `bound` ticks, or the TSC backstop.
    /// It never halts: a halted CPU waits for an interrupt that may never
    /// come (a dead timer), and then no bound would end the wait.
    fn poll(&self, deadline: PollDeadline, mut done: impl FnMut(&Regs) -> bool) -> bool {
        while !poll_expired(deadline) {
            if done(self) {
                return !poll_expired(deadline);
            }
            core::hint::spin_loop();
        }
        false
    }

    fn clear(&self, offset: u64, mask: u32, deadline: PollDeadline) -> bool {
        self.poll(deadline, |regs| regs.read(offset) & mask == 0)
    }

    /// ST off, then CR clear within the shared port stop window.
    fn stop_engine(&self, deadline: PollDeadline) -> bool {
        if poll_expired(deadline) {
            return false;
        }
        self.write(PX_CMD, self.read(PX_CMD) & !CMD_ST);
        self.clear(PX_CMD, CMD_CR, deadline)
    }

    /// FRE off, then FR clear with whatever remains of that window.
    fn stop_fis(&self, deadline: PollDeadline) -> bool {
        if poll_expired(deadline) {
            return false;
        }
        self.write(PX_CMD, self.read(PX_CMD) & !CMD_FRE);
        self.clear(PX_CMD, CMD_FR, deadline)
    }

    fn stop_engines(&self, deadline: PollDeadline) -> bool {
        self.stop_engine(deadline) && self.stop_fis(deadline)
    }
}

/// The command engine's stop, with the fixture's stuck-stop injection.
fn engine_stop(regs: &Regs, deadline: PollDeadline) -> bool {
    regs.stop_engine(deadline) && !PRETEND_STUCK_STOP.swap(false, Ordering::Relaxed)
}

fn engine_word(engine: Option<bool>) -> &'static str {
    match engine {
        Some(true) => " stop=device-reported",
        Some(false) => " stop=unconfirmed",
        None => " stop=not-attempted",
    }
}

/// Page `index` of buffer set `set`: identity-mapped, so its address is
/// its bus address.
fn page(set: usize, index: usize) -> u64 {
    unsafe { core::ptr::addr_of_mut!(DMA[set][index]) as u64 }
}
fn list(set: usize) -> u64 {
    page(set, COMMAND_LIST)
}
fn received(set: usize) -> u64 {
    page(set, RECEIVED_FIS)
}
fn table(set: usize) -> u64 {
    page(set, COMMAND_TABLE)
}
fn bounce(set: usize) -> u64 {
    page(set, BOUNCE)
}

/// The physical (= bus) addresses of buffer set `set`, in the order command
/// list, received FIS, command table, bounce page: the backend's declared
/// grant for an AMD-Vi domain (#123).
pub fn dma_pages(set: usize) -> [u64; DMA_PAGES] {
    core::array::from_fn(|index| page(set, index))
}

/// Map the candidate's reservation to its physical set. The unenforced
/// budget cannot consume any of the sets reserved for enforcement.
fn port_set(base: usize, set: rules::PortSet) -> usize {
    if let rules::PortSet::Own(n) = set
        && base >= DMA_SETS
    {
        return base + n;
    }
    match set {
        rules::PortSet::Own(0) => base,
        rules::PortSet::Own(n) => DMA_SETS + n - 1,
        rules::PortSet::Unenforced(n) => ENFORCED_PAGE_SETS + n,
        rules::PortSet::Exhausted => unreachable!("walk stops before using an exhausted set"),
    }
}

fn write_bme_readback(function: pci::Function) {
    serial::write(" ");
    serial::write(authority::bme_readback_word(pci::bus_master(function)));
    serial::write("\n");
}

fn zero(address: u64, bytes: usize) {
    let base = address as *mut u8;
    for offset in 0..bytes {
        unsafe { base.add(offset).write_volatile(0) };
    }
}

/// The firmware's port state, written back when a probed port is released.
#[derive(Clone, Copy)]
struct Saved {
    clb: (u32, u32),
    fb: (u32, u32),
    cmd: u32,
    ie: u32,
}

/// Why taking a port failed.
enum Acquire {
    /// Under enforcement an engine bit was set after the arm: nothing was
    /// written (Codex review r2 (b), C20); the probe ends through the stop
    /// authority.
    Running,
    /// The engine was not shown stopped before the bases were written: they
    /// are untouched, and the engine still runs on the firmware's list.
    StopFailed,
    /// The device stayed busy (BSY or DRQ) with FIS receive on. The port is
    /// still pointed at the set: the caller releases it, under enforcement
    /// only inside the stop authority's closure (Codex review r1 #2).
    Busy(Saved),
    /// No usable ATA signature before ST. Retain the set through checked release.
    NoSignature(Saved),
}

// The controller has already passed idle takeover, DMA grant and arm.
// Recheck its class and identity at use. No other HBA grants this port
// authority. The fixture remains confined to the explicit development VM.
fn uncontained_controller(f: pci::Function) -> bool {
    crate::bind::installed_uncontained(f)
        && !crate::contain::enforced(f)
        && !crate::contain::remapper_identity_lost()
        && !crate::dma::enforced()
        && crate::bind::binds(dma_policy::AHCI_BLOCK.owner, f)
}

fn local_controller(f: pci::Function, vendor: u16, device: u16) -> bool {
    if pci::read32(f, 0x08) >> 8 != 0x01_0601 || pci::ids(f) != (vendor, device) {
        return false;
    }
    if crate::storage_scan::requested() {
        return crate::storage_scan::recovery_path(f, false);
    }
    uncontained_controller(f)
        || (crate::contain::named(Driver::Ahci) == Some(f)
            && crate::contain::enforced(f)
            && crate::contain::exposed(Driver::Ahci)
            && crate::contain::installer_holds())
}

const SCTL: u64 = 0x2c;

// AHCI 1.3.1 §10.4.2. ST and CR are already clear under takeover.
// FRE uses only our buffers. Do not reset other ports or re-enable BIOS DMA.
fn tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn reset_port(r: &Regs) -> bool {
    let ctl = r.read(SCTL);
    if ctl & 15 != 0
        || !r.poll(poll_deadline(STOP_TICKS), |r| {
            r.read(PX_CMD) & (CMD_ST | CMD_CR | CMD_FR | CMD_FRE) == CMD_FR | CMD_FRE
        })
        || r.read(PX_CI) != 0
        || r.read(PX_SACT) != 0
    {
        return false;
    }
    let pre_tfd = r.read(PX_TFD);
    let pre_sig = r.read(PX_SIG);
    let pre_det = r.read(PX_SSTS) & 15;
    if crate::storage_scan::requested()
        && rules::link_changed(r.read(PX_IS), r.read(PX_SERR), pre_det)
    {
        return false;
    }
    if !r.try_write(SCTL, ctl | 1) {
        return false;
    }
    // Read back the assertion before timing it. The conservative TSC
    // interval exceeds 1 ms on this profile (TSC below 2^25 cycles/ms).
    // §10.4.2 assigns transient SSTS.DET=0 and TFD.STS=7fh to the HBA.
    // Like Linux sata_link_hardreset, FreeBSD ahci_sata_phy_reset and
    // OpenBSD ahci_port_comreset, wait for the link after release.
    // See docs/STORAGE-STALE-WRITE-FENCE.md for sources and assumptions.
    let asserted = absd_kernel::storage_fence::reset_asserted(r.read(SCTL));
    // Equal endpoints can hide a short reset indication. Take one pair
    // at assertion, at each quarter reached, and just before release.
    // Skip missed slots after a stall. Keep the first qualifying pair
    // for the log, otherwise the last. An ffh read cannot witness BSY.
    let busy = |tfd: u32| tfd & 0xff != 0xff && tfd & rules::TFD_BSY != 0;
    let mut pulse = None;
    let mut saw_busy = false;
    let mut samples = 0;
    let mut observe = || {
        let tfd = r.read(PX_TFD);
        let det = r.read(PX_SSTS) & 15;
        samples += 1;
        saw_busy |= busy(tfd);
        if tfd & 0xff == 0x7f || (pre_det == 3 && det == 0) || busy(tfd) {
            pulse.get_or_insert((tfd, det));
        }
        (tfd, det)
    };
    let start = tsc();
    observe();
    let quarter = TSC_PER_TICK_BACKSTOP / 4;
    let mut next = quarter;
    let mut held = false;
    for _ in 0..(1 << 24) {
        let elapsed = tsc().wrapping_sub(start);
        if elapsed >= TSC_PER_TICK_BACKSTOP {
            held = true;
            break;
        }
        if elapsed >= next {
            observe();
            next = (elapsed / quarter + 1) * quarter;
        }
        core::hint::spin_loop();
    }
    let last = observe();
    let (pulse_tfd, pulse_det) = pulse.unwrap_or(last);
    if !r.try_write(SCTL, ctl) || r.read(SCTL) & 15 != 0 {
        return false;
    }
    let sample = |r: &Regs| absd_kernel::storage_fence::ResetSample {
        sctl: r.read(SCTL),
        cmd: r.read(PX_CMD),
        ssts: r.read(PX_SSTS),
        sig: r.read(PX_SIG),
        tfd: r.read(PX_TFD),
        ci: r.read(PX_CI),
        sact: r.read(PX_SACT),
        fbs: r.read(PX_FBS),
    };
    let mut post = None;
    let ready = absd_kernel::storage_fence::reset_ready(
        || r.poll(poll_deadline(STOP_TICKS), |r| r.read(PX_SSTS) & 15 == 3),
        || r.try_write(PX_SERR, u32::MAX) && r.try_write(PX_IS, u32::MAX),
        |bound| {
            r.poll(poll_deadline(bound), |r| {
                let state = sample(r);
                saw_busy |= busy(state.tfd);
                post = Some(state);
                state.retired()
            })
        },
        None,
    );
    // Do not credit a latched SControl plus an unchanged reset signature.
    // Use the very sample that passed readiness, or the last one on timeout.
    let post = post.unwrap_or_else(|| sample(r));
    let changed = (pre_tfd, pre_sig) != (post.tfd, post.sig) || pulse.is_some() || saw_busy;
    serial::write_now(format_args!(
        "AHCI COMRESET pre tfd={pre_tfd:08x} sig={pre_sig:08x} det={pre_det:x} pulse tfd={pulse_tfd:08x} det={pulse_det:x} samples={samples} busy={saw_busy} post tfd={:08x} sig={:08x} det={:x} changed={changed}\n",
        post.tfd,
        post.sig,
        post.ssts & 15
    ));
    if !ready {
        serial::hardware_diagnostic(
            format_args!("SATA reset timed out. Post-reset state {post:x?}\n"),
            "The SATA disk did not respond to a reset.\n",
        );
    }
    held && asserted && ready && changed
}

/// Re-identify under the continuous link latch before reading the GPT.
/// A changed link or command failure subsequently ends this session.
pub fn confirm_local(id: &Identity) -> bool {
    confirm_identity(id, arm_link_session)
}

fn confirm_identity(id: &Identity, arm_or_check: impl FnOnce() -> bool) -> bool {
    // Unlike destructive installer selection, recovery already has a
    // selected, reset port. Count occupied ports only on its own HBA.
    id.reset_checked
        && port().is_some_and(|p| {
            !p.retired
                && p.identity == *id
                && p.regs.function == id.pci
                && p.regs.index == u64::from(id.port)
        })
        && present_ports() == Some(1)
        && (!id.fixture_reset || rules::emulated_disk(id.model()))
        && local_controller(id.pci, id.vendor, id.device)
        && arm_or_check()
        && match identify_again(id.serial(), id.model(), id.sectors, None) {
            Ok(true) => link_session_intact(),
            Ok(false) => {
                // A positively changed disk invalidates ordinary selection too.
                end_link_session("identity-change");
                false
            }
            Err(_) => false,
        }
}

/// Stops the port's engines, points it at buffer set `set` with its
/// interrupts off, and starts it (AHCI 1.3 §10.3.1: BSY and DRQ clear
/// before ST).
fn acquire(
    regs: &Regs,
    set: usize,
    enforced: bool,
    fresh: bool,
    reset: bool,
) -> Result<(Saved, bool), Acquire> {
    let deadline = poll_deadline(STOP_TICKS);
    let saved = Saved {
        clb: (regs.read(PX_CLB), regs.read(PX_CLBU)),
        fb: (regs.read(PX_FB), regs.read(PX_FBU)),
        cmd: regs.read(PX_CMD),
        ie: regs.read(PX_IE),
    };
    // Codex review r2 (b), C20: under enforcement no bare stop is written
    // after the arm. The takeover stopped every engine before it, so a set
    // bit here is refused, never stopped outside the authority.
    match rules::acquire_plan(enforced, saved.cmd) {
        rules::AcquirePlan::Refuse => return Err(Acquire::Running),
        rules::AcquirePlan::Take => {}
        rules::AcquirePlan::StopThenTake => {
            if !regs.stop_engines(deadline) {
                crate::contain::stop_incomplete();
                return Err(Acquire::StopFailed);
            }
        }
    }
    for index in 0..DMA_PAGES {
        zero(page(set, index), PAGE);
    }
    regs.write(PX_IE, 0);
    regs.write(PX_CLB, list(set) as u32);
    regs.write(PX_CLBU, (list(set) >> 32) as u32);
    regs.write(PX_FB, received(set) as u32);
    regs.write(PX_FBU, (received(set) >> 32) as u32);
    if fresh {
        regs.write(PX_SERR, u32::MAX);
        regs.write(PX_IS, u32::MAX);
    }
    regs.write(PX_CMD, regs.read(PX_CMD) | CMD_FRE);
    let checked = reset && reset_port(regs);
    if reset && !checked {
        serial::write("AHCI RECOVERY REFUSED COMRESET unconfirmed. Checking ordinary access.\n");
        // Never start ST against an asserted reset, lost link, active
        // command or unstable FIS engine. Only the extra witness is optional.
        if regs.read(SCTL) & 15 != 0
            || regs.read(PX_SSTS) & 15 != 3
            || regs.read(PX_CMD) & (CMD_ST | CMD_CR | CMD_FR | CMD_FRE) != CMD_FR | CMD_FRE
            || regs.read(PX_CI) != 0
            || regs.read(PX_SACT) != 0
        {
            return Err(Acquire::Busy(saved));
        }
    }
    // Only COMRESET starts a new readiness window. Ordinary takeover
    // shares one deadline across the engine stop, signature and TFD.
    let deadline = if reset {
        poll_deadline(STOP_TICKS)
    } else {
        deadline
    };
    // AHCI 1.3.1 §§3.3.9, 5.3.2. Firmware can leave a linked
    // port waiting for its initial Register D2H FIS. Receive only
    // into this port's own granted set. ST stays clear until ATA.
    if enforced && crate::storage_scan::requested() {
        if regs.read(PX_SIG) == u32::MAX {
            serial::write("AHCI waiting for initial device signature on port ");
            serial::decimal(regs.index);
            serial::write("\n");
            regs.poll(deadline, |p| p.read(PX_SIG) != u32::MAX);
        }
        let signature = regs.read(PX_SIG);
        if rules::initial_fis(
            regs.read(PX_SSTS),
            regs.read(PX_FBS) & FBS_EN != 0,
            signature,
        ) == rules::InitialFis::Release
        {
            return Err(Acquire::NoSignature(saved));
        }
    }
    if !regs.clear(PX_TFD, rules::TFD_BSY | rules::TFD_DRQ, deadline) {
        return Err(Acquire::Busy(saved));
    }
    regs.write(PX_CMD, regs.read(PX_CMD) | CMD_ST);
    Ok((saved, checked))
}

/// Stops both engines and, only if both stopped, writes the firmware's
/// bases, interrupt enables and command bits (ST and FRE off) back. A
/// failed stop leaves the bases on the static buffers and retires them.
fn release(regs: &Regs, saved: Saved) -> Stop {
    let stopped = regs.stop_engines(poll_deadline(STOP_TICKS));
    if !stopped {
        BUFFERS_RETIRED.store(true, Ordering::Relaxed);
        return Stop::Failed;
    }
    regs.write(PX_CLB, saved.clb.0);
    regs.write(PX_CLBU, saved.clb.1);
    regs.write(PX_FB, saved.fb.0);
    regs.write(PX_FBU, saved.fb.1);
    regs.write(PX_IE, saved.ie);
    regs.write(PX_CMD, saved.cmd & !(CMD_ST | CMD_FRE));
    Stop::Confirmed
}

/// The protected installer keeps the controller and domain it prepared.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct InstallerPath {
    function: pci::Function,
    domain: Option<u16>,
    pub nvme: bool,
    pub scanned: bool,
}

impl InstallerPath {
    pub(crate) fn current() -> Option<Self> {
        let function = crate::contain::named(absd_kernel::amdvi::scope::Driver::Ahci)?;
        Self::for_disk(function, false).map(|p| Self {
            scanned: false,
            ..p
        })
    }
    pub fn for_disk(function: pci::Function, nvme: bool) -> Option<Self> {
        let owner = if nvme {
            dma_policy::NVME.owner
        } else {
            dma_policy::AHCI_BLOCK.owner
        };
        let domain = crate::dma::domain_for(function, owner);
        if domain.is_none()
            && !(crate::storage_scan::direct_endpoint(function, owner)
                && pci::bus_master(function)
                && pci::memory_enabled(function))
        {
            return None;
        }
        Some(Self {
            function,
            domain,
            nvme,
            scanned: true,
        })
    }
    pub fn direct(self) -> bool {
        self.domain.is_none()
    }
    pub fn unverified_port(self) -> bool {
        self.domain.is_some()
            && !crate::contain::on_vtd()
            && crate::amdvi_hw::contain::unverified_port_target(self.function)
    }
    pub fn shared(self) -> bool {
        self.domain.is_some()
            && !crate::contain::on_vtd()
            && crate::amdvi_hw::contain::shared_storage_target(self.function)
    }
    pub fn refresh_peers(self) {
        if self.domain.is_some() && !crate::contain::on_vtd() {
            crate::amdvi_hw::contain::refresh_storage_peers(self.function);
        }
    }
    pub fn live(self) -> bool {
        crate::storage_scan::available()
            && (self.domain.is_none()
                || crate::contain::on_vtd()
                || crate::amdvi_hw::contain::storage_group_holds(self.function))
            && Self::for_disk(self.function, self.nvme).is_some_and(|p| p.domain == self.domain)
    }
}

pub(crate) struct InstallerGuard<'a> {
    pub path: InstallerPath,
    pub posture: &'a mut absd_kernel::native_installer::ProtectedPosture,
}

impl InstallerGuard<'_> {
    // This only observes state. Polling containment can retire the port, so
    // callers service it before borrowing a Port, never during submission.
    pub(crate) fn check(&mut self, controller: Option<pci::Function>) -> Result<(), AhciError> {
        let holding = crate::storage_scan::available();
        let exact_path = controller == Some(self.path.function) && self.path.live();
        self.observe(holding, exact_path)
    }

    fn observe(&mut self, holding: bool, exact_path: bool) -> Result<(), AhciError> {
        self.posture
            .check_submission(holding, exact_path, || {
                serial::record_only(|| serial::write("\nINSTALL CONTAINMENT LOST\n"));
            })
            .map_err(|_| AhciError::ContainmentLost)
    }

    fn submit(&mut self, regs: &Regs) -> Result<(), AhciError> {
        crate::dma::with_contain_submission(|| {
            self.check(Some(regs.function))?;
            if regs.try_write(PX_CI, 1) {
                // Flush the posted doorbell through the same controller
                // before a software withdrawal can take the fence.
                let _ = regs.read(PX_CI);
                Ok(())
            } else {
                // The register writer refused the store. Do not poll a
                // command that was never submitted.
                self.observe(false, false)
            }
        })
    }
}

/// Issues `op` in slot 0 of a running port on buffer set `set` and polls it
/// to an end. Data moves through the one PRDT entry's address `data`: the
/// set's bounce page for every block-layer command (the caller fills it
/// before a write and reads it after a read), another address only for
/// [`read_raw`].
fn issue(
    regs: &Regs,
    set: usize,
    op: Op,
    data: u64,
    guard: Option<&mut InstallerGuard<'_>>,
) -> Result<(Completion, bool), AhciError> {
    LAST_SUBMITTED.store(false, Ordering::Relaxed);
    if regs.read(PX_TFD) & (rules::TFD_BSY | rules::TFD_DRQ) != 0 {
        // A device that is not idle before the command: nothing issued,
        // and the rule retires the port as for a timeout.
        return Ok((Completion::Timeout, false));
    }
    let header = list(set) as *mut u32;
    let table = table(set);
    unsafe {
        header.write_volatile(rules::header_dw0(op));
        header.add(1).write_volatile(0);
        header.add(2).write_volatile(table as u32);
        header.add(3).write_volatile((table >> 32) as u32);
    }
    zero(table, 256);
    let cfis = table as *mut u8;
    for (offset, byte) in rules::register_fis(op).iter().enumerate() {
        unsafe { cfis.add(offset).write_volatile(*byte) };
    }
    if let Some(count) = rules::prdt_dbc(op) {
        let prdt = (table + 0x80) as *mut u32;
        unsafe {
            prdt.write_volatile(data as u32);
            prdt.add(1).write_volatile((data >> 32) as u32);
            prdt.add(2).write_volatile(0);
            prdt.add(3).write_volatile(count);
        }
    }
    if link_session_check(regs).is_err() {
        return Ok((Completion::Timeout, false));
    }
    // Inventory is unarmed. Preserve link history across its GPT reads.
    let clear = if crate::storage_scan::requested() {
        !(rules::IS_PCS | rules::IS_PRCS)
    } else {
        u32::MAX
    };
    regs.write(PX_IS, clear);
    // The header, FIS and data must be in memory before the HBA sees CI.
    fence(Ordering::SeqCst);
    // An installer link session is judged as late as software can: after
    // the command table is ready, immediately before CI, and again right
    // after. The caller sees the ended session and retires the port.
    if link_session_check(regs).is_err() {
        return Ok((Completion::Timeout, false));
    }
    let deadline = poll_deadline(COMMAND_TICKS);
    let submitted = match guard {
        Some(guard) => {
            guard.submit(regs)?;
            true
        }
        None => regs.try_write(PX_CI, 1),
    };
    LAST_SUBMITTED.store(submitted, Ordering::Relaxed);
    if !submitted {
        return Ok((Completion::Timeout, false));
    }
    let _ = link_session_check(regs);
    let observed = regs.poll(deadline, |regs| {
        regs.read(PX_CI) & 1 == 0 || regs.read(PX_IS) & rules::IS_TFES != 0
    });
    fence(Ordering::SeqCst);
    if !observed {
        return Ok((Completion::Timeout, submitted));
    }
    let issued_clear = regs.read(PX_CI) & 1 == 0;
    let is = regs.read(PX_IS);
    let tfd = regs.read(PX_TFD);
    let prdbc = unsafe { header.add(1).read_volatile() };
    let completion = rules::judge(op, issued_clear, is, tfd, prdbc);
    if completion == Completion::Done && PRETEND_TIMEOUT.swap(false, Ordering::Relaxed) {
        return Ok((Completion::Timeout, submitted));
    }
    Ok((completion, submitted))
}

/// IDENTIFY's 256 words, from set `set`'s bounce page.
fn identify_words(set: usize) -> [u16; 256] {
    let bytes = bounce(set) as *const u8;
    core::array::from_fn(|index| unsafe {
        u16::from_le_bytes([
            bytes.add(2 * index).read_volatile(),
            bytes.add(2 * index + 1).read_volatile(),
        ])
    })
}

#[derive(Clone, Copy)]
struct Port {
    regs: Regs,
    identity: Identity,
    retired: bool,
    /// Completed writes on this port generation without a subsequent successful flush.
    dirty: bool,
    /// The buffer set this port was given at probe.
    set: usize,
}

static mut PORT: Option<Port> = None;
// Monotonic across withdrawals. A later flush on another port or generation
// cannot discharge a retired disk's obligation.
static WRITE_UNCERTAIN: AtomicBool = AtomicBool::new(false);
static UNFLUSHED: AtomicBool = AtomicBool::new(false);

pub fn writes_complete() -> bool {
    if WRITE_UNCERTAIN.load(Ordering::Relaxed) {
        serial::write(
            "AHCI WRITE UNCERTAIN. The disk may contain a partial write. Inspect it before retrying.\n",
        );
        return false;
    }
    if UNFLUSHED.load(Ordering::Relaxed) {
        serial::write(
            "AHCI FLUSH MISSING. Recent writes may be lost. Inspect the disk before reuse.\n",
        );
        return false;
    }
    true
}
/// Commands completed successfully, FLUSH CACHE EXT among them, and
/// failed commands after which the port recovered.
static mut COMPLETED: u64 = 0;
static mut FLUSHES: u64 = 0;
static mut RECOVERED: u64 = 0;

fn port() -> Option<&'static mut Port> {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe { (*core::ptr::addr_of_mut!(PORT)).as_mut() }
}

/// `(completed commands, completed FLUSH CACHE EXT commands, recoveries)`.
pub fn completed() -> (u64, u64, u64) {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!(COMPLETED)),
            core::ptr::read_volatile(core::ptr::addr_of!(FLUSHES)),
            core::ptr::read_volatile(core::ptr::addr_of!(RECOVERED)),
        )
    }
}

/// Whether the serving port was retired, and whether the buffers were.
pub fn retired() -> (bool, bool) {
    (
        port().is_some_and(|found| found.retired),
        BUFFERS_RETIRED.load(Ordering::Relaxed),
    )
}

/// The selected controller's PCI function, if a port is serving or retired.
pub fn function() -> Option<pci::Function> {
    port().map(|found| found.identity.pci)
}

/// Arms the qualification fixtures (src/ahci_check.rs).
pub fn pretend_timeout() {
    PRETEND_TIMEOUT.store(true, Ordering::Relaxed);
}
pub fn pretend_stuck_stop() {
    PRETEND_STUCK_STOP.store(true, Ordering::Relaxed);
}
pub fn pretend_pending(port: u64) {
    PRETEND_PENDING_PORT.store(port, Ordering::Relaxed);
}
pub fn pretend_decode_off() {
    PRETEND_DECODE_OFF.store(true, Ordering::Relaxed);
}

impl Port {
    /// Runs one command; a failure goes through the recovery rule. With an
    /// installer link session armed, the link is judged before submission
    /// and after completion.
    fn execute(
        &mut self,
        op: Op,
        mut guard: Option<&mut InstallerGuard<'_>>,
    ) -> Result<(), AhciError> {
        if let Some(guard) = guard.as_deref_mut() {
            guard.check(Some(self.identity.pci))?;
        }
        if self.retired {
            return Err(AhciError::Retired);
        }
        link_session_check(&self.regs)?;
        // The read-only build issues IDENTIFY and READ DMA EXT only.
        if !crate::block::WRITES_BUILT && !op.reads_only() {
            return Err(AhciError::ReadOnly);
        }
        if !op.valid() {
            return Err(AhciError::OutOfRange);
        }
        let mutating = matches!(op, Op::Write { .. }) || (guard.is_some() && !op.reads_only());
        let (completion, submitted) = issue(&self.regs, self.set, op, bounce(self.set), guard)?;
        let link_lost = link_session_check(&self.regs).is_err();
        let uncertain =
            submitted && !op.reads_only() && (link_lost || completion != Completion::Done);
        // Port retirement cannot establish a submitted write's media effect.
        if uncertain {
            WRITE_UNCERTAIN.store(true, Ordering::Relaxed);
            serial::hardware_diagnostic(
                format_args!(
                    "AHCI WRITE UNCERTAIN on port {}. A partial write may have reached disk. ABSD will not retry it automatically.\n",
                    self.regs.index,
                ),
                "A disk write may have completed only partly. It will not be retried automatically.\n",
            );
        }
        let error = if link_lost {
            // The command may still own the buffers. Quiesce and retire
            // exactly like a timeout, never restart.
            self.retire_for_link(submitted);
            AhciError::LinkChanged
        } else {
            match completion {
                Completion::Done => {
                    match op {
                        Op::Write { .. } => self.dirty = true,
                        Op::Flush => self.dirty = false,
                        _ => {}
                    }
                    unsafe {
                        *core::ptr::addr_of_mut!(COMPLETED) += 1;
                        if op == Op::Flush {
                            *core::ptr::addr_of_mut!(FLUSHES) += 1;
                        }
                    }
                    return Ok(());
                }
                failed => self.recover(failed, uncertain),
            }
        };
        Err(if mutating && submitted {
            AhciError::WriteUncertain
        } else {
            error
        })
    }

    /// An ended installer link session: retired as the timeout path is
    /// ([`Self::retire_port`]: R1, then the one stop authority's
    /// `AhciRetire` token, in a contain boot R2 and R3 first, and both
    /// engines stopped and bus mastering cleared only with the token),
    /// buffers never reused. Idempotent.
    fn retire_for_link(&mut self, submitted: bool) {
        end_link_session("link-change");
        if self.retired {
            return;
        }
        BUFFERS_RETIRED.store(true, Ordering::Relaxed);
        let (engine, fis) = self.retire_port(None, poll_deadline(STOP_TICKS));
        serial::write("AHCI PORT ");
        serial::decimal(self.regs.index);
        serial::write(" RETIRED after=link-session-ended");
        serial::write(engine_word(engine));
        serial::write(match fis {
            Some(true) => " fis=device-reported",
            Some(false) => " fis=unconfirmed",
            None => " fis=not-attempted",
        });
        serial::write(" buffers=retained");
        if submitted {
            serial::write(" command=outcome-unknown");
        }
        write_bme_readback(self.identity.pci);
    }

    /// R1 (nothing more is issued), then the one stop authority's
    /// `AhciRetire` token, and only inside its closure the engines: command
    /// list, then FIS receive (Codex review r1 #2; before, PxCMD.ST was
    /// cleared before the token was asked for). `prior`: an engine stop
    /// that already ran in a boot with no enforcement, whose answer is
    /// reused. Returns the engine observations and retains unsettled buffers.
    fn retire_port(
        &mut self,
        prior: Option<bool>,
        deadline: PollDeadline,
    ) -> (Option<bool>, Option<bool>) {
        UNFLUSHED.fetch_or(self.dirty, Ordering::Relaxed);
        self.retired = true;
        let (regs, pci) = (self.regs, self.identity.pci);
        let mut engine = prior;
        let mut fis = None;
        let outcome = match crate::contain::stop(Path::AhciRetire, pci) {
            Ok(token) => {
                crate::contain::run(token, pci, || {
                    *engine.get_or_insert_with(|| engine_stop(&regs, deadline))
                        && *fis.insert(regs.stop_fis(deadline))
                })
                .0
            }
            Err(outcome) => outcome,
        };
        rules::retain_unsettled(&BUFFERS_RETIRED, outcome);
        (engine, fis)
    }

    fn recover(&mut self, completion: Completion, uncertain: bool) -> AhciError {
        let regs = self.regs;
        // A submitted write or flush with uncertain outcome also forbids restart.
        let deadline = poll_deadline(STOP_TICKS);
        // Recovery clears PxSERR and may restart the engine: whatever the
        // outcome, the installer's link session cannot be vouched for after
        // it, and an armed session never restarts the engine.
        let armed = LINK_SESSION.load(Ordering::Relaxed) != 0;
        if armed {
            end_link_session("recovery");
        }
        // Codex review r1 #2: under enforcement the port retires and asks
        // for the token before PxCMD is written; the engine stops inside
        // its closure. With no enforcement, the engine stops first and the
        // recovery rule judges as before.
        let (prior, recovery, tfd) =
            match rules::recovery_plan(crate::contain::enforced(self.identity.pci)) {
                rules::RecoveryPlan::RetireUnderToken => (
                    None,
                    Recovery::Retire {
                        buffers_reusable: true,
                    },
                    regs.read(PX_TFD),
                ),
                rules::RecoveryPlan::StopThenJudge => {
                    let stopped = engine_stop(&regs, deadline);
                    let stop = if stopped {
                        regs.write(PX_SERR, u32::MAX);
                        regs.write(PX_IS, u32::MAX);
                        Stop::Confirmed
                    } else {
                        Stop::Failed
                    };
                    let tfd = regs.read(PX_TFD);
                    let recovery = rules::installer_recovery(
                        armed || uncertain,
                        rules::recover(completion, stop, tfd),
                    );
                    (Some(stopped), recovery, tfd)
                }
            };
        match recovery {
            Recovery::Restart => {
                regs.write(PX_CMD, regs.read(PX_CMD) | CMD_ST);
                unsafe { *core::ptr::addr_of_mut!(RECOVERED) += 1 };
                AhciError::Command(completion)
            }
            Recovery::Retire { buffers_reusable } => {
                // R1: nothing more is issued to the port. Then the one stop
                // authority: R2 and R3 (now) in a contain boot, and FIS
                // receive stopped and bus mastering cleared only with its
                // token. Without enforcement, clearing BME is a request
                // followed by readback.
                if crate::contain::active() {
                    BUFFERS_RETIRED.store(true, Ordering::Relaxed);
                }
                let (engine, _) = self.retire_port(prior, deadline);
                if !buffers_reusable {
                    BUFFERS_RETIRED.store(true, Ordering::Relaxed);
                }
                serial::write("AHCI PORT ");
                serial::decimal(regs.index);
                serial::write(" RETIRED after=");
                serial::write(match completion {
                    Completion::Timeout => "timeout",
                    Completion::TaskFile { .. } => "device-error",
                    Completion::ShortTransfer { .. } => "short-transfer",
                    Completion::Done => "done",
                });
                serial::write(" tfd=");
                serial::hex_digits(u64::from(tfd), 8);
                serial::write(engine_word(engine));
                serial::write(if BUFFERS_RETIRED.load(Ordering::Relaxed) {
                    " buffers=retained"
                } else {
                    " buffers=reusable"
                });
                if completion == Completion::Timeout && last_command_submitted() {
                    serial::write(" command=outcome-unknown");
                }
                write_bme_readback(self.identity.pci);
                AhciError::Retired
            }
        }
    }

    fn check(&self, lba: u64, bytes: usize) -> Result<u32, AhciError> {
        let sectors = crate::block::transfer_sectors(bytes).map_err(|_| AhciError::OutOfRange)?;
        let end = lba
            .checked_add(sectors as u64)
            .ok_or(AhciError::OutOfRange)?;
        if end > self.identity.sectors {
            return Err(AhciError::OutOfRange);
        }
        Ok(sectors as u32)
    }
}

fn out_function(function: pci::Function) {
    serial::hex_digits(u64::from(function.bus), 2);
    serial::write(":");
    serial::hex_digits(u64::from(function.device), 2);
    serial::write(".");
    serial::hex_digits(u64::from(function.function), 1);
}

fn report_controller_refusal(function: pci::Function, reason: &str) {
    serial::write("AHCI CONTROLLER pci=");
    out_function(function);
    serial::write(" REFUSED ");
    serial::write(reason);
    serial::write("\n");
}

fn note_controller_refusal(refusals: &mut Refusals, function: pci::Function, reason: &'static str) {
    refusals.record(
        "ahci",
        function,
        Cause::Controller(DriverRefusal::AhciController(reason)),
    );
}

fn note_probe_error(refusals: &mut Refusals, function: pci::Function, error: &AhciError) {
    if let AhciError::Refused(reason) = *error {
        refusals.record(
            "ahci",
            function,
            Cause::Controller(DriverRefusal::Ahci(reason)),
        );
    }
}

fn quoted(bytes: &[u8]) {
    serial::write("\"");
    for &byte in bytes {
        serial::byte_out(if (0x20..0x7f).contains(&byte) && byte != b'"' {
            byte
        } else {
            b'?'
        });
    }
    serial::write("\"");
}

fn copy(field: &[u8], into: &mut [u8]) -> usize {
    let length = field.len().min(into.len());
    into[..length].copy_from_slice(&field[..length]);
    length
}

/// The gates every probe passes first: no port held, buffers not retired,
/// and the boot is one that may take a controller over: a `dma-contain`
/// boot (the seam decides), the virtual development profile (`dev-vm` and
/// the hypervisor bit, never the bit alone: review R2-B1), an AMD-Vi
/// test boot under QEMU, whose own enforcement domain holds the device, or
/// (`planner_bound`) a controller the binding planner bound in this boot:
/// the explicit experimental route, `dma-experimental` with the exact
/// function selected (owner ruling 2026-12-04, P2). That route rests on the
/// planner's class match and this driver's own admission in `controller`
/// (RAID and non-AHCI refusals), never on an emulated identity.
fn probe_gates(
    planner_bound: bool,
    at: Option<pci::Function>,
    refusals: &mut Refusals,
) -> Result<(), AhciError> {
    crate::kernel_lock::assert_bsp_device_access();
    if port().is_some() || BUFFERS_RETIRED.load(Ordering::Relaxed) {
        return Err(AhciError::Retired);
    }
    // CPUID.1:ECX bit 31, "hypervisor present".
    let in_vm = core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0;
    // In a `dma-contain` boot the seam decides: no live domain, no arm.
    let admitted = crate::contain::active()
        || crate::bind::development_profile()
        || planner_bound
        || (crate::dma::enforced() && in_vm);
    if !storage::ahci_probe_admitted(admitted, at, &mut refusals.0) {
        return Err(AhciError::Refused(Refusal::OutsideVm));
    }
    Ok(())
}

fn ahci_class(function: pci::Function) -> bool {
    let value = pci::read32(function, 0x08);
    let (class_code, subclass) = ((value >> 24) as u8, (value >> 16) as u8);
    class_code == CLASS_MASS_STORAGE && (subclass == SUBCLASS_RAID || subclass == SUBCLASS_SATA)
}

static mut LAST_DISK: Option<(Identity, bool)> = None;

/// The last disk IDENTIFY answered, and whether it was the selected one.
pub fn last_disk() -> Option<(Identity, bool)> {
    unsafe { *core::ptr::addr_of!(LAST_DISK) }
}

/// Whether the last command issued actually reached PxCI: `issue` can time
/// out before that, and a retirement then proves nothing about a denial.
static LAST_SUBMITTED: AtomicBool = AtomicBool::new(false);

pub fn last_command_submitted() -> bool {
    LAST_SUBMITTED.load(Ordering::Relaxed)
}

/// Retires the buffers for the boot: the surface stays exposed.
pub fn retire_buffers() {
    BUFFERS_RETIRED.store(true, Ordering::Relaxed);
}

/// The `dma-contain` entry: only the named function, on buffer set 0. A
/// failure after the surface was exposed retires it for the boot.
pub fn probe_contained(
    function: pci::Function,
    selection: Selection,
    refusals: &mut Refusals,
) -> Result<Identity, AhciError> {
    let as_found = pci::bus_master(function);
    let result = probe_function_observing(function, selection, 0, refusals);
    if result.is_err() {
        // Only what the driver could have set itself (Codex bind-migrate
        // r4, high 4), and only through the one stop authority: after
        // exposure its R2 and R3 run first, and the bit is cleared only
        // with its token.
        if rules::contained_cleanup_clears(
            as_found,
            crate::contain::exposed(Driver::Ahci),
            pci::bus_master(function),
        ) {
            probe_fence(function, false);
        }
        if crate::contain::exposed(Driver::Ahci) {
            BUFFERS_RETIRED.store(true, Ordering::Relaxed);
            crate::contain::retire(Driver::Ahci);
        }
    }
    result
}

/// Finds the selected disk and makes its port the block device.
pub fn probe(selection: Selection) -> Result<Identity, AhciError> {
    probe_observing(selection, &mut Refusals::default())
}

pub fn probe_observing(
    selection: Selection,
    refusals: &mut Refusals,
) -> Result<Identity, AhciError> {
    // The planner decides first (docs/GENERIC-X86.md, "Migration"), before
    // any gate, claim or read of a controller: the emulated controller
    // under `dev-vm`, a controller exactly selected under
    // `dma-experimental` where no backend can contain it, any other only
    // inside a live domain (a `dma-contain` boot, which takes the named
    // function through `probe_contained`).
    // A `dma-contain` boot asks too (Codex r5 blocking 1): without an AHCI
    // target the driver is refused here, before any claim.
    let preferred = match refusals.choose(dma_policy::AHCI_BLOCK.owner) {
        absd_kernel::bind_admit::Choice::Refused => {
            return Err(AhciError::Refused(Refusal::Binding));
        }
        absd_kernel::bind_admit::Choice::Absent => return Err(AhciError::Absent),
        absd_kernel::bind_admit::Choice::Bind(function) => Some(function),
        absd_kernel::bind_admit::Choice::Today => None,
    };
    probe_gates(preferred.is_some(), None, refusals)?;
    let mut functions: [Option<pci::Function>; 8] = [None; 8];
    let mut count = 0usize;
    pci::each(|function| {
        if ahci_class(function) && count < functions.len() {
            functions[count] = Some(function);
            count += 1;
        }
    });
    if count == 0 {
        return Err(AhciError::Absent);
    }
    let mut eligible = 0u32;
    if let Some(identity) = storage::search_ahci_controllers(
        functions[..count].iter().flatten().copied(),
        preferred,
        &mut refusals.0,
        |function| {
            let before = eligible;
            let mut candidate = Refusals::default();
            let result = controller(function, selection, 0, &mut eligible, &mut candidate, None)
                .inspect_err(|error| note_probe_error(&mut candidate, function, error));
            (result, eligible > before, candidate.0)
        },
    )? {
        return Ok(identity);
    }
    Err(AhciError::Refused(if eligible == 0 {
        Refusal::NoController
    } else {
        Refusal::NotFound
    }))
}

/// [`probe`] for exactly one PCI function on buffer set `set` (the AMD-Vi
/// boot, #123): the same gates, eligibility, takeover and port search, and
/// no other function is looked at. A set above 0 re-probes a controller
/// this backend already claimed (a restart after a revocation, whose
/// withdrawal released the port but not the claim).
pub fn probe_function(
    function: pci::Function,
    selection: Selection,
    set: usize,
) -> Result<Identity, AhciError> {
    probe_function_observing(function, selection, set, &mut Refusals::default())
}

fn probe_function_observing(
    function: pci::Function,
    selection: Selection,
    set: usize,
    refusals: &mut Refusals,
) -> Result<Identity, AhciError> {
    if set >= DMA_SETS {
        return Err(AhciError::OutOfRange);
    }
    probe_gates(false, Some(function), refusals)?;
    if !ahci_class(function) {
        return Err(AhciError::Absent);
    }
    let mut eligible = 0u32;
    match controller(function, selection, set, &mut eligible, refusals, None)
        .inspect_err(|error| note_probe_error(refusals, function, error))?
    {
        Some(identity) => Ok(identity),
        None => Err(AhciError::Refused(if eligible == 0 {
            Refusal::NoController
        } else {
            Refusal::NotFound
        })),
    }
}

/// One controller, on buffer set `set`: Some when the selected disk is on
/// it, None to go on to the next one, Err to end the probe (a refused disk,
/// or a port whose engine was not shown stopped).
fn controller(
    function: pci::Function,
    selection: Selection,
    set: usize,
    eligible: &mut u32,
    refusals: &mut Refusals,
    mut inventory: Option<&mut crate::storage_scan::Inventory>,
) -> Result<Option<Identity>, AhciError> {
    let refuse_controller = |refusals: &mut Refusals, reason| {
        note_controller_refusal(refusals, function, reason);
        report_controller_refusal(function, reason);
        crate::contain::note_disk_refusal(function, Some("ahci"), format_args!("{reason}"));
    };
    let value = pci::read32(function, 0x08);
    let (subclass, interface) = ((value >> 16) as u8, (value >> 8) as u8);
    let (vendor, device) = pci::ids(function);
    if subclass == SUBCLASS_RAID || RST_RAID_IDS.contains(&(vendor, device)) {
        refuse_controller(refusals, "mode=raid: firmware RAID owns these disks");
        return Ok(None);
    }
    if interface != INTERFACE_AHCI {
        refuse_controller(refusals, "mode=sata-non-ahci");
        return Ok(None);
    }
    // Outside a `dma-contain` boot the binding planner decides (it printed
    // each refusal in `probe`): the emulated controller under `dev-vm`, no
    // other. The AMD-Vi test boots, which the planner does not decide,
    // take over only QEMU's emulated controller (configuration reads only).
    // A `dma-contain` boot judges identity in device scope instead, and
    // takes only the named function.
    if crate::contain::active() {
        // The exact function the operator holds, asked before the claim.
        if !crate::bind::binds(dma_policy::AHCI_BLOCK.owner, function) {
            refusals.binding(
                "ahci",
                function,
                absd_kernel::bind_admit::Why::NotContainTarget,
            );
            report_controller_refusal(function, "not the function dma-contain names");
            return Ok(None);
        }
    } else if crate::dma::enforced() {
        if !rules::emulated_controller(vendor, device, pci::read32(function, 0x2c)) {
            refuse_controller(
                refusals,
                "not QEMU's emulated controller: no takeover before AMD-Vi containment",
            );
            return Ok(None);
        }
    } else if !crate::bind::binds(dma_policy::AHCI_BLOCK.owner, function) {
        // This is an alternative to the controller the planner selected.
        report_controller_refusal(function, "not bound by the binding planner");
        return Ok(None);
    }
    match pci::claim(function, "ahci") {
        Ok(()) => {}
        // A restart on a later set: this backend already owns it.
        Err(pci::ClaimError::Owned("ahci")) if set > 0 => {}
        Err(_) => {
            refuse_controller(refusals, "claim: another driver owns it");
            return Ok(None);
        }
    }
    let Ok(bar) = pci::memory_bar(function, ABAR) else {
        refuse_controller(refusals, "ABAR (BAR5) is not an assigned memory BAR");
        return Ok(None);
    };
    // No BAR sizing yet: sizing writes configuration space, and nothing is
    // written before the controller is shown eligible. The mapping covers
    // the register span of 32 ports; eligibility reads only the ports
    // CAP.NP declares, which the ABAR covers by the AHCI specification, and
    // the aperture is sized and checked once the takeover starts.
    let Ok(registers) = mmio::map(bar, ABAR_SPAN, mmio::Cache::Uncached) else {
        refuse_controller(refusals, "ABAR could not be mapped");
        return Ok(None);
    };
    // Eligibility for exclusive takeover, by configuration and register
    // reads only (no INTx mask, bus mastering as found): no configuration or
    // AHCI register write until every check below has passed. A controller refused here keeps its PCI
    // command and port state as found; the refusal line reports the writes
    // counted since the checks began.
    let config_before = pci::config_writes();
    let ahci_before = AHCI_WRITES.load(Ordering::Relaxed);
    // Memory decoding off means turning it on, a configuration write, before
    // the controller could be shown eligible: refused instead.
    let decoding =
        pci::memory_enabled(function) && !PRETEND_DECODE_OFF.swap(false, Ordering::Relaxed);
    let mut refuse = |reason| {
        note_controller_refusal(refusals, function, reason);
        serial::write("AHCI CONTROLLER pci=");
        out_function(function);
        serial::write(" REFUSED ");
        serial::write(reason);
        serial::write(" command=");
        serial::hex_digits(u64::from(pci::read32(function, 0x04) & 0xffff), 4);
        serial::write(" pci_config_writes=");
        serial::decimal(pci::config_writes() - config_before);
        serial::write(" ahci_register_writes=");
        serial::decimal(AHCI_WRITES.load(Ordering::Relaxed) - ahci_before);
        serial::write(" (left as found)\n");
    };
    if !decoding {
        serial::hardware_notice(format_args!(
            "SATA controller {:02x}:{:02x}.{} unavailable. Register access is disabled.\n",
            function.bus, function.device, function.function
        ));
        refuse("memory decoding off: enabling it would write before eligibility");
        return Ok(None);
    }
    let read =
        |offset: u64| unsafe { core::ptr::read_volatile((registers + offset) as *const u32) };
    let cap = read(REG_CAP);
    if read(REG_CAP2) & CAP2_BOH != 0 && read(REG_BOHC) & BOHC_BOS != 0 {
        serial::hardware_notice(format_args!(
            "Firmware still owns SATA controller {:02x}:{:02x}.{}. Left unchanged.\n",
            function.bus, function.device, function.function
        ));
        refuse("firmware owns the HBA (BOHC.BOS)");
        return Ok(None);
    }
    if read(REG_GHC) & GHC_AE == 0 {
        refuse("firmware left AHCI mode off (GHC.AE=0)");
        return Ok(None);
    }
    if cap & CAP_S64A == 0 && (0..PAGE_SETS).any(|at| dma_pages(at).iter().any(|a| a >> 32 != 0)) {
        refuse("no 64-bit addressing (CAP.S64A) for the buffers");
        return Ok(None);
    }
    let pi = read(REG_PI);
    let ports = u64::from((cap & 0x1f) + 1);
    // Every implemented port must be one CAP.NP declares: a PI bit beyond it
    // is geometry this backend cannot vouch for, so nothing is read there.
    if ports < 32 && pi >> ports != 0 {
        refuse("ports implemented beyond CAP.NP");
        return Ok(None);
    }
    let implemented = |index: u64| pi & (1 << index) != 0;
    let fixture = PRETEND_PENDING_PORT.swap(u64::MAX, Ordering::Relaxed);
    for index in (0..MAX_PORTS).filter(|&index| implemented(index)) {
        let regs = Regs {
            function,
            registers,
            index,
        };
        let (ci, sact) = (regs.read(PX_CI), regs.read(PX_SACT));
        let state = if index == fixture {
            rules::PortState::Pending
        } else {
            rules::port_state(regs.read(PX_CMD), ci, sact)
        };
        if state == rules::PortState::Pending {
            serial::write("AHCI PORT ");
            serial::decimal(index);
            serial::write(" PENDING ci=");
            serial::hex_digits(u64::from(ci), 8);
            serial::write(" sact=");
            serial::hex_digits(u64::from(sact), 8);
            serial::write(if index == fixture {
                " fixture=pretend-pending\n"
            } else {
                "\n"
            });
            serial::hardware_notice(format_args!(
                "SATA controller {:02x}:{:02x}.{} left unchanged. Port {index} has pending commands.\n",
                function.bus, function.device, function.function
            ));
            refuse("a port is not idle: no exclusive takeover");
            return Ok(None);
        }
    }
    // Eligible: request BME clear and read it back, then mask INTx.
    // Request stops for idle engines that firmware left running.
    // ABSD has exclusive ownership after the controller is taken.
    let inherited = pci::bus_master(function);
    // Design section 5, steps 1 to 3: scope, bus mastering clear with the
    // DTE still blocked, ordering corrected.
    if crate::contain::active()
        && let Err(reason) = crate::contain::take_result(Driver::Ahci, function)
    {
        refusals.record("ahci", function, Cause::Containment(reason));
        report_controller_refusal(function, "contain: not taken");
        return Ok(None);
    }
    if !cfg!(absd_mutant_contain_skip_bme_clear) {
        pci::disable_dma(function);
    }
    if pci::bus_master(function) && !cfg!(absd_mutant_contain_skip_bme_clear) {
        refuse_controller(refusals, "bme-clear=requested bme-readback=on");
        return Ok(None);
    }
    if inherited {
        serial::write("AHCI CONTROLLER pci=");
        out_function(function);
        serial::write(" TAKEOVER inherited-bme=on");
        if !cfg!(absd_mutant_contain_skip_bme_clear) {
            serial::write(" bme-clear=requested");
        }
        write_bme_readback(function);
    }
    // The aperture must hold every implemented port's registers.
    let size = pci::memory_bar_size(function, ABAR).unwrap_or(0);
    let last = u64::from(31 - pi.leading_zeros().min(31));
    if pi == 0 || size < PORT_BASE + (last + 1) * PORT_STRIDE {
        refuse_controller(
            refusals,
            "ABAR does not cover every implemented port after BME readback",
        );
        return Ok(None);
    }
    pci::enable_memory(function);
    for index in (0..MAX_PORTS).filter(|&index| implemented(index)) {
        let regs = Regs {
            function,
            registers,
            index,
        };
        let cmd = regs.read(PX_CMD);
        if rules::port_state(cmd, regs.read(PX_CI), regs.read(PX_SACT)) != rules::PortState::Running
        {
            continue;
        }
        if !regs.stop_engines(poll_deadline(STOP_TICKS)) {
            refuse_controller(refusals, "a port's idle engine stop unconfirmed (CR/FR)");
            crate::contain::stop_incomplete();
            return Ok(None);
        }
        serial::write("AHCI PORT ");
        serial::decimal(index);
        serial::write(" TAKEOVER stop=requested engines=device-reported-stopped inherited-cmd=");
        serial::hex_digits(u64::from(cmd), 8);
        serial::write("\n");
    }
    if inventory.is_some() {
        let Some(slot) = crate::amdvi_hw::contain::storage_slot(function) else {
            refuse_controller(refusals, "unregistered inventory controller");
            return Ok(None);
        };
        // BSP only, after BAR sizing and PI bounds, before any grants.
        unsafe {
            (*core::ptr::addr_of_mut!(INVENTORY))[slot] = Some(InventoryWindow {
                function,
                bar,
                registers,
                pi,
            });
        }
    }
    *eligible += 1;
    // The candidate ports, by register reads only (PxSSTS, PxFBS, PxSIG; no
    // DMA): under enforcement each gets its own set inside the grant (C19),
    // as many as the grant holds when this probe builds it, one when another
    // session's grant holds only the probe's set.
    let inventory_probe = inventory.is_some();
    let candidate = |index: u64| {
        let regs = Regs {
            function,
            registers,
            index,
        };
        rules::probe_link(
            regs.read(PX_SSTS),
            regs.read(PX_FBS) & FBS_EN != 0,
            regs.read(PX_SIG),
            inventory_probe,
        )
    };
    let candidates = (0..MAX_PORTS)
        .filter(|&index| implemented(index) && candidate(index))
        .count();
    let enforced = inventory_probe || crate::contain::enforced(function);
    let capacity = if inventory_probe || crate::contain::active() {
        rules::PORT_SETS
    } else {
        1
    };
    let mut sets = if enforced {
        rules::PortSets::enforced(candidates, capacity)
    } else {
        rules::PortSets::Unenforced(&UNENFORCED_RESERVED)
    };
    // Steps 4 to 6: the surface is zeroed statics no device has reached, so
    // the grant follows. Exposed from here for the rest of the boot.
    if crate::contain::active() {
        let mut grant = [(0, amdvi::Perm::READ); amdvi::MAX_GRANT];
        let mut len = 0;
        for own in 0..sets.granted() {
            let pages = dma_pages(port_set(set, rules::PortSet::Own(own)));
            for (at, &page) in pages.iter().enumerate() {
                grant[len] = (page, amdvi::AHCI_ROLES[at].1);
                len += 1;
            }
        }
        if let Err(reason) = crate::contain::expose_result(Driver::Ahci, function, &grant[..len])
            .and_then(|()| crate::contain::admit_result(Driver::Ahci, function))
        {
            refusals.record("ahci", function, Cause::Containment(reason));
            report_controller_refusal(function, "contain: not granted");
            return Ok(None);
        }
    }
    if let Err(refused) = crate::dma::arm(function, &dma_policy::AHCI_BLOCK) {
        refusals.dma("ahci", function, refused.reason);
        serial::write("AHCI DMA REFUSED state=");
        serial::write(refused.state.name());
        serial::write("\n");
        return Ok(None);
    }
    let ports = (0..MAX_PORTS)
        .filter(|&index| implemented(index) && candidate(index))
        .map(|index| index as u8);
    let mut outcome: Result<Option<Identity>, AhciError> = Ok(None);
    let walk = rules::walk(ports, &mut sets, |port, own| {
        let regs = Regs {
            function,
            registers,
            index: u64::from(port),
        };
        let on = port_set(set, own);
        let attempt = port_candidate(function, vendor, device, regs, selection, on, enforced);
        if matches!(attempt, Candidate::NotSelected(_))
            && let Some(list) = inventory.as_deref_mut()
        {
            let (mut identity, _) = last_disk().expect("successful identify");
            let admitted = rules::admit_device(&identify_words(on));
            if admitted.is_ok() {
                identity.writable = crate::block::WRITES_BUILT;
                let candidate = CandidatePort { regs, set: on };
                list.inspect(
                    identity,
                    crate::storage_scan::Route::Sata(candidate),
                    |lba, bytes| candidate.read(lba, bytes, identity.sectors),
                );
            } else {
                if matches!(admitted, Err(rules::DeviceRefusal::SectorSize(_))) {
                    list.reject_format();
                }
                serial::write(
                    "Skipped a SATA disk because ABSD could not identify it or use its format.\n",
                );
            }
        }
        // An unrelated failed IDENTIFY can be skipped only under
        // the same per-port release and fresh-set rules as a non-match.
        let attempt = match attempt {
            Candidate::Ended {
                held: Some(saved),
                error: None,
            } if inventory_probe => Candidate::NotSelected(saved),
            Candidate::Ended {
                held: Some(saved),
                error: Some(AhciError::Retired),
            } if inventory.as_ref().is_some_and(|list| list.finding_root()) => {
                serial::write("Root scan skipped failed IDENTIFY on port ");
                serial::decimal(regs.index);
                serial::write("\n");
                Candidate::NotSelected(saved)
            }
            other => other,
        };
        match attempt {
            Candidate::Kept(identity) => {
                outcome = Ok(Some(identity));
                rules::PortTry::Kept
            }
            Candidate::Released => rules::PortTry::Released,
            // Under enforcement, a port that is not the selected disk: its
            // engines stop under the candidate release, which only a port
            // on its own set gets (C19); the set stays granted and retained,
            // and the next port runs on its own.
            Candidate::NotSelected(saved) if crate::storage_scan::direct() => {
                // Own set, no domain to revoke. Never reuse the set, and
                // never proceed past an unconfirmed engine or FIS stop.
                if rules::candidate_release(own).is_some()
                    && release(&regs, saved) == Stop::Confirmed
                {
                    rules::PortTry::Released
                } else {
                    crate::contain::stop_incomplete();
                    BUFFERS_RETIRED.store(true, Ordering::Relaxed);
                    outcome = Err(AhciError::Retired);
                    rules::PortTry::Ended
                }
            }
            Candidate::NotSelected(saved) => match rules::candidate_release(own)
                .and_then(|permit| crate::contain::port_stop(function, permit))
            {
                // Codex review r2 (b): the port's engines stop only under
                // the stop authority's port permission (live custody, its
                // own set), and the next port runs only on a confirmed stop.
                Some((permit, own_set)) => {
                    if release_candidate(function, &regs, saved, permit, own_set) {
                        rules::PortTry::Released
                    } else {
                        // Codex review r2 (e): no RELEASED line; the port
                        // still points at its set, and the function ends
                        // through the authority.
                        BUFFERS_RETIRED.store(true, Ordering::Relaxed);
                        probe_fence(function, false);
                        outcome = Err(AhciError::Retired);
                        rules::PortTry::Ended
                    }
                }
                None => {
                    probe_end(function, Some((regs, saved)), false);
                    rules::PortTry::Ended
                }
            },
            Candidate::Fenced(error) => {
                outcome = Err(error);
                rules::PortTry::Ended
            }
            Candidate::Ended { error, held } => {
                // A refusal or a failed stop: the port's engines stop only
                // inside the stop authority's closure, then bus mastering;
                // nothing is restarted.
                probe_end(function, held.map(|saved| (regs, saved)), false);
                if let Some(error) = error {
                    outcome = Err(error);
                }
                rules::PortTry::Ended
            }
        }
    });
    match walk {
        rules::Walk::Kept { .. } | rules::Walk::Ended { .. } => outcome,
        rules::Walk::Exhausted { port } => {
            // Real exhaustion: the grant holds no set for this port. It and
            // every later port are not tried, and no earlier port's pages
            // are reused: the probe refuses.
            serial::write("AHCI PROBE ENDS port=");
            serial::decimal(u64::from(port));
            if enforced {
                serial::write(" reason=no-set-left sets=");
                serial::decimal(sets.granted() as u64);
            } else {
                serial::write(" reason=dma-retained-budget-exhausted sets=");
                serial::decimal(rules::UNENFORCED_PORT_SETS as u64);
            }
            serial::write(" next-port=not-tried pages=not-reused\n");
            probe_fence(function, true);
            if enforced {
                note_controller_refusal(refusals, function, "no-set-left");
                Ok(None)
            } else {
                Err(AhciError::Refused(Refusal::DmaRetainedBudgetExhausted))
            }
        }
        rules::Walk::NoneKept => {
            // Every port was released with its engines shown stopped.
            if inventory.is_none() {
                probe_fence(function, true);
            }
            Ok(None)
        }
    }
}

/// A probe that fails after the controller was armed: Bus Master Enable
/// through the one stop authority (`contain::stop`, path
/// `ahci-probe-failure`). `idle`: every port's engines were shown stopped.
/// Refused, nothing is written and the buffers stay retired.
fn probe_fence(function: pci::Function, idle: bool) {
    probe_end(function, None, idle);
}

/// [`probe_fence`] for a port still pointed at the probe's set (`held`):
/// its engines are stopped and the firmware's bases written back only
/// inside the stop authority's closure (Codex review r1 #2), and that
/// release is the device's answer.
fn probe_end(function: pci::Function, held: Option<(Regs, Saved)>, idle: bool) {
    match crate::contain::stop(Path::AhciProbeFailure, function) {
        Ok(token) => {
            let _ = crate::contain::run(token, function, || match held {
                Some((regs, saved)) => release(&regs, saved) == Stop::Confirmed,
                None => idle,
            });
        }
        Err(_) => BUFFERS_RETIRED.store(true, Ordering::Relaxed),
    }
}

/// Stops a candidate port that is not kept and writes the firmware's state
/// back, under the stop authority's [`authority::PortStop`] (Codex review
/// r2 (b)): live custody, the port on its own set, which stays granted and
/// retained. Returns whether the next port may run: the device confirmed
/// both engines stopped and the custody still holds. Only then is the port
/// recorded RELEASED (Codex review r2 (e)); a failed stop leaves the bases
/// on that set and says so.
fn release_candidate(
    function: pci::Function,
    regs: &Regs,
    saved: Saved,
    permit: authority::PortStop,
    own_set: usize,
) -> bool {
    let (halted, next) =
        crate::contain::run_port(permit, function, || release(regs, saved) == Stop::Confirmed);
    serial::write("AHCI PORT ");
    serial::decimal(regs.index);
    if rules::release_recorded(next) {
        serial::write(" RELEASED reason=not-selected set=own-");
        serial::decimal(own_set as u64);
        serial::write(" stop=confirmed basis=live-custody pages=retained\n");
    } else {
        serial::write(" NOT-RELEASED reason=not-selected ");
        serial::write(rules::not_released_words(halted));
        serial::write(" pages=retained\n");
    }
    next
}

/// What one port's IDENTIFY left.
enum Candidate {
    /// The selected, admissible disk: the port is kept.
    Kept(Identity),
    /// Released with engines reporting stopped (unenforced only). This
    /// port's set stays reserved when the walk advances.
    Released,
    /// Under enforcement, not the selected disk: still pointed at its set,
    /// for the caller to stop under a [`rules::CandidateRelease`].
    NotSelected(Saved),
    /// Bus mastering already fenced (`stage_failed`): the probe ends.
    Fenced(AhciError),
    /// The probe ends: with `error`, or (`None`) with no disk. `held`: the
    /// port is still pointed at the set and is released by the caller under
    /// the stop authority's token.
    Ended {
        error: Option<AhciError>,
        held: Option<Saved>,
    },
}

/// IDENTIFY on one port; keeps the port when its serial is the selected
/// one and the disk is admissible. Otherwise, with no enforcement, it
/// releases the port; under enforcement it hands the port back still held
/// (`Candidate::Ended`), for the caller to release under the token.
fn port_candidate(
    function: pci::Function,
    vendor: u16,
    device: u16,
    regs: Regs,
    selection: Selection,
    set: usize,
    enforced: bool,
) -> Candidate {
    let local = selection.installed && local_controller(function, vendor, device);
    if local && !enforced {
        serial::write(
            "AHCI RECOVERY DEGRADED no IOMMU reported. Controller uncontained. DMA isolation unavailable.\n",
        );
        serial::quiet_notice("Disk running without memory protection for this controller.\n");
    }
    let fixture = cfg!(feature = "lifecycle-qemu-fixture")
        && crate::bind::development_profile()
        && rules::emulated_controller(vendor, device, pci::read32(function, 0x2c))
        && selection.serial == b"ABSD-LIFE-TEST";
    let attempt = absd_kernel::storage_fence::attempt_reset(local, || occupied_ports(regs));
    if local && !attempt {
        serial::write("AHCI RECOVERY REFUSED ambiguous ports before reset\n");
    }
    let (saved, reset_checked) = match acquire(&regs, set, enforced, true, attempt) {
        Ok(saved) => saved,
        Err(Acquire::Running) => {
            return Candidate::Ended {
                error: Some(AhciError::Retired),
                held: None,
            };
        }
        Err(Acquire::StopFailed) => {
            stage_failed(function, regs.index, "engine did not stop before IDENTIFY");
            return Candidate::Fenced(AhciError::Retired);
        }
        Err(Acquire::NoSignature(saved)) => {
            serial::write("AHCI ");
            out_function(function);
            serial::write(" port ");
            serial::decimal(regs.index);
            serial::write(": no usable ATA device signature, skipped.\n");
            return Candidate::Ended {
                error: None,
                held: Some(saved),
            };
        }
        Err(Acquire::Busy(saved)) if enforced => {
            // ST is still clear. The inventory caller retains the set
            // until the same checked stop used for NoSignature succeeds.
            serial::write("AHCI ");
            out_function(function);
            serial::write(" port ");
            serial::decimal(regs.index);
            serial::write(": drive stayed busy before IDENTIFY, skipped.\n");
            return Candidate::Ended {
                error: None,
                held: Some(saved),
            };
        }
        Err(Acquire::Busy(saved)) => match release(&regs, saved) {
            Stop::Confirmed => return Candidate::Released,
            Stop::Failed => {
                stage_failed(
                    function,
                    regs.index,
                    "engine did not stop after a busy device",
                );
                return Candidate::Fenced(AhciError::Retired);
            }
        },
    };
    let (completion, _) =
        issue(&regs, set, Op::Identify, bounce(set), None).expect("unguarded probe");
    // Under enforcement the port is never released here: the caller ends
    // it inside the stop authority's closure (Codex review r1 #2).
    let finish = |result: Result<(), AhciError>| {
        if enforced {
            return Candidate::Ended {
                error: result.err(),
                held: Some(saved),
            };
        }
        match release(&regs, saved) {
            Stop::Confirmed => match result {
                Ok(()) => Candidate::Released,
                Err(error) => Candidate::Ended {
                    error: Some(error),
                    held: None,
                },
            },
            Stop::Failed => {
                stage_failed(function, regs.index, "engine did not stop after IDENTIFY");
                Candidate::Fenced(AhciError::Retired)
            }
        }
    };
    if completion != Completion::Done {
        if completion == Completion::Timeout && last_command_submitted() {
            serial::write("AHCI PORT ");
            serial::decimal(regs.index);
            serial::write(" IDENTIFY command=outcome-unknown buffers=retained\n");
        }
        // Under containment a failure ends the surface. Otherwise another
        // port can try only on a fresh set from the boot budget.
        if enforced {
            return finish(Err(AhciError::Retired));
        }
        return finish(Ok(()));
    }
    let words = identify_words(set);
    let (model, serial_number, _) = facts::ata_identify_strings(&words);
    let mut identity = Identity {
        pci: function,
        vendor,
        device,
        port: regs.index as u8,
        namespace: None,
        serial: [0; 20],
        serial_length: 0,
        model: [0; 40],
        model_length: 0,
        sectors: facts::ata_identify_sectors(&words),
        writable: selection.writable,
        reset_checked,
        fixture_reset: fixture,
    };
    identity.serial_length = copy(rules::trim(serial_number), &mut identity.serial);
    identity.model_length = copy(model, &mut identity.model);
    let selected = rules::serial_matches(identity.serial(), selection.serial);
    // For the contain summary: the disk is what the operator needs to read off
    // the screen to select it.
    unsafe { *core::ptr::addr_of_mut!(LAST_DISK) = Some((identity, selected)) };
    serial::write("AHCI DISK pci=");
    out_function(function);
    serial::write(" port=");
    serial::decimal(regs.index);
    serial::write(" serial=");
    quoted(identity.serial());
    serial::write(" model=");
    quoted(identity.model());
    serial::write(if selected {
        " selected=yes\n"
    } else {
        " selected=no\n"
    });
    if !selected {
        if enforced {
            return Candidate::NotSelected(saved);
        }
        return finish(Ok(()));
    }
    if selection.writable
        && !(local && uncontained_controller(function))
        && !rules::write_admitted(identity.model(), crate::contain::exposed(Driver::Ahci))
    {
        return finish(Err(AhciError::Refused(Refusal::WriteNotEmulated)));
    }
    match rules::admit_device(&words) {
        Ok(sectors) => identity.sectors = sectors,
        Err(refusal) => return finish(Err(AhciError::Refused(Refusal::Device(refusal)))),
    }
    unsafe {
        *core::ptr::addr_of_mut!(PORT) = Some(Port {
            regs,
            identity,
            retired: false,
            dirty: false,
            set,
        });
    }
    Candidate::Kept(identity)
}

/// Fail closed: bus mastering off before the line is printed; the probe
/// then ends without a backend.
fn stage_failed(function: pci::Function, index: u64, stage: &str) {
    probe_fence(function, false);
    serial::write("AHCI PORT ");
    serial::decimal(index);
    serial::write(" FAILED ");
    serial::write(stage);
    // Codex review r2 (e): the bit as read back, not as hoped for.
    serial::write(rules::fence_record(pci::bus_master(function)));
    serial::write(if BUFFERS_RETIRED.load(Ordering::Relaxed) {
        ", buffers retired\n"
    } else {
        ", bases untouched\n"
    });
}

/// A proving read failed before the block backend became available. The
/// port retires through the stop authority and no backend is published.
/// The PCI claim stays held, and any unsettled buffers stay retained.
pub fn withdraw_failed_probe() {
    withdraw_port("first-read", Path::AhciWithdraw);
}

/// The maintenance target's retirement (`block::released`): its last live
/// handle is gone, so the port is stopped and the containment retired, as
/// for a failed probe, under its own name.
pub fn withdraw_retired_target() {
    withdraw_port("retired", Path::AhciWithdraw);
}

/// A bare serving port has no containment operator to end it. Already
/// retired ports keep their first receipt, even when that stop failed.
pub fn shutdown() {
    if !crate::contain::active() {
        withdraw_port("exit", Path::AhciExit);
    }
}

/// The native installer's verdict: whatever it is, the port is stopped and
/// bus mastering is off before the boot halts (Igner install plan section 5:
/// a link change between commands, or any verdict, retires the port). The
/// stop is the withdrawal's, through the one stop authority's token.
pub fn withdraw_installer_port() {
    end_link_session("verdict");
    withdraw_port("installer-verdict", Path::AhciWithdraw);
}

/// R1 (the port retired: nothing more is issued), then the one stop
/// authority: in a contain boot R2 and R3 complete before anything touches
/// the controller (audit #1: before, the engines stopped right after
/// `retire`, ahead of R3), and the engines and bus mastering are stopped
/// only with its token.
fn withdraw_port(reason: &str, path: Path) {
    let Some(found) = port() else {
        return;
    };
    if found.retired {
        return;
    }
    UNFLUSHED.fetch_or(found.dirty, Ordering::Relaxed);
    found.retired = true;
    let (regs, pci) = (found.regs, found.identity.pci);
    if crate::contain::active() {
        BUFFERS_RETIRED.store(true, Ordering::Relaxed);
    }
    let deadline = poll_deadline(STOP_TICKS);
    let outcome = match crate::contain::stop(path, pci) {
        Ok(token) => crate::contain::run(token, pci, || regs.stop_engines(deadline)).0,
        Err(outcome) => outcome,
    };
    rules::retain_unsettled(&BUFFERS_RETIRED, outcome);
    serial::write("AHCI PORT WITHDRAWN reason=");
    serial::write(reason);
    serial::write(" outcome=");
    serial::write(outcome.word());
    if BUFFERS_RETIRED.load(Ordering::Relaxed) {
        serial::write(" buffers=retained");
    }
    write_bme_readback(pci);
}

/// R1 of the operator's end of the AHCI target (`contain::end`): the port
/// taken out of service and every buffer set retired for the boot. No
/// register access.
pub fn contain_close(controller: pci::Function) {
    if function() != Some(controller) {
        return;
    }
    retire_buffers();
    if let Some(Withdrawn(port)) = withdraw() {
        unsafe { *core::ptr::addr_of_mut!(CLOSED) = Some(port) };
    }
}

/// The port [`contain_close`] took out of service, for [`contain_stop`].
static mut CLOSED: Option<Port> = None;

#[derive(Clone, Copy)]
struct InventoryWindow {
    function: pci::Function,
    bar: u64,
    registers: u64,
    pi: u32,
}

// Like CLOSED, owned by the BSP for this boot. PCI functions retain
// distinct slots. Never follow an aperture changed after admission.
static mut INVENTORY: [Option<InventoryWindow>; crate::storage_scan::CONTROLLERS] =
    [None; crate::storage_scan::CONTROLLERS];

pub fn stop_direct() {
    crate::kernel_lock::assert_bsp_device_access();
    if let Some(p) = port()
        && !p.retired
    {
        if crate::storage_scan::direct_endpoint(p.identity.pci, "ahci") {
            withdraw_installer_port();
        } else {
            crate::contain::stop_incomplete();
        }
    }
    for f in crate::amdvi_hw::contain::functions(absd_kernel::amdvi::scope::Driver::Ahci)
        .into_iter()
        .flatten()
    {
        if pci::claimed_by(f, "ahci")
            && pci::bus_master(f)
            && crate::storage_scan::direct_endpoint(f, "ahci")
        {
            let idle = inventory_stopped(f);
            if !crate::contain::fence(Path::AhciWithdraw, f, idle) {
                crate::contain::stop_incomplete();
            }
        }
    }
}

fn inventory_stopped(function: pci::Function) -> bool {
    let Some(slot) = crate::amdvi_hw::contain::storage_slot(function) else {
        return false;
    };
    let Some(window) = (unsafe { (*core::ptr::addr_of!(INVENTORY))[slot] }) else {
        return false;
    };
    if window.function != function
        || !pci::memory_enabled(function)
        || pci::memory_bar(function, ABAR).ok() != Some(window.bar)
    {
        return false;
    }
    let registers = window.registers;
    let live = unsafe { core::ptr::read_volatile((registers + REG_PI) as *const u32) };
    rules::inventory_idle(window.pi, live, |index| {
        let regs = Regs {
            function,
            registers,
            index: u64::from(index),
        };
        (regs.read(PX_CMD), regs.read(PX_CI), regs.read(PX_SACT))
    })
}

/// R4 of the operator's end of the AHCI target, with what the stop
/// authority decided: the closed port's engines stopped and bus mastering
/// cleared only with its token; refused, nothing is touched.
pub fn contain_stop(
    controller: pci::Function,
    decided: Result<authority::Stop, authority::Outcome>,
) {
    let closed = unsafe { (*core::ptr::addr_of_mut!(CLOSED)).take() };
    if let Ok(token) = decided {
        if let Some(port) = closed {
            let _ = Withdrawn(port).reset(token);
        } else {
            let _ = crate::contain::run(token, controller, || {
                let idle = inventory_stopped(controller);
                serial::write("AHCI INVENTORY END pci=");
                out_function(controller);
                serial::write(if idle {
                    " stop=confirmed\n"
                } else {
                    " stop=failed\n"
                });
                idle
            });
        }
    }
}

/// Revocation, R1 (#123, as `nvme::withdraw`): the port is taken out of
/// service, so nothing more is issued to it. The caller clears Bus Master
/// Enable (R2) and blocks the domain (R3) before [`Withdrawn::reset`] (R4).
/// `None` when no port was held. Its buffer set stays with the caller's
/// custodian; the PCI claim stays with this backend.
pub fn withdraw() -> Option<Withdrawn> {
    crate::kernel_lock::assert_bsp_device_access();
    let previous = unsafe { (*core::ptr::addr_of_mut!(PORT)).take() }?;
    UNFLUSHED.fetch_or(previous.dirty, Ordering::Relaxed);
    serial::write("AHCI PORT WITHDRAWN reason=revoke\n");
    Some(Withdrawn(previous))
}

/// A port taken out of service by [`withdraw`] (R1): nothing more is issued
/// to it. [`Withdrawn::reset`] is its R4.
pub struct Withdrawn(Port);

impl Withdrawn {
    /// R4, only with the stop authority's token: stops the command engine
    /// (ST off, CR clear within the bound), then, only if that was shown,
    /// FIS receive (FRE off, FR clear); bus mastering is cleared through the
    /// token once both were shown (`contain::run`). Returns whether both
    /// stops were confirmed. A stop that is not shown retires every buffer
    /// set, as for any other failed stop. Register evidence only; no
    /// COMRESET, no HBA reset.
    pub fn reset(self, token: authority::Stop) -> bool {
        let found = self.0;
        let regs = found.regs;
        let deadline = poll_deadline(STOP_TICKS);
        let outcome =
            crate::contain::run(token, found.identity.pci, || regs.stop_engines(deadline)).0;
        rules::retain_unsettled(&BUFFERS_RETIRED, outcome);
        serial::write(match outcome {
            authority::Outcome::Stopped => "AHCI PORT CLEANUP stop=confirmed",
            authority::Outcome::StoppedDeviceReported => "AHCI PORT CLEANUP stop=device-reported",
            _ => "AHCI PORT CLEANUP stop=unconfirmed",
        });
        write_bme_readback(found.identity.pci);
        outcome.pages_reusable()
    }
}

/// One READ DMA EXT of `blocks` (1..=8) sectors from `lba` with the one
/// PRDT entry's data base address `dba` (`None`: this set's bounce page),
/// for the AMD-Vi boot's self-check and oracle (#123). Refused unless an
/// ABSD domain contains the function right now: the address is not checked
/// against any grant here, and that domain alone decides what the device
/// reaches. The address must be dword aligned and the transfer must stay
/// inside its page (`ahci_command::raw_read_shape`). The LBA is not checked
/// against the disk's size: the device's own refusal is reported.
///
/// Returns the address used and the completion. A failed completion goes
/// through the backend's recovery rule unchanged (`ahci_command::recover`):
/// a device error or short transfer on an idle device restarts the engine
/// and the port keeps serving; a timeout, a Device Fault or a stop that is
/// not shown retires the port (and, after a failed stop, every buffer set),
/// because a command whose outcome is unknown may still own the buffers.
/// Either way the completion is reported, not hidden.
pub fn read_raw(lba: u64, blocks: usize, dba: Option<u64>) -> Result<(u64, Completion), AhciError> {
    let found = port().ok_or(AhciError::Absent)?;
    if crate::dma::domain_for(found.identity.pci, dma_policy::AHCI_BLOCK.owner).is_none() {
        return Err(AhciError::Refused(Refusal::NotContained));
    }
    if found.retired {
        return Err(AhciError::Retired);
    }
    let data = dba.unwrap_or_else(|| bounce(found.set));
    let sectors = u32::try_from(blocks).map_err(|_| AhciError::OutOfRange)?;
    let op = Op::Read { lba, sectors };
    if !rules::raw_read_shape(sectors, data) || !op.valid() {
        return Err(AhciError::OutOfRange);
    }
    let (completion, _) = issue(&found.regs, found.set, op, data, None)?;
    if completion == Completion::Done {
        unsafe { *core::ptr::addr_of_mut!(COMPLETED) += 1 };
    } else {
        let _ = found.recover(completion, false);
    }
    Ok((data, completion))
}

pub fn read_sector(lba: u64, buffer: &mut [u8; BLOCK_SECTOR_BYTES]) -> Result<(), AhciError> {
    read_sectors(lba, buffer)
}

/// Reads `buffer.len() / 512` consecutive sectors from `lba` with one READ
/// DMA EXT through the bounce page.
pub fn read_sectors(lba: u64, buffer: &mut [u8]) -> Result<(), AhciError> {
    read_sectors_guarded(lba, buffer, None)
}

pub(crate) fn read_sectors_guarded(
    lba: u64,
    buffer: &mut [u8],
    mut guard: Option<&mut InstallerGuard<'_>>,
) -> Result<(), AhciError> {
    if let Some(guard) = guard.as_deref_mut() {
        guard.check(function())?;
    }
    let found = port().ok_or(AhciError::Absent)?;
    let sectors = found.check(lba, buffer.len())?;
    found.execute(Op::Read { lba, sectors }, guard)?;
    let data = unsafe { &(*core::ptr::addr_of!(DMA[found.set][BOUNCE])).0 };
    buffer.copy_from_slice(&data[..buffer.len()]);
    Ok(())
}

pub fn write_sector(lba: u64, buffer: &[u8; BLOCK_SECTOR_BYTES]) -> Result<(), AhciError> {
    write_sectors(lba, buffer)
}

/// Writes `buffer.len() / 512` consecutive sectors from `lba` with one
/// WRITE DMA EXT through the bounce page.
pub fn write_sectors(lba: u64, buffer: &[u8]) -> Result<(), AhciError> {
    write_sectors_guarded(lba, buffer, None)
}

pub(crate) fn write_sectors_guarded(
    lba: u64,
    buffer: &[u8],
    mut guard: Option<&mut InstallerGuard<'_>>,
) -> Result<(), AhciError> {
    if let Some(guard) = guard.as_deref_mut() {
        guard.check(function())?;
    }
    let found = port().ok_or(AhciError::Absent)?;
    let sectors = found.check(lba, buffer.len())?;
    if !found.identity.writable {
        return Err(AhciError::ReadOnly);
    }
    if found.retired {
        return Err(AhciError::Retired);
    }
    let data = unsafe { &mut (*core::ptr::addr_of_mut!(DMA[found.set][BOUNCE])).0 };
    data[..buffer.len()].copy_from_slice(buffer);
    found.execute(Op::Write { lba, sectors }, guard)
}

pub(crate) fn flush_guarded(mut guard: Option<&mut InstallerGuard<'_>>) -> Result<(), AhciError> {
    if let Some(guard) = guard.as_deref_mut() {
        guard.check(function())?;
    }
    let found = port().ok_or(AhciError::Absent)?;
    if !found.identity.writable {
        return Err(AhciError::ReadOnly);
    }
    found.execute(Op::Flush, guard)
}

/// A one-sector read with no range check, so qualification can see the
/// device's own refusal of an LBA past the disk.
pub fn read_unchecked(lba: u64) -> Result<(), AhciError> {
    port()
        .ok_or(AhciError::Absent)?
        .execute(Op::Read { lba, sectors: 1 }, None)
}

/// IDENTIFY DEVICE again on the selected port, now, and whether the disk
/// still reports this serial, model and sector count: the native installer's
/// re-identification immediately before its first write (Igner install plan
/// section 5 step 1). A failed command goes through the recovery rule.
pub fn identify_again(
    serial: &[u8],
    model: &[u8],
    sectors: u64,
    guard: Option<&mut InstallerGuard<'_>>,
) -> Result<bool, AhciError> {
    let found = port().ok_or(AhciError::Absent)?;
    found.execute(Op::Identify, guard)?;
    let words = identify_words(found.set);
    if rules::admit_device(&words) != Ok(sectors) {
        return Ok(false);
    }
    let (now_model, now_serial, _) = facts::ata_identify_strings(&words);
    Ok(rules::same_disk(
        (serial, model, sectors),
        (now_serial, now_model, facts::ata_identify_sectors(&words)),
    ))
}

/// The installer's link session: 0 none, 1 armed, 2 ended.
static LINK_SESSION: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Ends an armed session (1 -> 2) and says so once. A boot that never armed
/// one (0) is untouched: ordinary recovery must not refuse later commands.
fn end_link_session(why: &str) {
    if LINK_SESSION
        .compare_exchange(1, 2, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        serial::write("AHCI LINK SESSION ENDED reason=");
        serial::write(why);
        serial::write("\n");
    }
}

/// Judges the selected port's latched link state while a session is armed;
/// once ended, every later command is refused.
fn link_session_check(regs: &Regs) -> Result<(), AhciError> {
    match LINK_SESSION.load(Ordering::Relaxed) {
        0 => Ok(()),
        1 if !rules::link_changed(regs.read(PX_IS), regs.read(PX_SERR), regs.read(PX_SSTS)) => {
            Ok(())
        }
        1 => {
            end_link_session("link-change");
            Err(AhciError::LinkChanged)
        }
        _ => Err(AhciError::LinkChanged),
    }
}

/// Starts the native installer's write authority as one continuous link
/// session on the selected port: the latched connect/PhyRdy change bits are
/// cleared once (write-1-to-clear), then any later latch, a DET other than 3,
/// or a recovery ends it for the rest of the boot. Called before the
/// re-IDENTIFY that the token check relies on, so a disk swapped on the same
/// port after that point can receive no erase or write. False when the link
/// is not established now.
pub fn arm_link_session() -> bool {
    let Some(found) = port() else { return false };
    if found.retired || LINK_SESSION.load(Ordering::Relaxed) != 0 {
        return false;
    }
    found
        .regs
        .write(PX_SERR, rules::SERR_DIAG_N | rules::SERR_DIAG_X);
    if rules::link_changed(
        found.regs.read(PX_IS),
        found.regs.read(PX_SERR),
        found.regs.read(PX_SSTS),
    ) {
        LINK_SESSION.store(2, Ordering::Relaxed);
        return false;
    }
    LINK_SESSION.store(1, Ordering::Relaxed);
    true
}

/// Whether the armed session still holds, judged on the port now.
pub fn link_session_intact() -> bool {
    match port() {
        Some(found) if !found.retired => {
            link_session_check(&found.regs).is_ok() && LINK_SESSION.load(Ordering::Relaxed) == 1
        }
        _ => {
            end_link_session("port-unavailable");
            false
        }
    }
}

/// Legacy ABSDINS1 only. A named pilot target requires an exclusive disk.
pub fn installer_identity() -> Option<(Identity, bool)> {
    let found = port()?;
    let mut controllers = 0;
    pci::each(|function| {
        if ahci_class(function) {
            controllers += 1;
        }
    });
    let disks = present_ports()?;
    Some((found.identity, controllers == 1 && disks == 1))
}

/// The occupied-port census of the selected disk's controller: every
/// implemented port whose link reports a device (`installer_port_present`,
/// only DET=0 proves absence), the selected port included. `None` before
/// a disk is selected. The maintenance target requires exactly one: a
/// second present port, whatever it holds, is an ambiguous controller.
pub fn present_ports() -> Option<u32> {
    Some(occupied_ports(port()?.regs))
}

fn occupied_ports(selected: Regs) -> u32 {
    let pi = unsafe { core::ptr::read_volatile((selected.registers + REG_PI) as *const u32) };
    let mut disks = 0;
    for index in (0..MAX_PORTS).filter(|index| pi & (1 << index) != 0) {
        let regs = Regs {
            function: selected.function,
            registers: selected.registers,
            index,
        };
        if rules::installer_port_present(regs.read(PX_SSTS)) {
            disks += 1;
        }
    }
    disks
}

/// One controller's candidate ports each retain their own DMA pages after
/// their confirmed stop. Empty selection matches no IDENTIFY serial.
pub fn scan(function: pci::Function, list: &mut crate::storage_scan::Inventory) -> bool {
    let Some(slot) = crate::amdvi_hw::contain::storage_slot(function) else {
        return false;
    };
    let base = if slot == 0 {
        0
    } else {
        DMA_SETS + slot * rules::PORT_SETS - 1
    };
    let mut eligible = 0;
    probe_gates(
        crate::storage_scan::direct_endpoint(function, "ahci"),
        Some(function),
        &mut Refusals::default(),
    )
    .is_ok()
        && controller(
            function,
            Selection {
                serial: b"",
                installed: false,
                writable: false,
            },
            base,
            &mut eligible,
            &mut Refusals::default(),
            Some(list),
        )
        .is_ok()
        && eligible == 1
        && InstallerPath::for_disk(function, false).is_some_and(InstallerPath::live)
}

#[derive(Clone, Copy)]
pub struct CandidatePort {
    regs: Regs,
    set: usize,
}
impl CandidatePort {
    fn read(self, lba: u64, bytes: &mut [u8], capacity: u64) -> Result<(), AhciError> {
        let sectors = (bytes.len() / 512) as u32;
        let op = Op::Read { lba, sectors };
        if !op.valid()
            || bytes.len() != sectors as usize * 512
            || bytes.len() > PAGE
            || lba
                .checked_add(u64::from(sectors))
                .is_none_or(|n| n > capacity)
        {
            return Err(AhciError::OutOfRange);
        }
        let path =
            InstallerPath::for_disk(self.regs.function, false).ok_or(AhciError::ContainmentLost)?;
        let mut posture = absd_kernel::native_installer::ProtectedPosture::new(Ok(()), true);
        let mut guard = InstallerGuard {
            path,
            posture: &mut posture,
        };
        let (done, _) = issue(&self.regs, self.set, op, bounce(self.set), Some(&mut guard))?;
        if done != Completion::Done || !path.live() {
            return Err(AhciError::Retired);
        }
        let data = unsafe { &(*core::ptr::addr_of!(DMA[self.set][BOUNCE])).0 };
        bytes.copy_from_slice(&data[..bytes.len()]);
        Ok(())
    }

    pub fn activate(
        self,
        mut identity: Identity,
        installed: Option<absd_kernel::root_binding::Inspected>,
    ) -> Option<absd_kernel::storage_fence::Fence> {
        let Self { regs, set } = self;
        if port().is_some()
            || regs.function != identity.pci
            || regs.index != u64::from(identity.port)
            || pci::ids(identity.pci) != (identity.vendor, identity.device)
            || pci::read32(identity.pci, 8) >> 8 != 0x010601
            || !pci::bus_master(identity.pci)
            || !inventory_stopped(identity.pci)
        {
            return None;
        }
        let bound = || {
            installed.is_some_and(|i| {
                i.check(&crate::native_install::device(&identity, true))
                    .is_ok()
            })
        };
        let local = bound()
            && identity.writable
            && !identity.fixture_reset
            && local_controller(identity.pci, identity.vendor, identity.device);
        let attempt = absd_kernel::storage_fence::attempt_reset(local, || occupied_ports(regs));
        if local && !attempt {
            serial::write("local-recovery-unavailable reason=occupied-ports\n");
        }
        let acquired = rules::reactivate(
            &LINK_SESSION,
            || rules::link_changed(regs.read(PX_IS), regs.read(PX_SERR), regs.read(PX_SSTS)),
            || acquire(&regs, set, true, false, attempt).ok(),
        );
        let Some((_, checked)) = acquired else {
            serial::write("AHCI RECOVERY REFUSED port reacquisition or link latch\n");
            probe_fence(regs.function, false);
            return None;
        };
        identity.reset_checked = checked;
        // SAFETY: the unique activation consumed the stopped candidate's
        // retained set. No other port is active and no borrow survives.
        unsafe {
            *core::ptr::addr_of_mut!(PORT) = Some(Port {
                regs,
                identity,
                dirty: false,
                retired: false,
                set,
            });
        }
        if !matches!(
            identify_again(identity.serial(), identity.model(), identity.sectors, None),
            Ok(true)
        ) || !link_session_intact()
        {
            withdraw_installer_port();
            return None;
        }
        // IDENTIFY just established equality with the retained tuple.
        let fence = absd_kernel::storage_fence::installed_fence(checked, || {
            installed.is_some_and(|i| {
                i.check(&crate::native_install::device(&identity, true))
                    .is_ok()
            }) && confirm_identity(&identity, link_session_intact)
        });
        if !link_session_intact() {
            withdraw_installer_port();
            return None;
        }
        Some(fence)
    }
}
