//! Driver stop sequences for a function firmware left bus-mastering and
//! that nothing binds in this boot (docs/GENERIC-X86.md, "Firmware-left bus
//! mastering"). Pure: the kernel maps the register window and supplies
//! [`Regs`] (src/bind.rs); these functions decide every write and every
//! wait.
//!
//! Owner ruling 2026-12-03: "Conditional, not blanket. Establish safe device
//! ownership and quiescence before modifying firmware-left state."
//! "Recognizing a supported device is not necessarily sufficient
//! justification to alter its current state. Firmware may still own it, and
//! clearing bus mastering does not establish that previously issued DMA has
//! settled." Where the device has an ownership signal, its sequence checks
//! it first and refuses with [`Failure::FirmwareOwned`] when firmware still
//! holds the device (nothing is written): AHCI (BOHC.BOS when CAP2.BOH;
//! Intel RST RAID ids never reach a sequence, `bind_plan::stop_sequence`),
//! I219 (FWSM.FW_VALID with the iAMT mode, `i219::firmware_manages`) and RTL8125 (MCUCMD.IS_OOB, after TXCFG names the
//! 8125B: `rtl8125::stop_unbound`). NVMe and the 82540 have no such signal
//! and are not checked. Each sequence then stops the device's DMA engines
//! and returns `Ok` only when the device's own status confirms it to the
//! strength [`Sequence::idle`] names. Bus Master Enable is the caller's,
//! and only after `Ok`.

/// The stop sequences the kernel has. A row names one in
/// `bind_plan::Row::stop`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sequence {
    /// NVMe: a normal shutdown first (CC.SHN, CSTS.SHST waited complete, so
    /// a volatile write cache is flushed), then CC.EN cleared and CSTS.RDY
    /// waited to 0. A controller reporting fatal status (CSTS.CFS) is left.
    NvmeDisable,
    /// AHCI: BIOS/OS handoff state checked, then on every implemented port
    /// PxCMD.ST cleared and CR waited clear, FRE cleared and FR waited clear.
    AhciPortStop,
    /// I219 (PCH LAN): firmware (ME) ownership checked, GIO master disable
    /// set and the master-enable status waited clear, RX and TX disabled.
    I219Drain,
    /// 82540 (e1000): interrupts masked, RX and TX disabled, a drain delay,
    /// both enable bits read back clear. The read-back is of our own
    /// writes, not a device-reported idle status, so the stop is
    /// [`Idle::StoppedUnconfirmed`] and Bus Master Enable stays as found.
    E1000RxTxOff,
    /// RTL8125: the driver's own release (`rtl8125::quiesce`): stop request,
    /// FIFOs drained, TX/RX disabled, soft reset, ring bases cleared.
    Rtl8125Stop,
    /// xHCI: legacy ownership handoff, Run/Stop cleared, HCHalted waited.
    /// Supplied by lane/xhci-contain-20261203 (`xhci::quiesce_unbound`,
    /// through `xhci_quiesce::Unbound::stop_result`), not by this module.
    XhciHandoffHalt,
}

/// How much a sequence's `Ok` says about the device's DMA (review R2-S5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Idle {
    /// The device reported its own engines idle in a status it sets:
    /// NVMe CSTS.RDY=0 (after CSTS.SHST complete), AHCI PxCMD.CR/FR=0, I219
    /// STATUS.GIO_MASTER_ENABLE=0, RTL8125 MCUCMD FIFOs empty and IM's idle
    /// indication. Only this clears Bus Master Enable.
    DeviceReported,
    /// The engines were told to stop and the bits we wrote read back, but
    /// nothing the device reports says outstanding DMA has settled.
    StoppedUnconfirmed,
}

impl Idle {
    pub const fn name(self) -> &'static str {
        match self {
            Idle::DeviceReported => "confirmed",
            Idle::StoppedUnconfirmed => "stopped-unconfirmed",
        }
    }
}

impl Sequence {
    /// What this sequence's `Ok` establishes.
    pub const fn idle(self) -> Idle {
        match self {
            Sequence::E1000RxTxOff => Idle::StoppedUnconfirmed,
            Sequence::NvmeDisable
            | Sequence::AhciPortStop
            | Sequence::I219Drain
            | Sequence::Rtl8125Stop
            | Sequence::XhciHandoffHalt => Idle::DeviceReported,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Sequence::NvmeDisable => "nvme-disable",
            Sequence::AhciPortStop => "ahci-port-stop",
            Sequence::I219Drain => "i219-drain",
            Sequence::E1000RxTxOff => "e1000-rxtx-off",
            Sequence::Rtl8125Stop => "rtl8125-stop",
            Sequence::XhciHandoffHalt => "xhci-handoff-halt",
        }
    }

    /// The memory BAR (index) and the bytes of it the sequence touches.
    pub const fn window(self) -> (u8, u64) {
        match self {
            Sequence::NvmeDisable => (0, 0x1000),
            Sequence::AhciPortStop => (5, AHCI_WINDOW),
            Sequence::I219Drain => (0, crate::i219_pci::REGISTER_BYTES),
            Sequence::E1000RxTxOff => (0, 0x1000),
            Sequence::Rtl8125Stop => (2, crate::rtl8125_pci::REGISTER_BYTES),
            Sequence::XhciHandoffHalt => (0, 0x1000),
        }
    }
}

/// Why a sequence did not confirm the device idle. Either way the caller
/// leaves Bus Master Enable as found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// Firmware still owns the device by the driver's own test; nothing
    /// was written.
    FirmwareOwned(&'static str),
    /// The sequence ran (or could not start) and the device did not confirm
    /// idle within the bound.
    Unconfirmed(&'static str),
}

/// A function's register window.
pub trait Regs {
    fn read32(&mut self, offset: u32) -> u32;
    fn write32(&mut self, offset: u32, value: u32);
    /// Waits at least `milliseconds`; false when the clock cannot be
    /// trusted (the wait is then not a bound and the sequence fails).
    fn delay_ms(&mut self, milliseconds: u32) -> bool;
}

/// Polls `offset` until `value & mask == want`, at most `bound_ms`.
fn wait(
    io: &mut impl Regs,
    offset: u32,
    mask: u32,
    want: u32,
    bound_ms: u32,
    why: &'static str,
) -> Result<u32, Failure> {
    let mut waited = 0;
    loop {
        let value = io.read32(offset);
        if value == u32::MAX {
            return Err(Failure::Unconfirmed("device-gone"));
        }
        if value & mask == want {
            return Ok(value);
        }
        if waited >= bound_ms {
            return Err(Failure::Unconfirmed(why));
        }
        if !io.delay_ms(1) {
            return Err(Failure::Unconfirmed("clock"));
        }
        waited += 1;
    }
}

/// The read-only part of `sequence`: every refusal it makes before its
/// first write, with the same answer, and nothing written. The kernel runs
/// it before the `stopping` line, so that line appears only for a device
/// a write will reach (review R3 N3-a). The RTL8125 has its own
/// (`rtl8125::check_unbound`); the xHCI sequence is another lane's.
pub fn check(sequence: Sequence, io: &mut impl Regs) -> Result<(), Failure> {
    match sequence {
        Sequence::NvmeDisable => nvme_check(io).map(|_| ()),
        Sequence::AhciPortStop => ahci_check(io),
        Sequence::I219Drain => i219_check(io),
        Sequence::E1000RxTxOff => e1000_check(io),
        Sequence::Rtl8125Stop | Sequence::XhciHandoffHalt => Ok(()),
    }
}

/// Compare the permanent RTL address or valid Intel receive address 0.
/// Requires the full driver window, not just the stop registers.
pub fn station_matches(sequence: Sequence, io: &mut impl Regs, wanted: [u8; 6]) -> bool {
    const _: () = assert!(Sequence::I219Drain.window().1 >= 0x5408);
    const _: () = assert!(Sequence::Rtl8125Stop.window().1 >= crate::rtl8125::ADDR1 as u64 + 4);
    let (low, high) = match sequence {
        Sequence::Rtl8125Stop => (
            io.read32(crate::rtl8125::ADDR0),
            io.read32(crate::rtl8125::ADDR1),
        ),
        Sequence::E1000RxTxOff | Sequence::I219Drain => {
            let high = io.read32(0x5404);
            if high & (1 << 31) == 0 || high == u32::MAX {
                return false;
            }
            (io.read32(0x5400), high)
        }
        _ => return false,
    };
    crate::rtl8125::valid_mac(wanted) && crate::rtl8125::mac_from(low, high) == wanted
}

/// Whether an Intel port has link (`STATUS.LU`), for choosing between
/// ports. One read and no write. All ones is an absent device.
pub fn port_link(io: &mut impl Regs) -> bool {
    let status = io.read32(crate::i219_ring::STATUS);
    status != u32::MAX && status & crate::i219_ring::STATUS_LINK_UP != 0
}

pub fn run(sequence: Sequence, io: &mut impl Regs) -> Result<(), Failure> {
    match sequence {
        Sequence::NvmeDisable => nvme(io),
        Sequence::AhciPortStop => ahci(io),
        Sequence::I219Drain => i219(io),
        Sequence::E1000RxTxOff => e1000(io),
        // Not register-generic: the kernel runs `rtl8125::quiesce` over its
        // own byte-wide interface, and the xHCI sequence is another lane's.
        Sequence::Rtl8125Stop | Sequence::XhciHandoffHalt => {
            Err(Failure::Unconfirmed("not-generic"))
        }
    }
}

const NVME_CAP: u32 = 0x00;
const NVME_CC: u32 = 0x14;
const NVME_CSTS: u32 = 0x1c;
const NVME_EN: u32 = 1;
const NVME_RDY: u32 = 1;
/// CSTS.CFS: Controller Fatal Status.
const NVME_CFS: u32 = 1 << 1;
/// CC.SHN = 01b, normal shutdown notification (bits 15:14).
const NVME_SHN_NORMAL: u32 = 1 << 14;
const NVME_SHN_MASK: u32 = 3 << 14;
/// CSTS.SHST (bits 3:2) = 10b, shutdown processing complete.
const NVME_SHST_MASK: u32 = 3 << 2;
const NVME_SHST_COMPLETE: u32 = 2 << 2;
/// CAP.TO is in 500 ms units; a controller reporting more is held to this.
const NVME_MAX_MS: u32 = 30_000;
/// The shutdown bound. RTD3E (Identify) would give the device's own; the
/// stop issues no admin command, so it is a fixed cap, twice FreeBSD's
/// default when RTD3E is 0 (sys/dev/nvme/nvme_ctrlr.c `nvme_ctrlr_shutdown`,
/// 1928-1955 at upstream 58f13a881f17: 5 s). The procedure is the NVM
/// Express Base Specification's controller shutdown: CC.SHN = 01b, then
/// CSTS.SHST = 10b; FreeBSD `nvme_ctrlr_destruct` (1886-1887) also shuts
/// down before it disables.
const NVME_SHUTDOWN_MS: u32 = 10_000;

/// A normal shutdown, then CC.EN to 0 and CSTS.RDY to 0 within CAP.TO
/// (review R2-S2): only a shutdown is defined to flush a volatile write
/// cache, which a firmware-written block (grubenv, a capsule log) may
/// still be in; a bare reset could discard it. A controller in fatal state
/// is reported at once and nothing is written. An enable still in progress
/// (EN=1, RDY=0) is waited out first: clearing EN then is undefined
/// (src/nvme.rs `disable_before_probe` follows the same rule). A shutdown
/// that does not complete in the bound is reported and the controller is
/// not reset.
pub fn nvme(io: &mut impl Regs) -> Result<(), Failure> {
    let bound = nvme_check(io)?;
    let configuration = io.read32(NVME_CC);
    if configuration & NVME_EN != 0 {
        let ready = wait(
            io,
            NVME_CSTS,
            NVME_RDY,
            NVME_RDY,
            bound,
            "enable-in-progress",
        )?;
        fatal(ready)?;
        // Mutant: the reset without the shutdown before it.
        if !cfg!(absd_mutant_bind_nvme_no_shutdown) {
            io.write32(NVME_CC, (configuration & !NVME_SHN_MASK) | NVME_SHN_NORMAL);
            let done = wait(
                io,
                NVME_CSTS,
                NVME_SHST_MASK,
                NVME_SHST_COMPLETE,
                NVME_SHUTDOWN_MS,
                "shutdown-incomplete",
            )?;
            // Codex r5 high 4: the sample that satisfies SHST=complete is
            // judged whole; a fatal controller is not reset.
            fatal(done)?;
        }
        io.write32(NVME_CC, configuration & !(NVME_EN | NVME_SHN_MASK));
    }
    let idle = wait(io, NVME_CSTS, NVME_RDY, 0, bound, "ready-stays-set")?;
    // Codex r6: the final sample too; RDY=0 with CFS=1 is not idle.
    if cfg!(absd_mutant_bind_nvme_final_fatal_masked) {
        return Ok(());
    }
    fatal(idle)
}

const AHCI_GHC: u32 = 0x04;
const AHCI_PI: u32 = 0x0c;
const AHCI_CAP2: u32 = 0x24;
const AHCI_BOHC: u32 = 0x28;
const AHCI_GHC_AE: u32 = 1 << 31;
const AHCI_CAP2_BOH: u32 = 1;
const AHCI_BOHC_BOS: u32 = 1;
const AHCI_PORT_CMD: u32 = 0x118;
const AHCI_PORT_SACT: u32 = 0x134;
const AHCI_PORT_CI: u32 = 0x138;
const AHCI_PORT_STRIDE: u32 = 0x80;
const AHCI_ST: u32 = 1;
const AHCI_FRE: u32 = 1 << 4;
const AHCI_FR: u32 = 1 << 14;
const AHCI_CR: u32 = 1 << 15;
/// The spec's bound for CR and FR to clear.
const AHCI_STOP_MS: u32 = 500;
/// Generic host control and 32 port register sets.
pub const AHCI_WINDOW: u64 = 0x100 + 32 * 0x80;

/// An HBA firmware still owns (BOHC.BOS) is refused, as the AHCI drivers
/// refuse it (src/ahci.rs): nothing is written. An HBA not in AHCI mode
/// cannot be stopped through the port registers. Otherwise every
/// implemented port's command engine and FIS receive are stopped.
pub fn ahci(io: &mut impl Regs) -> Result<(), Failure> {
    ahci_check(io)?;
    let implemented = io.read32(AHCI_PI);
    for port in (0..32).filter(|port| implemented & (1 << port) != 0) {
        let at = AHCI_PORT_CMD + port * AHCI_PORT_STRIDE;
        let command = io.read32(at);
        // Mutant: ST and FRE cleared in one write, which AHCI 1.3.1
        // §10.1.2 forbids while CR is set (review R2 N-b).
        if cfg!(absd_mutant_bind_ahci_one_write) && command & (AHCI_ST | AHCI_FRE) != 0 {
            io.write32(at, command & !(AHCI_ST | AHCI_FRE));
        } else if command & AHCI_ST != 0 {
            io.write32(at, command & !AHCI_ST);
        }
        wait(io, at, AHCI_CR, 0, AHCI_STOP_MS, "port-engine")?;
        let command = io.read32(at);
        if command & AHCI_FRE != 0 {
            io.write32(at, command & !AHCI_FRE);
        }
        wait(io, at, AHCI_FR, 0, AHCI_STOP_MS, "port-fis")?;
    }
    Ok(())
}

const NIC_CTRL: u32 = 0x00;
const NIC_STATUS: u32 = 0x08;
const NIC_IMC: u32 = 0xd8;
const NIC_RCTL: u32 = 0x100;
const NIC_TCTL: u32 = 0x400;
const NIC_FWSM: u32 = 0x5b54;
const NIC_EN: u32 = 1 << 1;
const I219_GIO_MASTER_DISABLE: u32 = 1 << 2;
const I219_GIO_MASTER_ENABLED: u32 = 1 << 19;

/// The I219 driver's own drain (src/i219.rs `initialize`, "Block new DMA,
/// drain existing requests"), without the reset that follows it there.
pub fn i219(io: &mut impl Regs) -> Result<(), Failure> {
    i219_check(io)?;
    let control = io.read32(NIC_CTRL);
    io.write32(NIC_CTRL, control | I219_GIO_MASTER_DISABLE);
    wait(
        io,
        NIC_STATUS,
        I219_GIO_MASTER_ENABLED,
        0,
        100,
        "master-drain",
    )?;
    io.write32(NIC_IMC, u32::MAX);
    io.write32(NIC_RCTL, 0);
    io.write32(NIC_TCTL, 8);
    io.read32(NIC_STATUS);
    if !io.delay_ms(10) {
        return Err(Failure::Unconfirmed("clock"));
    }
    rx_tx_clear(io)
}

/// The 82540 has no master-disable handshake: RX and TX are turned off,
/// the writes flushed, and the drain is a delay before the enable bits are
/// read back.
pub fn e1000(io: &mut impl Regs) -> Result<(), Failure> {
    e1000_check(io)?;
    io.write32(NIC_IMC, u32::MAX);
    io.write32(NIC_RCTL, 0);
    io.write32(NIC_TCTL, 0);
    io.read32(NIC_STATUS);
    if !io.delay_ms(10) {
        return Err(Failure::Unconfirmed("clock"));
    }
    rx_tx_clear(io)
}

fn rx_tx_clear(io: &mut impl Regs) -> Result<(), Failure> {
    if io.read32(NIC_RCTL) & NIC_EN != 0 || io.read32(NIC_TCTL) & NIC_EN != 0 {
        return Err(Failure::Unconfirmed("rx-tx-still-enabled"));
    }
    Ok(())
}

/// NVMe's reads before any write: present, not in fatal state. Returns
/// the CAP.TO bound.
/// A CSTS sample reporting Controller Fatal Status: left, not reset.
fn fatal(status: u32) -> Result<(), Failure> {
    // Mutant: a status sample is judged by the bits waited for only.
    if status & NVME_CFS != 0 && !cfg!(absd_mutant_bind_nvme_fatal_masked) {
        return Err(Failure::Unconfirmed("controller-fatal"));
    }
    Ok(())
}

/// A selected NVMe controller's handoff to its driver (Codex bind-migrate
/// r5, high 4): the firmware-left controller is shut down and disabled by
/// [`nvme`] with Bus Master Enable as firmware left it, so outstanding
/// work can complete; `clear_bus_master` runs only after. A refused or
/// failed shutdown leaves the bit as found.
pub fn nvme_handoff<T>(
    io: &mut impl Regs,
    clear_bus_master: impl FnOnce() -> T,
) -> Result<T, Failure> {
    // Mutant: bus access cut before the shutdown or the refusal.
    if cfg!(absd_mutant_bind_nvme_bme_first) {
        let cleared = clear_bus_master();
        nvme(io)?;
        return Ok(cleared);
    }
    nvme(io)?;
    Ok(clear_bus_master())
}

fn nvme_check(io: &mut impl Regs) -> Result<u32, Failure> {
    let cap = io.read32(NVME_CAP);
    if cap == u32::MAX {
        return Err(Failure::Unconfirmed("device-gone"));
    }
    let status = io.read32(NVME_CSTS);
    if status != u32::MAX && status & NVME_CFS != 0 {
        return Err(Failure::Unconfirmed("controller-fatal"));
    }
    Ok((((cap >> 24) & 0xff).max(1) * 500).min(NVME_MAX_MS))
}

/// AHCI's reads before any write: present, not BIOS-owned, in AHCI mode,
/// and no command issued or outstanding on any implemented port (PxCI,
/// PxSACT; Codex bind-migrate r4, high 4): stopping the engine under a
/// firmware-issued write does not complete it, and the takeover path
/// leaves such a controller as found for the same reason
/// (`ahci_command::port_state`).
fn ahci_check(io: &mut impl Regs) -> Result<(), Failure> {
    let cap2 = io.read32(AHCI_CAP2);
    if cap2 == u32::MAX {
        return Err(Failure::Unconfirmed("device-gone"));
    }
    if cap2 & AHCI_CAP2_BOH != 0 && io.read32(AHCI_BOHC) & AHCI_BOHC_BOS != 0 {
        return Err(Failure::FirmwareOwned("bios-owned"));
    }
    if io.read32(AHCI_GHC) & AHCI_GHC_AE == 0 {
        return Err(Failure::Unconfirmed("ahci-mode-off"));
    }
    let implemented = io.read32(AHCI_PI);
    for port in (0..32).filter(|port| implemented & (1 << port) != 0) {
        let at = port * AHCI_PORT_STRIDE;
        let (command, issued, active) = (
            io.read32(AHCI_PORT_CMD + at),
            io.read32(AHCI_PORT_CI + at),
            io.read32(AHCI_PORT_SACT + at),
        );
        // Mutant: commands still issued are stopped under.
        if crate::ahci_command::port_state(command, issued, active)
            == crate::ahci_command::PortState::Pending
            && !cfg!(absd_mutant_bind_ahci_pending_ignored)
        {
            return Err(Failure::Unconfirmed("commands-pending"));
        }
    }
    Ok(())
}

/// The I219's reads before any write: present, and the ME does not manage
/// the MAC (review R2 N-a, R3-S4: `i219::firmware_manages`).
fn i219_check(io: &mut impl Regs) -> Result<(), Failure> {
    let firmware = io.read32(NIC_FWSM);
    if firmware == u32::MAX {
        return Err(Failure::Unconfirmed("device-gone"));
    }
    if crate::i219::firmware_manages(firmware) {
        return Err(Failure::FirmwareOwned("amt-manageability"));
    }
    Ok(())
}

fn e1000_check(io: &mut impl Regs) -> Result<(), Failure> {
    if io.read32(NIC_STATUS) == u32::MAX {
        return Err(Failure::Unconfirmed("device-gone"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
