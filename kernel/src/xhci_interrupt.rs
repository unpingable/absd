//! BSP-only MSI-X or MSI transport (`xhci_irq::select`). APs never own this route and
//! no event-ring access in ISR.
use crate::{ap, mmio, pci, serial};
use absd_kernel::{
    interrupt_vector,
    pci_interrupt::{ConfigSpace, Msix},
    xhci_irq::{self, Error, MsiRoute, Selected, State},
    xhci_ring::Layout,
};
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

pub static STATE: State = State::new();
static EOI: AtomicU64 = AtomicU64::new(0);
static VECTOR_CONTROL: AtomicU64 = AtomicU64::new(0);
/// MSI has no mask the ISR may reach: mask bits are optional and live in
/// configuration space, whose address/data port pair is not ISR-safe. The
/// storm fence for an MSI route is interrupter 0's IMAN instead (one MMIO
/// dword, like the MSI-X vector control).
static INTERRUPTER: AtomicU64 = AtomicU64::new(0);

struct Config(pci::Function);
impl ConfigSpace for Config {
    fn read32(&mut self, offset: u8) -> u32 {
        pci::read32(self.0, offset)
    }
}

#[derive(Clone, Copy)]
enum Transport {
    Msix {
        capability: Msix,
        msi: Option<u8>,
        table: u64,
    },
    Msi {
        capability: MsiRoute,
        msix: Option<u8>,
        iman: u64,
    },
}

pub struct Route {
    function: pci::Function,
    transport: Transport,
    lapic: u64,
    destination: u8,
    touched: bool,
}

fn read(address: u64) -> u32 {
    if crate::xhci::probe_fenced() {
        return u32::MAX;
    }
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
/// A store to the controller's MSI-X table or interrupter registers:
/// through the device gate (`device_mmio`, Codex review r3), from the ISR
/// too, which knows the function from [`DEVICE`].
fn device_write(function: pci::Function, address: u64, value: u32) {
    if crate::xhci::probe_fenced() {
        return;
    }
    crate::device_mmio::write32(function, address, value);
}
/// The BSP LAPIC's EOI: the CPU's side, never the device's.
fn lapic_write(address: u64, value: u32) {
    unsafe { core::ptr::write_volatile(address as *mut u32, value) };
}
/// The routed controller's function, for the ISR's device stores
/// (bus << 16 | device << 8 | function; `u32::MAX` before a route).
static DEVICE: AtomicU32 = AtomicU32::new(u32::MAX);
fn device() -> Option<pci::Function> {
    let packed = DEVICE.load(Ordering::Acquire);
    (packed != u32::MAX).then_some(pci::Function {
        bus: (packed >> 16) as u8,
        device: (packed >> 8) as u8,
        function: packed as u8,
    })
}

impl Route {
    /// Caller already owns the function. This maps/initializes only the
    /// BSP LAPIC; it never changes a controller interrupt control here.
    pub fn prepare(
        function: pci::Function,
        registers: u64,
        layout: Layout,
        hcsparams1: u32,
        extended: (u64, u64),
    ) -> Result<Self, Error> {
        let max_intrs = ((hcsparams1 >> 8) & 0x7ff) as u16;
        let selected =
            xhci_irq::discover_and_select(&mut Config(function), layout, max_intrs, extended)?;
        let transport = match selected {
            Selected::Msix { msix, msi } => {
                serial::write("XHCI INTERRUPT mode=msix vectors=");
                serial::decimal(u64::from(msix.vectors));
                serial::write("\n");
                Transport::Msix {
                    capability: msix,
                    msi,
                    table: registers + msix.table.offset,
                }
            }
            Selected::Msi {
                msi,
                msix,
                msix_refusal,
            } => {
                let _ = writeln!(
                    serial::Serial,
                    "XHCI INTERRUPT mode=msi vectors=1 capable={} address64={} per_vector_mask={} interrupters=1/{}",
                    msi.capable,
                    msi.address64 as u8,
                    msi.per_vector_mask as u8,
                    max_intrs
                );
                if let Some(refusal) = msix_refusal {
                    let _ = writeln!(
                        serial::Serial,
                        "XHCI INTERRUPT msix=unused reason={refusal:?}"
                    );
                }
                Transport::Msi {
                    capability: msi,
                    msix,
                    // Interrupter 0's IMAN (xHCI 1.2 §5.5.2.1).
                    iman: registers + layout.runtime + 0x20,
                }
            }
        };
        let features = core::arch::x86_64::__cpuid(1);
        if features.edx & (1 << 9) == 0 {
            return Err(Error::Apic);
        }
        let (low, high): (u32, u32);
        unsafe {
            core::arch::asm!("rdmsr",in("ecx")0x1bu32,out("eax")low,out("edx")high,options(nomem,nostack));
        }
        if low & (1 << 8) == 0 || low & (1 << 10) != 0 {
            return Err(Error::Apic);
        }
        let physical = ((u64::from(high) << 32) | u64::from(low)) & 0x000f_ffff_ffff_f000;
        let regions_before = mmio::snapshot().1;
        let lapic = mmio::map(physical, 4096, mmio::Cache::Uncached).map_err(|_| Error::Map)?;
        let regions_after = mmio::snapshot().1;
        serial::write("XHCI LAPIC MMIO regions_added=");
        serial::decimal((regions_after - regions_before) as u64);
        serial::write(" regions_used=");
        serial::decimal(regions_after as u64);
        serial::write("\n");
        ap::configure_bsp_lapic_mapping(lapic);
        ap::enable_bsp_lapic();
        if read(lapic + 0x80) & 0xff >= u32::from(interrupt_vector::USB) {
            return Err(Error::Apic);
        }
        let destination = (read(lapic + 0x20) >> 24) as u8;
        // A retired candidate may have used the other transport. Its
        // storm mask must never be written under the new device's identity.
        VECTOR_CONTROL.store(0, Ordering::Release);
        INTERRUPTER.store(0, Ordering::Release);
        EOI.store(lapic + 0xb0, Ordering::Release);
        DEVICE.store(
            (u32::from(function.bus) << 16)
                | (u32::from(function.device) << 8)
                | u32::from(function.function),
            Ordering::Release,
        );
        Ok(Self {
            function,
            transport,
            lapic,
            destination,
            touched: false,
        })
    }
    pub fn destination(&self) -> u8 {
        self.destination
    }
    pub fn configure(&mut self, generation: u64) -> Result<(), Error> {
        self.touched = true;
        let destination = self.destination;
        match self.transport {
            Transport::Msix {
                capability,
                msi,
                table,
            } => {
                xhci_irq::configure_msix(
                    self,
                    capability,
                    msi,
                    destination,
                    interrupt_vector::USB,
                )?;
                if self.pending() {
                    return Err(Error::Drain);
                }
                fence(Ordering::SeqCst);
                VECTOR_CONTROL.store(table + 12, Ordering::Release);
            }
            Transport::Msi {
                capability,
                msix,
                iman,
            } => {
                xhci_irq::configure_msi(
                    self,
                    capability,
                    msix,
                    destination,
                    interrupt_vector::USB,
                )?;
                if self.pending() {
                    return Err(Error::Drain);
                }
                fence(Ordering::SeqCst);
                INTERRUPTER.store(iman, Ordering::Release);
            }
        }
        STATE.arm(generation);
        Ok(())
    }
    /// Deferred recovery keeps route work below its fixed per-tick budget.
    /// The MSI route is a fixed handful of configuration accesses.
    pub fn runtime_capable(&self) -> bool {
        match self.transport {
            Transport::Msix { capability, .. } => capability.vectors <= 32,
            Transport::Msi { .. } => true,
        }
    }

    pub fn runtime_rearm(&mut self, generation: u64) -> Result<(), Error> {
        crate::kernel_lock::assert_bsp_device_access();
        // Keep the boot binding across controller reset. No discovery,
        // mapping or retargeting once APs can be running.
        if read(self.lapic + 0x20) >> 24 != u32::from(self.destination) {
            return Err(Error::Apic);
        }
        if let Transport::Msix { capability, .. } = self.transport
            && !self.runtime_capable()
        {
            return Err(Error::Interrupters {
                vectors: capability.vectors,
                max: 32,
            });
        }
        self.configure(generation)
    }
    /// Caller rechecks legacy ownership immediately before this operation.
    pub fn enable(&mut self, masked: bool) -> Result<(), Error> {
        fence(Ordering::SeqCst);
        match self.transport {
            Transport::Msix { capability, .. } => xhci_irq::enable_msix(self, capability, masked),
            Transport::Msi { capability, .. } => xhci_irq::enable_msi(self, capability, masked),
        }
    }
    /// The IMAN value that acknowledges and re-enables interrupter 0 after
    /// an event is consumed: IP is RW1C and IE stays set (xHCI 1.2
    /// §5.5.2.1). Once the ISR has fenced a storming MSI route by clearing
    /// IE, the foreground must not set it again: IP is still cleared.
    pub fn interrupter_rearm(&self) -> u32 {
        match self.transport {
            Transport::Msi { .. } if STATE.check().is_err() => 1,
            _ => 3,
        }
    }
    pub fn pending(&self) -> bool {
        let vector = u64::from(interrupt_vector::USB);
        let bit = 1u32 << (vector % 32);
        let bank = 16 * (vector / 32);
        (read(self.lapic + 0x100 + bank) | read(self.lapic + 0x200 + bank)) & bit != 0
    }
    /// Transport is fenced before IF may be enabled by the drain loop.
    /// Permanent gate/ISR and static storage remain valid even on failure.
    /// The operator's R1 (audit #6): the route off in configuration space
    /// only, then the software state retired. No MMIO: the table is not
    /// touched. Whether the read-back held.
    pub fn close(&mut self) -> bool {
        if !self.touched {
            return true;
        }
        let closed = match self.transport {
            Transport::Msix { capability, .. } => xhci_irq::close_msix(self, capability),
            Transport::Msi { capability, .. } => xhci_irq::disable_msi(self, capability).is_ok(),
        };
        STATE.retire();
        closed
    }

    pub fn disable(&mut self) -> Result<(), Error> {
        if !self.touched {
            return Ok(());
        }
        match self.transport {
            Transport::Msix {
                capability, table, ..
            } => {
                let result = xhci_irq::disable_msix(self, capability);
                STATE.retire();
                // Readback after configuration disable and the posted table mask.
                let _ = read(table + 12);
                result
            }
            Transport::Msi { capability, .. } => {
                // Every step is a configuration access with its own readback.
                let result = xhci_irq::disable_msi(self, capability);
                STATE.retire();
                result
            }
        }
    }
    fn msix(&self) -> (Msix, u64) {
        match self.transport {
            Transport::Msix {
                capability, table, ..
            } => (capability, table),
            Transport::Msi { .. } => unreachable!("MSI-X table access on an MSI route"),
        }
    }
}

impl xhci_irq::MsiAccess for Route {
    fn read(&mut self, offset: u8) -> u32 {
        pci::read32(self.function, offset)
    }
    fn write(&mut self, offset: u8, value: u32) {
        pci::write32(self.function, offset, value);
    }
}

impl xhci_irq::MsixAccess for Route {
    fn config_read(&mut self, offset: u8) -> u32 {
        pci::read32(self.function, offset)
    }
    fn config_write(&mut self, offset: u8, value: u32) {
        pci::write32(self.function, offset, value);
    }
    fn entry_read(&mut self, index: u16, word: u8) -> u32 {
        let (capability, table) = self.msix();
        assert!(index < capability.vectors && word < 4);
        read(table + 16 * u64::from(index) + 4 * u64::from(word))
    }
    fn entry_write(&mut self, index: u16, word: u8, value: u32) {
        let (capability, table) = self.msix();
        assert!(index < capability.vectors && word < 4);
        device_write(
            self.function,
            table + 16 * u64::from(index) + 4 * u64::from(word),
            value,
        );
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xhci_interrupt() {
    crate::kernel_lock::assert_bsp_device_access();
    if STATE.interrupt()
        && let Some(function) = device()
    {
        let control = VECTOR_CONTROL.load(Ordering::Acquire);
        if control != 0 {
            device_write(function, control, read(control) | 1);
            let _ = read(control);
        }
        // MSI storm fence: IMAN.IE = 0. IP is RW1C, so writing 0 leaves it
        // set and interrupter 0 cannot assert again (xHCI 1.2 §4.17.2,
        // §5.5.2.1). Foreground IMAN writes are whole-register writes made
        // with IF clear, so there is no read-modify-write to race.
        let iman = INTERRUPTER.load(Ordering::Acquire);
        if iman != 0 {
            device_write(function, iman, 0);
            let _ = read(iman);
        }
    }
    let eoi = EOI.load(Ordering::Acquire);
    if eoi != 0 {
        lapic_write(eoi, 0);
    }
}

/// The route's storm fence as the device shows it, read before the
/// fixture's first entry, after `INTERRUPT_BUDGET` entries, and after the
/// entry that crosses the budget. All three reads precede any foreground
/// cleanup, which clears IMAN.IE and masks the table itself.
#[cfg(feature = "test-init")]
#[derive(Clone, Copy)]
pub struct StormFence {
    pub transport: &'static str,
    pub before: bool,
    pub budget: bool,
    pub after: bool,
}

#[cfg(feature = "test-init")]
fn software_entry() {
    unsafe {
        core::arch::asm!("int {vector}",vector=const interrupt_vector::USB);
    }
}

#[cfg(feature = "test-init")]
impl Route {
    /// Whether the device-side fence is up: MSI-X vector 0's mask bit, or
    /// for MSI interrupter 0's IMAN.IE clear.
    fn fenced(&self) -> bool {
        match self.transport {
            Transport::Msix { table, .. } => read(table + 12) & 1 != 0,
            Transport::Msi { iman, .. } => read(iman) & 2 == 0,
        }
    }

    /// Deterministic entry fixture uses the real gate/stub/ISR, with no
    /// device claim that these software interrupts were hardware messages.
    /// Only the ISR can raise the fence between the reads.
    pub fn inject_storm(&self) -> StormFence {
        let transport = match self.transport {
            Transport::Msix { .. } => "msix",
            Transport::Msi { .. } => "msi",
        };
        let before = self.fenced();
        for _ in 0..xhci_irq::INTERRUPT_BUDGET {
            software_entry();
        }
        let budget = self.fenced();
        software_entry();
        StormFence {
            transport,
            before,
            budget,
            after: self.fenced(),
        }
    }
}

/// Explicit recovery qualification fixture, never a device MSI-X claim.
#[cfg(feature = "fault-qualification")]
pub fn inject_late_entry() {
    unsafe {
        core::arch::asm!("int {vector}", vector=const interrupt_vector::USB);
    }
}
