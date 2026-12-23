//! Pure admission rules for the #218 user-space device owner
//! (`src/syscalls/udev.rs`, feature `udev-experiment`), kept here so the
//! host test suite exercises every guard. Nothing in this module touches a
//! device; the syscall layer reads registers and asks these questions.

/// The program index the boot-selected external workload runs under: the
/// only process that may open the `udev=` function.
pub const OWNER_PROGRAM: u64 = crate::program::EXTERNAL_WORKLOAD;

pub const PAGE: u64 = 4096;

/// Rows of the boot memory map a `RamMap` holds; a longer map is refused.
pub const MAX_RAM_ROWS: usize = 128;

/// The RAM of the boot memory map: every row the firmware did not type
/// reserved (2). The kernel image, boot modules, the boot information
/// block and the allocator's own table all lie in such rows, whether or
/// not the allocator tracks them, so nothing here is ever a device page.
#[derive(Clone, Copy)]
pub struct RamMap {
    rows: [(u64, u64); MAX_RAM_ROWS],
    count: usize,
}

impl RamMap {
    pub const EMPTY: Self = Self {
        rows: [(0, 0); MAX_RAM_ROWS],
        count: 0,
    };

    /// From a whole Multiboot2 information block: the rows of every
    /// memory-map tag, as the boot allocator and the RAM block backend read
    /// them (`load_memory_map`, `ram_block::find`), so a row any boot
    /// consumer took for RAM is RAM here. `None` when there is no memory
    /// map, a malformed one, no RAM row, a row that overflows, or more RAM
    /// rows than fit: the caller then offers no function.
    pub fn from_boot_info(info: &[u8]) -> Option<Self> {
        let mut map = Self::EMPTY;
        for (kind, tag) in crate::survey_facts::tags(info) {
            if kind != crate::survey_facts::TAG_MEMORY_MAP {
                continue;
            }
            let stride = u32::from_le_bytes(tag.get(8..12)?.try_into().ok()?) as usize;
            if tag.len() < 16 || stride < 24 || !(tag.len() - 16).is_multiple_of(stride) {
                return None;
            }
            for (base, length, kind) in crate::acpi::memory_map_entries(tag) {
                let end = base.checked_add(length)?;
                if kind == 2 || length == 0 {
                    continue;
                }
                *map.rows.get_mut(map.count)? = (base, end);
                map.count += 1;
            }
        }
        (map.count != 0).then_some(map)
    }

    pub fn rows(&self) -> &[(u64, u64)] {
        &self.rows[..self.count]
    }

    /// Whether any byte of `[start, end)` is RAM.
    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.rows().iter().any(|row| start < row.1 && row.0 < end)
    }
}
pub const MAX_BAR_BYTES: u64 = 16 << 20;
pub const COMMAND: u64 = 0x04;
const COMMAND_MEMORY: u32 = 1 << 1;
const COMMAND_MASTER: u32 = 1 << 2;
const COMMAND_INTX_DISABLE: u32 = 1 << 10;

/// A parsed `udev=BB:DD.F` word: (bus, device, function).
pub fn parse(word: &[u8]) -> Option<(u8, u8, u8)> {
    let s = core::str::from_utf8(word).ok()?;
    let (bus, rest) = s.split_once(':')?;
    let (device, function) = rest.split_once('.')?;
    if bus.len() != 2 || device.len() != 2 || function.len() != 1 {
        return None;
    }
    let bus = u8::from_str_radix(bus, 16).ok()?;
    let device = u8::from_str_radix(device, 16).ok()?;
    let function = function.parse::<u8>().ok()?;
    (device < 32 && function < 8).then_some((bus, device, function))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenRefusal {
    /// Not the boot-selected external workload.
    Program,
    /// No function answers at the named address.
    Absent,
    /// Not a type-0 (endpoint) header: a bridge's BAR slots are its windows.
    HeaderType,
    /// A bridge class (06), the host bridge included.
    Bridge,
    /// Bus mastering read back set after it was cleared.
    BusMasterStuck,
}

/// Who may open, and what may be opened. `id` is config dword 0, `class`
/// dword 0x08, `header` dword 0x0c.
pub fn admit_open(program: u64, id: u32, class: u32, header: u32) -> Result<(), OpenRefusal> {
    if program != OWNER_PROGRAM {
        return Err(OpenRefusal::Program);
    }
    if id & 0xffff == 0xffff || id & 0xffff == 0 {
        return Err(OpenRefusal::Absent);
    }
    if (header >> 16) & 0x7f != 0 {
        return Err(OpenRefusal::HeaderType);
    }
    if class >> 24 == 0x06 {
        return Err(OpenRefusal::Bridge);
    }
    Ok(())
}

/// After clearing bus mastering at open: the command register read back.
pub fn bus_master_clear(command: u16) -> Result<(), OpenRefusal> {
    if u32::from(command) & COMMAND_MASTER != 0 {
        Err(OpenRefusal::BusMasterStuck)
    } else {
        Ok(())
    }
}

/// A BAR may be mapped only if it is exactly whole pages, naturally aligned
/// (so the mapping is the BAR and nothing else) and at most 16 MiB.
pub fn admit_bar(base: u64, size: u64) -> bool {
    size != 0
        && size <= MAX_BAR_BYTES
        && size.is_multiple_of(PAGE)
        && size.is_power_of_two()
        && base.is_multiple_of(size)
        && base.checked_add(size).is_some()
}

/// One MSI-X structure (the vector table or the pending-bit array) as the
/// function's MSI-X capability places it: BAR index, byte offset, length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsixWindow {
    pub bar: u8,
    pub offset: u64,
    pub bytes: u64,
}

/// The largest BAR, in pages, a partial map covers (one mask bit per page).
pub const PARTIAL_BAR_MAX_PAGES: u64 = 64;

/// The pages of BAR `index` (`size` bytes; [`bar_map_plan`] admits the BAR
/// first, but this is total on any size) that hold any byte of an MSI-X
/// table or pending array, as a mask (bit k = page k). A partial map leaves
/// exactly those pages unmapped, so no mapping lets the owner write a
/// message address or data the kernel did not choose (a device that exposes
/// its configuration through its own MMIO is outside what a mapping rule
/// can bound). `Some(0)`: no MSI-X structure on this BAR. `None` (refuse): a
/// structure that is empty, wraps or runs past the BAR, a holed BAR over
/// [`PARTIAL_BAR_MAX_PAGES`], a hole at page 64 or beyond, or holes covering
/// every page.
pub fn msix_holes(index: u8, size: u64, windows: [Option<MsixWindow>; 2]) -> Option<u64> {
    let pages = size / PAGE;
    let mut holes = 0u64;
    for window in windows.into_iter().flatten() {
        if window.bar != index {
            continue;
        }
        let end = window.offset.checked_add(window.bytes)?;
        if window.bytes == 0 || end > size || pages > PARTIAL_BAR_MAX_PAGES {
            return None;
        }
        for page in window.offset / PAGE..end.div_ceil(PAGE) {
            if page >= PARTIAL_BAR_MAX_PAGES {
                return None;
            }
            holes |= 1 << page;
        }
    }
    let all = if pages >= 64 {
        u64::MAX
    } else {
        (1u64 << pages) - 1
    };
    if holes != 0 && holes & all == all {
        return None;
    }
    Some(holes)
}

/// Whether page `page` is a hole in `holes` (pages past the mask never are).
pub fn is_hole(holes: u64, page: u64) -> bool {
    page < 64 && (holes >> page) & 1 != 0
}

/// A partial map is admitted only when the owner names the pages it needs
/// (`needed`, at least one, all inside the BAR) and none of them is a hole.
/// `needed` is the owner's own declaration: it makes a driver that would
/// touch an MSI-X page fail at map time rather than fault later, and bounds
/// nothing; the holes are the bound.
pub fn admit_partial(pages: u64, holes: u64, needed: u64) -> bool {
    let all = if pages >= 64 {
        u64::MAX
    } else {
        (1u64 << pages) - 1
    };
    pages != 0
        && pages <= PARTIAL_BAR_MAX_PAGES
        && needed != 0
        && needed & !all == 0
        && needed & holes == 0
}

/// The MSI-X table and pending array as the kernel's own capability walk
/// found them, both, with their exact lengths: the input to every map.
pub fn msix_windows(msix: &crate::pci_interrupt::Msix) -> [Option<MsixWindow>; 2] {
    [msix.table, msix.pending].map(|r| {
        Some(MsixWindow {
            bar: r.bar,
            offset: r.offset,
            bytes: r.bytes,
        })
    })
}

/// `map_bar` flag: leave the MSI-X table and pending-array pages unmapped.
pub const MAP_PARTIAL: u64 = 1 << 8;

/// A `map_bar` request word: the BAR index (0-5) and whether the map is
/// partial. Any other bit set, or an index above 5, refuses.
pub fn map_bar_request(b: u64) -> Option<(usize, bool)> {
    let index = (b & 0xff) as usize;
    if b & !(0xff | MAP_PARTIAL) != 0 || index > 5 {
        return None;
    }
    Some((index, b & MAP_PARTIAL != 0))
}

/// The hole mask for one BAR map, or `None` to refuse. The BAR is admitted
/// first ([`admit_bar`]: whole, aligned, power-of-two pages), so the hole
/// computation only ever sees an admitted size. A map that is not partial
/// is refused if the BAR holds any MSI-X structure; a partial map must
/// pass [`admit_partial`].
pub fn bar_map_plan(
    base: u64,
    size: u64,
    index: u8,
    windows: [Option<MsixWindow>; 2],
    partial: bool,
    needed: u64,
) -> Option<u64> {
    if !admit_bar(base, size) {
        return None;
    }
    let holes = msix_holes(index, size, windows)?;
    if !partial {
        return (holes == 0).then_some(0);
    }
    admit_partial(size / PAGE, holes, needed).then_some(holes)
}

/// Pages a recorded BAR mapping actually maps: its pages less its holes.
/// Revocation must find exactly this many, or the successor is refused.
pub fn mapped_pages(pages: u64, holes: u64) -> u64 {
    pages - u64::from(holes.count_ones())
}

/// A config access is well formed: width 1, 2 or 4, naturally aligned,
/// inside the 256-byte space. `offset` is the caller's raw value.
pub fn config_access_valid(offset: u64, width: u64) -> bool {
    matches!(width, 1 | 2 | 4)
        && offset < 256
        && offset + width <= 256
        && offset.is_multiple_of(width)
}

/// The dword to write for a permitted config write, or `None` when the
/// write is refused. Writes are 16-bit, to the low word of three dwords;
/// the upper (status) half is written zero so no write-one-to-clear bit is
/// touched. Command writes keep memory decode as given, may keep or clear
/// bus mastering (the guarded writer never sets it from clear), and always
/// keep INTx masked. `pcie_cap` is the PCIe capability offset (0 = none).
pub fn config_write(offset: u64, width: u64, value: u64, pcie_cap: u8) -> Option<u32> {
    if !config_access_valid(offset, width) || width != 2 {
        return None;
    }
    let value = (value & 0xffff) as u32;
    if offset == COMMAND {
        return Some((value & (COMMAND_MEMORY | COMMAND_MASTER)) | COMMAND_INTX_DISABLE);
    }
    let cap = u64::from(pcie_cap);
    if cap >= 0x40 && (offset == cap + 0x10 || offset == cap + 0x28) {
        return Some(value);
    }
    None
}

/// Maps pages `0..pages` with `map`, or none of them: if page `k` fails,
/// pages `0..k` are unmapped again (in reverse) before the error returns.
/// A part-mapped BAR would survive revocation, which walks only recorded
/// mappings.
pub fn map_all_or_none<S, E>(
    state: &mut S,
    pages: u64,
    mut map: impl FnMut(&mut S, u64) -> Result<(), E>,
    mut unmap: impl FnMut(&mut S, u64),
) -> Result<(), E> {
    for page in 0..pages {
        if let Err(e) = map(state, page) {
            for done in (0..page).rev() {
                unmap(state, done);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// The successor grant (in-boot restart): generations, the quiesce
/// evidence and its one gate. Compiled only with the feature (and for the
/// host tests), so a default kernel carries none of it.
#[cfg(any(test, feature = "udev-experiment"))]
mod successor {
    use super::{COMMAND_MASTER, COMMAND_MEMORY};

    /// Handle generations. Each ownership of the function is one generation;
    /// the handle minted at open carries it. The generation ends with its
    /// owner (exit, fault, last-handle close, relinquish), so a handle that
    /// outlives its ownership never names a later owner's device. `None`:
    /// no generation is left, and nothing is granted again this boot.
    pub const FIRST_GENERATION: u32 = 1;
    pub fn next_generation(ended: u32) -> Option<u32> {
        ended.checked_add(1)
    }

    /// Whether a handle minted in generation `handle` names the function now:
    /// only while that generation is the live one and has an owner.
    pub fn handle_current(handle: u32, live: u32, owned: bool) -> bool {
        owned && handle >= FIRST_GENERATION && handle == live
    }

    /// Ticks (1 ms) the parent bridge holds its secondary bus in reset, and
    /// ticks left afterwards before the function's configuration is read
    /// (PCIe: 1 ms minimum reset, 100 ms before the first configuration
    /// request; both doubled).
    pub const RESET_ASSERT_TICKS: u64 = 2;
    pub const RESET_SETTLE_TICKS: u64 = 200;
    /// Bridge Control's Secondary Bus Reset, in config dword 0x3c.
    pub const BRIDGE_CONTROL: u8 = 0x3c;
    pub const BRIDGE_BUS_RESET: u32 = 1 << 22;

    /// Why no successor may own the function. Latched for the rest of the boot.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum SuccessorRefusal {
        /// Owner teardown did not read bus mastering back off.
        TeardownBusMaster,
        /// Owner teardown did not read MSI back off.
        TeardownMsi,
        /// The function sits on a root bus: no bridge can reset it.
        NoBridge,
        /// The bridge's reset would reach something else: another function on
        /// the secondary bus, or a deeper bus.
        BridgeShared,
        /// The function could not be put in a state a reset would visibly end.
        WitnessUnarmed,
        /// The bridge's reset bit did not read back as written.
        BridgeControl,
        /// After the reset the function still decodes or keeps its BARs.
        ResetNotObserved,
        /// No trusted helper knows how to stop this device, or it cannot
        /// reach it. A bus reset alone is not a stop (see `Helper`).
        NoHelper,
        /// The helper's stop was not read back from the device.
        DeviceNotStopped,
        /// The function raised an interrupt after its owner's teardown.
        OrphanedInterrupt,
        /// Configuration did not read back as the containment-at-open record.
        RestoreMismatch,
        /// Bus mastering read back on after the reset and restore.
        BusMasterOn,
        /// MSI or MSI-X read back enabled after the reset and restore.
        InterruptsOn,
        /// A former owner's address space still maps a BAR or the region.
        OldMappings,
        /// The retained region did not read back all zero.
        RegionNotZero,
        /// The generation counter is exhausted.
        Generations,
    }

    /// The parent bridge whose secondary bus reset quiesces the function on
    /// `bus`: a type-1 function whose secondary and subordinate bus are both
    /// that bus (nothing deeper), with no other function on it. `header` is the
    /// candidate's config dword 0x0c, `buses` its dword 0x18.
    pub fn admit_bridge(
        header: u32,
        buses: u32,
        bus: u8,
        others_on_bus: u32,
    ) -> Result<(), SuccessorRefusal> {
        if bus == 0 || (header >> 16) & 0x7f != 1 || (buses >> 8) & 0xff != u32::from(bus) {
            return Err(SuccessorRefusal::NoBridge);
        }
        if (buses >> 16) & 0xff != u32::from(bus) || others_on_bus != 0 {
            return Err(SuccessorRefusal::BridgeShared);
        }
        Ok(())
    }

    /// The function's containment-at-open configuration, recorded at its first
    /// open (after bus mastering, MSI and MSI-X were cleared and read back and
    /// before any owner call could run), and the only state a successor is
    /// handed: the low command word, the six BAR dwords and the three PCIe
    /// control words an owner or the reset can change (Device Control, Link
    /// Control, Device Control 2; zero without a PCIe capability).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Containment {
        pub command: u16,
        pub bars: [u32; 6],
        pub pcie: [u16; 3],
    }
    /// Offsets of those three words from the PCIe capability.
    pub const PCIE_CONTROL: [u8; 3] = [0x08, 0x10, 0x28];
    /// The highest offset at which a PCIe capability still fits the
    /// 256-byte space with its whole 0x3c-byte structure.
    pub const PCIE_CAPABILITY_MAX: u8 = 0xc4;

    /// The PCIe capability offset the kernel will use, from the pointer
    /// found in the device's own capability list: a pointer below the
    /// capability area, unaligned, or so high that the capability's
    /// registers would not fit the space, counts as no capability (0).
    pub fn pcie_capability(found: u8) -> u8 {
        if (0x40..=PCIE_CAPABILITY_MAX).contains(&found) && found & 3 == 0 {
            found
        } else {
            0
        }
    }

    /// The config dword at `offset` from a capability at `capability`, both
    /// device-described: `None` unless there is a capability and the dword
    /// lies, aligned, inside the 256-byte space. Never wraps.
    pub fn config_register(capability: u8, offset: u8) -> Option<u8> {
        if capability < 0x40 {
            return None;
        }
        capability
            .checked_add(offset)
            .filter(|register| register & 3 == 0 && *register <= 0xfc)
    }

    /// The address bits of each BAR dword: everything but the type flags of a
    /// low dword, all of the upper dword of a 64-bit memory BAR.
    pub fn bar_address_masks(bars: &[u32; 6]) -> [u32; 6] {
        let mut masks = [0u32; 6];
        let mut index = 0;
        while index < 6 {
            let low = bars[index];
            if low & 1 != 0 {
                masks[index] = !0x3;
            } else {
                masks[index] = !0xf;
                if (low >> 1) & 3 == 2 && index < 5 {
                    index += 1;
                    masks[index] = u32::MAX;
                }
            }
            index += 1;
        }
        masks
    }

    fn assigned(bars: &[u32; 6], masks: &[u32; 6]) -> bool {
        bars.iter().zip(masks).any(|(bar, mask)| bar & mask != 0)
    }

    /// Before the reset: the function decodes memory and holds at least one
    /// assigned BAR, so a reset that reaches it is visible as both ending.
    /// Otherwise the reset could not be told from no reset.
    pub fn reset_witness_armed(command: u16, bars: &[u32; 6], record: &Containment) -> bool {
        u32::from(command) & COMMAND_MEMORY != 0 && assigned(bars, &bar_address_masks(&record.bars))
    }

    /// After the reset: I/O decode, memory decode and bus mastering all read
    /// clear and no BAR holds an address. A function that still decodes, or
    /// still has a BAR, was not reset.
    pub fn reset_observed(command: u16, bars: &[u32; 6], record: &Containment) -> bool {
        u32::from(command) & (1 | COMMAND_MEMORY | COMMAND_MASTER) == 0
            && !assigned(bars, &bar_address_masks(&record.bars))
    }

    /// After the restore: the command word, every BAR dword and the three
    /// PCIe control words read back exactly as recorded, and the record
    /// itself never had bus mastering.
    pub fn restored(found: &Containment, record: &Containment) -> bool {
        u32::from(record.command) & COMMAND_MASTER == 0 && found == record
    }

    /// The writes that program one MSI message, in order, for the layout
    /// the capability's control word declares: `(config register, value)`.
    /// 32-bit: message address at +4, data at +8. 64-bit: address low at
    /// +4, address high (zero) at +8, data at +12 and, with per-vector
    /// masking, the mask register (zero: unmasked) at +16. The mask
    /// register of a 32-bit layout is not touched (as #218). `None` when
    /// any register of the layout would leave the space: then nothing is
    /// written at all.
    pub fn msi_program(
        capability: u8,
        control: u16,
        address: u32,
        vector: u8,
    ) -> Option<[Option<(u8, u32)>; 4]> {
        let wide = control & (1 << 7) != 0;
        let masked = wide && control & (1 << 8) != 0;
        let at = |offset| config_register(capability, offset);
        let data = u32::from(vector);
        Some(if wide {
            [
                Some((at(4)?, address)),
                Some((at(8)?, 0)),
                Some((at(12)?, data)),
                if masked { Some((at(16)?, 0)) } else { None },
            ]
        } else {
            [Some((at(4)?, address)), Some((at(8)?, data)), None, None]
        })
    }

    /// A function's address: (bus, device, function).
    pub type Address = (u8, u8, u8);

    /// The search for the bridge above `target`, fed every present function
    /// once: counts what else sits on the target's bus and the bridges
    /// whose secondary bus is that bus.
    pub struct BridgeSearch {
        target: Address,
        others: u32,
        first_peer: Option<Address>,
        candidates: u32,
        found: Option<(Address, u32, u32)>,
    }

    impl BridgeSearch {
        pub const fn new(target: Address) -> Self {
            Self {
                target,
                others: 0,
                first_peer: None,
                candidates: 0,
                found: None,
            }
        }

        /// `header` is the function's config dword 0x0c, `buses` 0x18.
        pub fn visit(&mut self, at: Address, header: u32, buses: u32) {
            if at.0 == self.target.0 && at != self.target {
                self.others += 1;
                self.first_peer.get_or_insert(at);
            }
            if (header >> 16) & 0x7f == 1 && (buses >> 8) & 0xff == u32::from(self.target.0) {
                self.candidates += 1;
                self.found.get_or_insert((at, header, buses));
            }
        }

        /// Diagnostic evidence from the same census, never reset authority.
        pub fn conflict(&self) -> (Option<Address>, Option<Address>) {
            (self.found.map(|(at, _, _)| at), self.first_peer)
        }

        /// The one bridge whose reset reaches the target and nothing else.
        /// Two bridges claiming the bus is a topology this does not
        /// understand: refused, not guessed.
        pub fn finish(self) -> Result<Address, SuccessorRefusal> {
            let Some((bridge, header, buses)) = self.found else {
                return Err(SuccessorRefusal::NoBridge);
            };
            if self.candidates != 1 {
                return Err(SuccessorRefusal::BridgeShared);
            }
            admit_bridge(header, buses, self.target.0, self.others)?;
            Ok(bridge)
        }
    }

    /// A device the kernel itself can stop and read back stopped, without
    /// the old driver. The bus reset is not enough: on the RTL8125B the
    /// host's bus reset leaves the MAC's transmit and receive enables, its
    /// interrupt mask and its ring addresses exactly as the dead owner set
    /// them (measured, lane udev-restart-20261112). A device with no helper
    /// is never granted to a successor.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Helper {
        /// `absd_kernel::rtl8125::quiesce` (the native driver's release
        /// sequence, #109) through the function's I/O BAR.
        Rtl8125,
    }

    /// The helper for a function, by config dword 0 (device:vendor).
    pub fn helper_for(id: u32) -> Option<Helper> {
        (id == 0x8125_10ec).then_some(Helper::Rtl8125)
    }

    /// The I/O ports the RTL8125 helper drives: BAR 0 of the record, an
    /// assigned 256-port I/O BAR above the legacy and configuration ports,
    /// with I/O decoding on in the record. The kernel maps no BAR that an
    /// owner maps, so the helper does not use MMIO.
    pub fn helper_ports(record: &Containment) -> Option<u16> {
        let bar = record.bars[0];
        let base = bar & !0x3;
        (record.command & 1 != 0
            && bar & 1 != 0
            && (0x1000..=0xff00).contains(&base)
            && base.is_multiple_of(0x100))
        .then_some(base as u16)
    }

    /// The RTL8125 register bytes the helper may touch: the I/O window.
    pub const HELPER_WINDOW: u32 = 0x100;
    /// Its ring address registers (TX low/high, RX low/high).
    pub const RTL8125_RINGS: [u32; 4] = [0x20, 0x24, 0xe4, 0xe8];

    /// Further in-window registers a former owner may have set, which the
    /// helper clears and reads back: the counter-dump address and command
    /// (0x10, 0x14) and the second transmit ring (0x28, 0x2c).
    pub const RTL8125_CLEARED: [u32; 4] = [0x10, 0x14, 0x28, 0x2c];
    /// RXCFG's accept bits and TXCFG's loopback field.
    pub const RTL8125_RX_ACCEPT: u32 = 0x3f;
    pub const RTL8125_TX_LOOPBACK: u32 = 0x0006_0000;

    /// What the helper read from the device after its stop. This is all
    /// that is proven about the device: registers inside the 256-port
    /// window. Nothing above it (the MAC OCP space and MCU patch registers,
    /// PHY state, anything at BAR offset 0x100 or more) is read or reset.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Rtl8125Readback {
        /// Command byte (0x37): transmit enable, receive enable, reset.
        pub command: u8,
        /// Interrupt mask (0x38) and status (0x3c).
        pub mask: u32,
        pub status: u32,
        /// `RTL8125_RINGS`.
        pub rings: [u32; 4],
        /// `RTL8125_CLEARED`.
        pub cleared: [u32; 4],
        /// RXCFG (0x44) and TXCFG (0x40).
        pub rxcfg: u32,
        pub txcfg: u32,
    }

    /// After the helper, read back from the device: transmit enable,
    /// receive enable and reset all clear in the command byte; the
    /// interrupt mask zero and no interrupt status pending; no ring address
    /// held in either transmit ring or the receive ring; no counter dump
    /// address or command; no receive accept bit; no loopback. All ones is
    /// a device that does not answer, not a stopped one.
    pub fn device_stopped(read: &Rtl8125Readback) -> bool {
        read.command != u8::MAX
            && read.command & 0x1c == 0
            && read.mask == 0
            && read.status == 0
            && read.rings.iter().all(|ring| *ring == 0)
            && read.cleared.iter().all(|word| *word == 0)
            && read.rxcfg != u32::MAX
            && read.rxcfg & RTL8125_RX_ACCEPT == 0
            && read.txcfg != u32::MAX
            && read.txcfg & RTL8125_TX_LOOPBACK == 0
    }

    /// What the kernel read back while quiescing a function whose owner ended.
    /// Every field starts false; only a read-back sets one.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct Quiesce {
        pub teardown_bus_master_off: bool,
        pub teardown_msi_off: bool,
        pub reset_observed: bool,
        pub restored: bool,
        pub bus_master_off: bool,
        pub interrupts_off: bool,
        pub device_stopped: bool,
        /// No interrupt arrived from the function after its teardown.
        pub no_orphans: bool,
        pub old_mappings_gone: bool,
        pub region_zero: bool,
    }

    impl Quiesce {
        fn device_quiet(&self) -> Result<(), SuccessorRefusal> {
            if !self.teardown_bus_master_off {
                return Err(SuccessorRefusal::TeardownBusMaster);
            }
            if !self.teardown_msi_off {
                return Err(SuccessorRefusal::TeardownMsi);
            }
            if !self.reset_observed {
                return Err(SuccessorRefusal::ResetNotObserved);
            }
            if !self.restored {
                return Err(SuccessorRefusal::RestoreMismatch);
            }
            if !self.bus_master_off {
                return Err(SuccessorRefusal::BusMasterOn);
            }
            if !self.interrupts_off {
                return Err(SuccessorRefusal::InterruptsOn);
            }
            if !self.device_stopped {
                return Err(SuccessorRefusal::DeviceNotStopped);
            }
            if !self.no_orphans {
                return Err(SuccessorRefusal::OrphanedInterrupt);
            }
            if !self.old_mappings_gone {
                return Err(SuccessorRefusal::OldMappings);
            }
            Ok(())
        }
    }

    /// The retained region may be zeroed only when the device can no longer
    /// write it and no former owner can read it: reset observed, bus mastering
    /// read back off, the device read back stopped, the former owner's
    /// mappings gone.
    pub fn may_zero(evidence: &Quiesce) -> Result<(), SuccessorRefusal> {
        evidence.device_quiet()
    }

    /// The one gate before a function is grantable again. Any step that was
    /// not read back refuses, and the refusal is latched.
    pub fn admit_successor(evidence: &Quiesce) -> Result<(), SuccessorRefusal> {
        evidence.device_quiet()?;
        if !evidence.region_zero {
            return Err(SuccessorRefusal::RegionNotZero);
        }
        Ok(())
    }

    /// The boot word's value: the function address and, after a comma, an
    /// optional fault-injection knob (`udev=01:00.0,no-reset`).
    pub fn split_word(word: &[u8]) -> (&[u8], Option<&[u8]>) {
        match word.iter().position(|byte| *byte == b',') {
            Some(comma) => (&word[..comma], Some(&word[comma + 1..])),
            None => (word, None),
        }
    }

    /// Lab-only fault injection, named after the comma in the `udev=` word.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum TestKnob {
        None,
        /// The bridge's reset bit is never written: the quiesce is skipped.
        NoReset,
        /// Teardown does not clear bus mastering before reading it back.
        BusMasterStuck,
        /// The helper's stop sequence is not run; its read-back still is.
        NoHelper,
        /// A relinquish does not unmap the region from the old owner.
        KeepMapping,
    }

    pub fn test_knob(word: Option<&[u8]>) -> TestKnob {
        match word {
            Some(b"no-reset") => TestKnob::NoReset,
            Some(b"bme-stuck") => TestKnob::BusMasterStuck,
            Some(b"no-helper") => TestKnob::NoHelper,
            Some(b"keep-mapping") => TestKnob::KeepMapping,
            _ => TestKnob::None,
        }
    }
}
#[cfg(any(test, feature = "udev-experiment"))]
pub use successor::*;

#[cfg(test)]
mod tests {
    fn boot_info(rows: &[(u64, u64, u32)]) -> std::vec::Vec<u8> {
        boot_info_tags(&[rows])
    }

    /// A Multiboot2 block with one memory-map tag per row list.
    fn boot_info_tags(maps: &[&[(u64, u64, u32)]]) -> std::vec::Vec<u8> {
        let mut info = std::vec![0u8; 8];
        for rows in maps {
            info.extend_from_slice(&6u32.to_le_bytes());
            info.extend_from_slice(&(16 + 24 * rows.len() as u32).to_le_bytes());
            info.extend_from_slice(&24u32.to_le_bytes());
            info.extend_from_slice(&0u32.to_le_bytes());
            for (base, length, kind) in rows.iter() {
                info.extend_from_slice(&base.to_le_bytes());
                info.extend_from_slice(&length.to_le_bytes());
                info.extend_from_slice(&kind.to_le_bytes());
                info.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        info.extend_from_slice(&[0, 0, 0, 0, 8, 0, 0, 0]);
        let total = info.len() as u32;
        info[..4].copy_from_slice(&total.to_le_bytes());
        info
    }

    /// The boot allocator and the RAM block backend read every memory-map
    /// tag, so a module whose RAM row is only in a second tag is still RAM.
    #[test]
    fn ram_map_reads_every_memory_map_tag() {
        let module = (0x2000_0000u64, 0x400_0000u64);
        let info = boot_info_tags(&[
            &[(0x10_0000, 0x0ff0_0000, 1)],
            &[(module.0, module.1, 1), (0xb000_0000, 0x1000, 2)],
        ]);
        let map = RamMap::from_boot_info(&info).unwrap();
        assert_eq!(map.rows().len(), 2);
        assert!(map.overlaps(module.0, module.0 + PAGE));
        assert!(map.overlaps(module.0 + module.1 - PAGE, module.0 + module.1));
        assert!(!map.overlaps(0xb000_0000, 0xb000_1000));
        // A malformed second tag is no answer, not a shorter map.
        let mut bad = boot_info_tags(&[&[(0x10_0000, 0x0ff0_0000, 1)], &[(module.0, module.1, 1)]]);
        let second = 8 + 16 + 24;
        bad[second + 8..second + 12].copy_from_slice(&20u32.to_le_bytes());
        assert!(RamMap::from_boot_info(&bad).is_none());
        // The row limit is across tags.
        let many: std::vec::Vec<_> = (0..MAX_RAM_ROWS as u64)
            .map(|row| (row << 21, 0x1000, 1))
            .collect();
        assert!(RamMap::from_boot_info(&boot_info_tags(&[&many, &[]])).is_some());
        assert!(
            RamMap::from_boot_info(&boot_info_tags(&[&many, &[(1 << 40, 0x1000, 1)]])).is_none()
        );
    }

    #[test]
    fn ram_map_is_every_row_not_typed_reserved() {
        const G: u64 = 1 << 30;
        let info = boot_info(&[
            (0, 0x9_fc00, 1),
            (0x9_fc00, 0x400, 2),
            (0x10_0000, G - 0x10_0000, 1),
            (G, 0x2_0000, 3),
            (G + 0x2_0000, 0x1000, 4),
            (0xb000_0000, 0x1000_0000, 2),
            (4 * G, G, 1),
            (6 * G, 0, 1),
        ]);
        let map = RamMap::from_boot_info(&info).unwrap();
        assert_eq!(map.rows().len(), 5);
        // RAM the allocator may never track is still RAM: a module above a
        // clipped 256 MiB span, ACPI tables, RAM above 4 GiB.
        assert!(map.overlaps(0x2000_0000, 0x2000_1000));
        assert!(map.overlaps(G, G + 1));
        assert!(map.overlaps(G + 0x2_0000, G + 0x2_1000));
        assert!(map.overlaps(5 * G - 1, 5 * G + 0x1000));
        assert!(map.overlaps(0xfff, 0x1001));
        // Holes and rows typed reserved are not: that is where BARs live.
        assert!(!map.overlaps(0xc000_0000, 0xc100_0000));
        assert!(!map.overlaps(0xb000_0000, 0xc000_0000));
        assert!(!map.overlaps(0xfe00_0000, 0xfe01_0000));
        assert!(!map.overlaps(5 * G, 6 * G));
        assert!(!map.overlaps(G + 0x2_1000, G + 0x2_2000));
        // No usable answer: no map, no RAM row, overflow, too many rows.
        assert!(RamMap::from_boot_info(&[0; 16]).is_none());
        assert!(RamMap::from_boot_info(&boot_info(&[(0xb000_0000, 0x1000, 2)])).is_none());
        assert!(RamMap::from_boot_info(&boot_info(&[(u64::MAX, 2, 1)])).is_none());
        let many: std::vec::Vec<_> = (0..MAX_RAM_ROWS as u64 + 1)
            .map(|row| (row << 21, 0x1000, 1))
            .collect();
        assert!(RamMap::from_boot_info(&boot_info(&many)).is_none());
        assert!(RamMap::from_boot_info(&boot_info(&many[1..])).is_some());
    }

    use super::*;

    const ID: u32 = 0xc822_10ec;
    const NET: u32 = 0x0280_0000;
    const TYPE0: u32 = 0;
    const TYPE1: u32 = 0x0001_0000;

    #[test]
    fn only_the_external_workload_opens_an_endpoint() {
        assert_eq!(admit_open(OWNER_PROGRAM, ID, NET, TYPE0), Ok(()));
        // Wrong process: init, a shell, an image-spawned program.
        for program in [0, 1, 2, 0xffff_ffff, OWNER_PROGRAM + 1] {
            assert_eq!(
                admit_open(program, ID, NET, TYPE0),
                Err(OpenRefusal::Program)
            );
        }
        assert_eq!(
            admit_open(OWNER_PROGRAM, 0xffff_ffff, NET, TYPE0),
            Err(OpenRefusal::Absent)
        );
        // Type-1 header (a bridge), multifunction bit ignored for the type.
        assert_eq!(
            admit_open(OWNER_PROGRAM, ID, NET, TYPE1),
            Err(OpenRefusal::HeaderType)
        );
        assert_eq!(
            admit_open(OWNER_PROGRAM, ID, NET, TYPE1 | 0x0080_0000),
            Err(OpenRefusal::HeaderType)
        );
        assert_eq!(admit_open(OWNER_PROGRAM, ID, NET, 0x0080_0000), Ok(()));
        // Host bridge (class 06 00) with a type-0 header.
        assert_eq!(
            admit_open(OWNER_PROGRAM, 0x29c0_8086, 0x0600_0000, TYPE0),
            Err(OpenRefusal::Bridge)
        );
    }

    #[test]
    fn inherited_bus_mastering_must_read_back_clear() {
        assert_eq!(bus_master_clear(0x0406), Err(OpenRefusal::BusMasterStuck));
        assert_eq!(bus_master_clear(0x0402), Ok(()));
    }

    #[test]
    fn bars_map_exactly_whole_aligned_pages() {
        assert!(admit_bar(0xfcd0_0000, 0x1_0000));
        assert!(!admit_bar(0xfcd0_0000, 0x100), "sub-page BAR");
        assert!(!admit_bar(0xfcd0_8000, 0x1_0000), "misaligned for its size");
        assert!(!admit_bar(0xfcd0_0000, 0), "unsized BAR");
        assert!(!admit_bar(0xf000_0000, 32 << 20), "over the cap");
        assert!(!admit_bar(0xfcd0_0000, 0x3000), "not a power of two");
        assert!(!admit_bar(u64::MAX - 0xfff, 0x1000), "wraps");
    }

    /// The AX200's layout as the build host's `lspci -vvv` capture shows it (2026-11-28,
    /// 0000:08:00.0): BAR 0 16 KiB, MSI-X Count=16, vector table BAR=0
    /// offset 0x2000 (16 * 16 bytes), PBA BAR=0 offset 0x3000 (8 bytes).
    const AX200_BAR0: u64 = 0x4000;
    const AX200_TABLE: MsixWindow = MsixWindow {
        bar: 0,
        offset: 0x2000,
        bytes: 16 * 16,
    };
    const AX200_PBA: MsixWindow = MsixWindow {
        bar: 0,
        offset: 0x3000,
        bytes: 8,
    };

    #[test]
    fn msix_pages_are_holes_and_nothing_else() {
        let w = [Some(AX200_TABLE), Some(AX200_PBA)];
        assert_eq!(msix_holes(0, AX200_BAR0, w), Some(0b1100), "pages 2 and 3");
        assert_eq!(
            msix_holes(2, 0x1000, w),
            Some(0),
            "structures on another BAR"
        );
        assert_eq!(msix_holes(0, AX200_BAR0, [None, None]), Some(0));
        // A structure straddling a page boundary holes both pages.
        let straddle = MsixWindow {
            bar: 0,
            offset: 0x0ff8,
            bytes: 16,
        };
        assert_eq!(
            msix_holes(0, AX200_BAR0, [Some(straddle), None]),
            Some(0b11)
        );
        // QEMU-shaped: table and PBA in one page of a 16 KiB BAR.
        let t = MsixWindow {
            bar: 4,
            offset: 0,
            bytes: 0x40,
        };
        let p = MsixWindow {
            bar: 4,
            offset: 0x800,
            bytes: 8,
        };
        assert_eq!(msix_holes(4, 0x4000, [Some(t), Some(p)]), Some(0b1));
    }

    #[test]
    fn malformed_msix_windows_refuse_the_partial_map() {
        let at = |offset, bytes| {
            [
                Some(MsixWindow {
                    bar: 0,
                    offset,
                    bytes,
                }),
                None,
            ]
        };
        assert_eq!(msix_holes(0, AX200_BAR0, at(0x2000, 0)), None, "empty");
        assert_eq!(
            msix_holes(0, AX200_BAR0, at(0x3ff8, 16)),
            None,
            "past the BAR"
        );
        assert_eq!(
            msix_holes(0, AX200_BAR0, at(u64::MAX - 4, 16)),
            None,
            "wraps"
        );
        assert_eq!(msix_holes(0, AX200_BAR0, at(0, 0x4000)), None, "every page");
        assert_eq!(msix_holes(0, 0x1000, at(0, 8)), None, "the only page");
        assert_eq!(
            msix_holes(0, 128 * PAGE, at(0, 8)),
            None,
            "over the page cap"
        );
        assert_eq!(msix_holes(0, 64 * PAGE, at(0, 8)), Some(1), "at the cap");
    }

    #[test]
    fn a_partial_map_needs_declared_pages_clear_of_the_holes() {
        let holes = msix_holes(0, AX200_BAR0, [Some(AX200_TABLE), Some(AX200_PBA)]).unwrap();
        let pages = AX200_BAR0 / PAGE;
        // iwx in MSI mode: CSR, HBUS and FH registers, all below 0x2000.
        assert!(admit_partial(pages, holes, 0b0011));
        assert!(!admit_partial(pages, holes, 0b0111), "needs a table page");
        assert!(!admit_partial(pages, holes, 0b1000), "needs the PBA page");
        assert!(!admit_partial(pages, holes, 0), "names no page");
        assert!(
            !admit_partial(pages, holes, 0b1_0001),
            "a page past the BAR"
        );
        assert!(!admit_partial(0, 0, 1), "no BAR");
        assert!(!admit_partial(65, 0, 1), "over the cap");
        assert!(admit_partial(64, 0, u64::MAX), "a 64-page BAR, no holes");
        assert!(is_hole(holes, 2) && is_hole(holes, 3));
        assert!(!is_hole(holes, 0) && !is_hole(holes, 1));
        assert!(
            !is_hole(u64::MAX, 64) && !is_hole(u64::MAX, 3071),
            "region pages"
        );
    }

    #[test]
    fn a_bar_size_that_is_not_a_power_of_two_never_panics() {
        // The review's case: a 0x40010-byte probe result and a window at
        // 0x40000 put a hole at page 64.
        let w = [
            Some(MsixWindow {
                bar: 0,
                offset: 0x40000,
                bytes: 16,
            }),
            None,
        ];
        assert_eq!(msix_holes(0, 0x40010, w), None);
        assert_eq!(bar_map_plan(0xf000_0000, 0x40010, 0, w, true, 1), None);
        assert_eq!(bar_map_plan(0xf000_0000, 0x40010, 0, w, false, 0), None);
    }

    #[test]
    fn the_capability_walk_feeds_both_windows_exactly() {
        use crate::pci_interrupt::{BarRegion, Msix};
        let msix = Msix {
            capability: 0x80,
            enabled: false,
            function_masked: true,
            vectors: 16,
            table: BarRegion {
                bar: 0,
                offset: 0x2000,
                bytes: 16 * 16,
            },
            pending: BarRegion {
                bar: 0,
                offset: 0x3000,
                bytes: 8,
            },
        };
        assert_eq!(msix_windows(&msix), [Some(AX200_TABLE), Some(AX200_PBA)]);
        // A table spanning two pages holes both through the same path.
        let wide = Msix {
            table: BarRegion {
                bar: 0,
                offset: 0x1f00,
                bytes: 0x200,
            },
            ..msix
        };
        let holes = msix_holes(0, 0x8000, msix_windows(&wide)).unwrap();
        assert_eq!(holes, 0b1110, "pages 1 and 2 (table), 3 (PBA)");
    }

    #[test]
    fn map_requests_take_only_an_index_and_the_partial_flag() {
        assert_eq!(map_bar_request(0), Some((0, false)));
        assert_eq!(map_bar_request(5 | MAP_PARTIAL), Some((5, true)));
        assert_eq!(map_bar_request(6), None, "index past the six BARs");
        assert_eq!(map_bar_request(1 << 9), None, "reserved bit");
        assert_eq!(map_bar_request(MAP_PARTIAL | 1 << 63), None, "reserved bit");
    }

    #[test]
    fn the_map_plan_admits_the_bar_then_holes_it() {
        let w = [Some(AX200_TABLE), Some(AX200_PBA)];
        let base = 0xfc60_0000;
        assert_eq!(
            bar_map_plan(base, AX200_BAR0, 0, w, true, 0b0011),
            Some(0b1100)
        );
        assert_eq!(
            bar_map_plan(base, AX200_BAR0, 0, w, false, 0),
            None,
            "whole map of an MSI-X BAR"
        );
        assert_eq!(
            bar_map_plan(base, AX200_BAR0, 0, w, true, 0b0111),
            None,
            "needs a hole"
        );
        assert_eq!(
            bar_map_plan(base, AX200_BAR0, 0, w, true, 0),
            None,
            "names no page"
        );
        assert_eq!(
            bar_map_plan(base, 0x1000, 2, w, false, 0),
            Some(0),
            "no MSI-X on BAR 2"
        );
        assert_eq!(
            bar_map_plan(base, 0x1000, 2, w, true, 1),
            Some(0),
            "partial, no holes"
        );
        assert_eq!(
            bar_map_plan(base + 0x800, AX200_BAR0, 0, w, true, 0b0011),
            None,
            "misaligned BAR"
        );
        assert_eq!(
            bar_map_plan(base, 0x3000, 0, w, true, 1),
            None,
            "not a power of two"
        );
        assert_eq!(mapped_pages(4, 0b1100), 2);
        assert_eq!(mapped_pages(3072, 0), 3072);
    }

    #[test]
    fn config_bounds_cannot_overflow_or_escape() {
        assert!(config_access_valid(0, 4));
        assert!(config_access_valid(0xfe, 2));
        assert!(!config_access_valid(0xfe, 4));
        assert!(!config_access_valid(0x100, 1));
        assert!(!config_access_valid(u64::MAX - 3, 4), "overflow");
        assert!(!config_access_valid(u64::MAX, 1));
        assert!(!config_access_valid(1, 2), "unaligned");
        assert!(!config_access_valid(0, 3));
    }

    #[test]
    fn config_writes_are_the_allow_list_only() {
        let cap: u8 = 0x70;
        let c = u64::from(cap);
        // Command: INTx forced masked; other bits dropped; status half zero.
        assert_eq!(config_write(0x04, 2, 0x0006, cap), Some(0x0406));
        assert_eq!(
            config_write(0x04, 2, 0x0000, cap),
            Some(0x0400),
            "INTx cannot be unmasked"
        );
        assert_eq!(config_write(0x04, 2, 0xffff, cap), Some(0x0406));
        // Link Control and Device Control 2 of this function's PCIe cap.
        assert_eq!(config_write(c + 0x10, 2, 0x0143, cap), Some(0x0143));
        assert_eq!(config_write(c + 0x28, 2, 0x0010, cap), Some(0x0010));
        // Refused: BARs, Device Control, MSI/MSI-X capability, other widths.
        for offset in [0x10, 0x14, 0x18, 0x24, 0x30, c + 0x08, 0x50, 0x52, 0x54] {
            assert_eq!(config_write(offset, 2, 0, cap), None, "offset {offset:#x}");
        }
        assert_eq!(config_write(0x04, 1, 6, cap), None, "byte write");
        assert_eq!(config_write(0x04, 4, 6, cap), None, "dword write");
        assert_eq!(
            config_write(0x10, 2, 0, 0),
            None,
            "no PCIe cap: offset 0x10 is a BAR"
        );
        assert_eq!(config_write(u64::MAX - 1, 2, 0, cap), None, "overflow");
    }

    #[test]
    fn a_failed_page_leaves_nothing_mapped() {
        for fail_at in 0..16u64 {
            let mut mapped = [false; 16];
            let r = map_all_or_none(
                &mut mapped,
                16,
                |m, p| {
                    if p == fail_at {
                        Err(())
                    } else {
                        m[p as usize] = true;
                        Ok(())
                    }
                },
                |m, p| m[p as usize] = false,
            );
            assert_eq!(r, Err(()));
            assert_eq!(
                mapped, [false; 16],
                "page {fail_at} failed, earlier pages left mapped"
            );
        }
        let mut mapped = [false; 16];
        let r: Result<(), ()> = map_all_or_none(
            &mut mapped,
            16,
            |m, p| {
                m[p as usize] = true;
                Ok(())
            },
            |m, p| m[p as usize] = false,
        );
        assert_eq!(r, Ok(()));
        assert_eq!(mapped, [true; 16]);
    }

    #[test]
    fn parse_takes_one_exact_address() {
        assert_eq!(parse(b"00:05.0"), Some((0, 5, 0)));
        assert_eq!(parse(b"03:00.0"), Some((3, 0, 0)));
        for bad in [
            &b"0:5.0"[..],
            b"00:20.0",
            b"00:05.8",
            b"00:05",
            b"zz:05.0",
            b"00:05.0x",
        ] {
            assert_eq!(parse(bad), None);
        }
    }

    /// Source tripwire for the wiring the pure rules cannot see: each guard
    /// is called, in this order, on the open path; map_bar applies every
    /// range refusal; teardown stops DMA before MSI and both before the
    /// address space goes. Deleting or reordering a call fails here.
    #[test]
    fn open_map_and_teardown_wiring_is_in_order() {
        let udev = include_str!("syscalls/udev.rs");
        let sched = include_str!("sched.rs");
        let body = |name: &str| {
            let start = udev.find(name).unwrap_or_else(|| panic!("{name} missing"));
            &udev[start..start + udev[start..].find("\n}\n").unwrap()]
        };
        let in_order = |text: &str, steps: &[&str]| {
            let mut at = 0;
            for step in steps {
                let found = text[at..]
                    .find(step)
                    .unwrap_or_else(|| panic!("{step} missing or out of order"));
                at += found + step.len();
            }
        };
        in_order(
            body("unsafe fn open("),
            &[
                "match st.phase {",
                "Phase::Free => {}",
                "Phase::Owned | Phase::Released | Phase::ResetAsserted(_) | Phase::Settling(_) => {\n            return ERROR_AGAIN;",
                "Phase::Refused(_) => return ERROR_UNAVAILABLE,",
                "policy::admit_open(",
                "envelope().is_none()",
                "pci::claim(function, \"udev\")",
                "pci::disable_dma(function)",
                "policy::bus_master_clear(pci::command(function))",
                "interrupts_quiet(function)",
                ".insert(Object::Udev(st.generation)",
                "st.phase = Phase::Owned;",
                "COUNT.store(0",
                "pci::memory_bar_size(function, index)",
                "pci::enable_memory(function)",
                "let found = read_containment(function);\n    let record = *st.record.get_or_insert(found);",
                "if !policy::restored(&found, &record) {",
                "st.phase = Phase::Refused(policy::SuccessorRefusal::RestoreMismatch);\n        return ERROR_IO;",
                // Every open, the first of a boot included: a device with a
                // helper is read back stopped before anything can be armed.
                "if policy::helper_for(pci::read32(function, 0)).is_some()\n        && !matches!(helper_stop(function, &record, false), Ok(true))\n    {",
                "stop(\"open-refused\", true);\n        st.phase = Phase::Refused(policy::SuccessorRefusal::DeviceNotStopped);\n        return ERROR_IO;",
            ],
        );
        // A refused open is latched: the function is claimed and is not
        // offered again this boot.
        in_order(
            body("unsafe fn open("),
            &[
                "policy::bus_master_clear(pci::command(function))",
                "st.phase = Phase::Refused(policy::SuccessorRefusal::BusMasterOn);\n        return ERROR_IO;",
                "interrupts_quiet(function)",
                "st.phase = Phase::Refused(policy::SuccessorRefusal::InterruptsOn);\n        return ERROR_IO;",
            ],
        );
        // Nothing of a former owner's per-owner state carries over.
        in_order(
            body("unsafe fn open("),
            &[
                "st.bar_tried = [false; 6];\n    st.bar_mapping = [None; 6];\n    st.dma_tried = false;\n    st.msi_on = false;\n    st.waiter = None;\n    COUNT.store(0",
            ],
        );
        // The arm is in DMA_REGION only, after open returned.
        // (Spelled in two parts: the arm-count lint reads this file too.)
        let arm = concat!("dma::arm", "_in_vm(");
        assert_eq!(udev.matches(arm).count(), 1);
        assert!(body("        DMA_REGION => {").contains(arm));
        let quiet = body("fn interrupts_quiet(");
        in_order(
            quiet,
            &[
                "discover(",
                "!(1 << 16)",
                "!(1 << 31)) | (1 << 30)",
                "st.msix_windows = policy::msix_windows(&msix);",
                "MSI enable stuck",
                "MSI-X enable stuck",
            ],
        );
        let map = body("        MAP_BAR => {");
        for guard in [
            "let Some((index, partial)) = policy::map_bar_request(b) else {",
            "policy::bar_map_plan(base, size, index as u8, st.msix_windows, partial, needed)",
            "let pages = size / PAGE_SIZE;",
            "let device = vm::Foreign::Device;",
            "map_run(current, pages, holes, |p| base + p * PAGE_SIZE, device)",
            "st.bar_mapping[index] = Some((va, pages, holes));",
            "overlaps_direct_map(",
            "crate::mmio::overlaps(",
            "crate::early_boot::overlaps(base, base + size)",
            "st.ram.overlaps(base, base + size)",
            "tracked_limit()",
        ] {
            assert!(map.contains(guard), "map_bar lacks {guard}");
        }
        in_order(
            body("fn stop("),
            &[
                "if st.knob != policy::TestKnob::BusMasterStuck {\n        crate::contain::fence(absd_kernel::stop_authority::Path::UdevStop, function, false);\n    }\n    let bme = pci::bus_master(function);\n    if bme {\n        // Unproven for any successor (latched below), but never left on.\n        crate::contain::fence(absd_kernel::stop_authority::Path::UdevStop, function, false);\n    }",
                "msi_disable(function)",
                "let msi = st.msi_cap != 0 && pci::read32(function, st.msi_cap) & (1 << 16) != 0;",
                "OWNED.store(false",
                "st.waiter = None",
                "st.owner = None",
                ".map(|m| policy::mapped_pages(m.1, m.2))",
                "let revoked = if !revoke {\n        0\n    } else if st.knob == policy::TestKnob::KeepMapping {\n        unsafe { revoke_bars(pid) }\n    } else {\n        unsafe { revoke_bars(pid) + revoke_region(pid) }\n    };",
                "st.old_space = if revoke && revoked == mapped {\n        None\n    } else {\n        Some(pid)\n    };",
                "st.bar_mapping = [None; 6];\n    st.region_mapping = None;",
                "st.orphans_at_stop = ORPHANED.load(Ordering::Acquire);",
                "teardown_bus_master_off: !bme,",
                "teardown_msi_off: !msi,",
                "st.generation = next;",
                "if bme {\n                Phase::Refused(policy::SuccessorRefusal::TeardownBusMaster)",
                "} else if msi {\n                Phase::Refused(policy::SuccessorRefusal::TeardownMsi)",
                "Phase::Released",
            ],
        );
        // Every call after open checks the handle (with its right), then the owner pid.
        in_order(
            body("pub(super) unsafe fn call("),
            &[
                "return unsafe { open(",
                "\n    if let Err(e) = unsafe { require(current, a,",
                "return e;",
                "st.owner != Some(",
                "return ERROR_RIGHTS;\n    }\n    match number {",
            ],
        );
        in_order(
            body("pub(super) unsafe fn irq_call("),
            &[
                "\n    let generation = match unsafe { require(current, handle, right) } {",
                "Err(e) => return WaitOutcome::Done(e),",
                "st.owner != Some(",
                "WaitOutcome::Done(ERROR_RIGHTS)",
                "stop(\"relinquished\", true)",
            ],
        );
        // The handle names the function only in its live generation.
        in_order(
            body("unsafe fn require("),
            &[
                "let Object::Udev(generation) = found.object else {",
                "found\n        .require(right)",
                "if !live(generation) {\n        return Err(ERROR_STALE);\n    }\n    Ok(generation)",
            ],
        );
        in_order(
            body("fn live("),
            &["policy::handle_current(generation, state().generation, state().owner.is_some())"],
        );
        in_order(body("pub fn retain("), &["if live(generation) {"]);
        // A part-mapped BAR is unwound: map_run maps all pages or none.
        in_order(
            body("unsafe fn map_run("),
            &[
                "find(|(at, count, _)| va < at + count * PAGE_SIZE && *at < end)",
                "Some((at, count, _)) => from = at + count * PAGE_SIZE,",
                "policy::map_all_or_none(",
                "if policy::is_hole(holes, page) {\n                return Ok(());",
                "vm::map_foreign_page(",
                "\n            if unsafe { vm::unmap_foreign_page(space, address) }.is_ok() {",
                "crate::invalidate_page(",
            ],
        );
        // Last-handle close revokes; exit leaves it to vm::destroy.
        in_order(
            body("pub fn release("),
            &[
                "if !live(generation) {\n        return;",
                "HANDLES = HANDLES.saturating_sub(1);\n        if HANDLES == 0 {\n            stop(\"handle-closed\", true);",
            ],
        );
        in_order(body("pub fn process_exit("), &["stop(\"exit\", false)"]);
        in_order(
            body("unsafe fn revoke_bars("),
            &[
                "bar_mapping.iter_mut()",
                "vm::unmap_foreign_page(",
                "crate::invalidate_page(address)",
            ],
        );
        in_order(
            body("unsafe fn revoke_region("),
            &[
                "region_mapping.take()",
                "vm::unmap_foreign_page(",
                "crate::invalidate_page(address)",
            ],
        );
        assert!(body("        DMA_REGION => {").contains("st.region_mapping = Some((va, pages));"));
        // The region maps only as this function's delegated frames, a BAR
        // only as a device page; the mapper checks the frame's class.
        in_order(
            body("        DMA_REGION => {"),
            &[
                "let region = st.region;",
                "let delegated = vm::Foreign::Delegated(devid(function) as u32);",
                "map_run(current, pages, 0, |p| region + p * PAGE_SIZE, delegated)",
            ],
        );
        in_order(
            body("unsafe fn map_run("),
            &[
                "class,\n                    &kernel_ranges(&kept),",
                "vm::check_user_frames(frames, space, pid, &kernel_ranges(&kept))",
            ],
        );
        in_order(
            body("fn allocate_region("),
            &[
                "let owner = FrameOwner::Delegated(id);",
                ".allocate_contiguous(DMA_PAGES, owner)?",
                "core::ptr::write_bytes(base as *mut u8, 0, DMA_BYTES)",
            ],
        );
        assert!(!udev.contains("static mut REGION"));
        in_order(
            sched,
            &[
                "crate::syscalls::udev::process_exit(",
                "vm::destroy(frames, &mut process.address_space",
                "} #[cfg(feature = \"udev-experiment\")] crate::syscalls::udev::address_space_gone(owner); //",
            ],
        );
    }

    /// Source tripwire for the successor grant: the quiesce runs from the
    /// scheduler pass in this order, every read-back feeds the evidence,
    /// the region is zeroed only behind `may_zero`, and exactly one
    /// statement makes the function grantable again, behind
    /// `admit_successor`.
    #[test]
    fn successor_grant_wiring_is_in_order() {
        let udev = include_str!("syscalls/udev.rs");
        let body = |name: &str| {
            let start = udev.find(name).unwrap_or_else(|| panic!("{name} missing"));
            &udev[start..start + udev[start..].find("\n}\n").unwrap()]
        };
        let in_order = |text: &str, steps: &[&str]| {
            let mut at = 0;
            for step in steps {
                let found = text[at..]
                    .find(step)
                    .unwrap_or_else(|| panic!("{step} missing or out of order"));
                at += found + step.len();
            }
        };
        in_order(
            body("pub fn wake_waiter("),
            &["pub fn wake_waiter() {\n    quiesce_progress();"],
        );
        in_order(
            body("fn quiesce_progress("),
            &[
                "Phase::Released => quiesce_begin(function, now),",
                "Phase::ResetAsserted(until) if now >= until => quiesce_release(now),",
                "Phase::Settling(until) if now >= until => quiesce_finish(function, now),",
                "_ => return,",
            ],
        );
        // Every present function goes to the pure search; nothing else
        // chooses the bridge.
        in_order(
            body("fn parent_bridge("),
            &[
                "policy::BridgeSearch::new((function.bus, function.device, function.function));",
                "pci::each(|candidate| {\n        search.visit(\n            (candidate.bus, candidate.device, candidate.function),\n            pci::read32(candidate, 0x0c),\n            pci::read32(candidate, 0x18),\n        );\n    });",
                "let (bridge, peer) = search.conflict();",
                "let (bus, device, function) = search.finish().inspect_err(|_| {",
                "if let Some((b, d, f)) = bridge {",
                "if let Some((b, d, f)) = peer {",
                "})?;\n    Ok(pci::Function {",
            ],
        );
        assert!(!body("fn parent_bridge(").contains("pci::write"));
        // Only the former owner's own address space ending clears it.
        in_order(
            body("pub fn address_space_gone("),
            &["if state().old_space == Some(pid) {\n        state().old_space = None;\n    }"],
        );
        assert_eq!(udev.matches("old_space = None").count(), 1);
        assert_eq!(udev.matches("st.old_space = ").count(), 1);
        // The record is what `read_containment` reads, PCIe words included.
        in_order(
            body("fn read_containment("),
            &[
                "command: pci::command(function),",
                "bars: read_bars(function),",
                "pcie: policy::PCIE_CONTROL.map(|offset| {\n            policy::config_register(cap, offset)\n                .map_or(0, |register| pci::read32(function, register) as u16)",
            ],
        );
        // No config offset is added to a device-supplied capability pointer
        // except through `config_register`, and the PCIe pointer is bounded
        // where it is found.
        for raw in ["cap + ", "pcie_cap + ", "msi_cap + "] {
            assert_eq!(
                udev.matches(raw).count(),
                0,
                "raw add on a capability: {raw}"
            );
        }
        assert_eq!(udev.matches("policy::config_register(").count(), 2);
        // MSI: the layout is the pure function's; the kernel writes
        // exactly what it returns, in order, between disable and enable.
        in_order(
            body("fn msi_enable("),
            &[
                "let Some(program) = policy::msi_program(\n        cap,\n        control as u16,\n        0xfee0_0000 | (u32::from(destination) << 12),\n        VECTOR,\n    ) else {\n        return ERROR_UNAVAILABLE;\n    };",
                "pci::write32(function, cap, header & !(0x71 << 16));",
                "for (register, value) in program.into_iter().flatten() {\n        pci::write32(function, register, value);\n    }",
                "OWNED.store(true, Ordering::Release);",
                "pci::write32(function, cap, (header & !(0x70 << 16)) | (1 << 16));",
            ],
        );
        assert_eq!(body("fn msi_enable(").matches("pci::write32(").count(), 3);
        assert_eq!(
            udev.matches("st.pcie_cap = policy::pcie_capability(capability(function, 0x10));")
                .count(),
            1
        );
        assert_eq!(udev.matches("st.pcie_cap = ").count(), 1);
        in_order(
            body("fn restore_containment("),
            &[
                "for (word, offset) in record.pcie.iter().zip(policy::PCIE_CONTROL) {\n        if let Some(register) = policy::config_register(st.pcie_cap, offset) {\n            pci::write32(function, register, u32::from(*word));",
            ],
        );
        // The interrupt handler: a message with no owner is counted, which
        // is the quiesce's only evidence of one.
        in_order(
            body("pub extern \"C\" fn udev_interrupt("),
            &[
                "if OWNED.load(Ordering::Acquire) {\n        COUNT.fetch_add(1, Ordering::AcqRel);\n    } else {\n        ORPHANED.fetch_add(1, Ordering::AcqRel);\n    }",
            ],
        );
        assert_eq!(udev.matches("ORPHANED.fetch_add(").count(), 1);
        assert_eq!(udev.matches("OWNED.store(false").count(), 1);
        // The helper's waits are real: no calibration, no delay, no stop.
        in_order(
            body("    fn delay_ms("),
            &[
                "if self.tsc_per_tick == 0 || milliseconds > 2_000 {\n            return false;\n        }",
                "wrapping_add(u64::from(milliseconds) * self.tsc_per_tick);",
                "core::hint::spin_loop();",
                "true",
            ],
        );
        assert_eq!(
            udev.matches("tsc_per_tick: state().tsc_per_tick,").count(),
            1
        );
        // The helper's window and the reset's settle time are as measured.
        assert_eq!(HELPER_WINDOW, 0x100);
        assert_eq!(RESET_ASSERT_TICKS, 2);
        assert_eq!(RESET_SETTLE_TICKS, 200);
        in_order(
            body("impl Ports {"),
            &[
                "if offset + width > policy::HELPER_WINDOW {\n            self.stray = true;\n            return None;\n        }",
            ],
        );
        in_order(
            body("fn quiesce_begin("),
            &[
                "match parent_bridge(function) {",
                "Err(refusal) => return Phase::Refused(refusal),",
                "if policy::helper_for(pci::read32(function, 0)).is_none()\n        || policy::helper_ports(&record).is_none()\n    {\n        return Phase::Refused(policy::SuccessorRefusal::NoHelper);",
                "pci::enable_memory(function);",
                "if !policy::reset_witness_armed(pci::command(function), &read_bars(function), &record) {\n        return Phase::Refused(policy::SuccessorRefusal::WitnessUnarmed);",
                "if st.knob != policy::TestKnob::NoReset {",
                "control | policy::BRIDGE_BUS_RESET,",
                "Phase::ResetAsserted(now + policy::RESET_ASSERT_TICKS)",
            ],
        );
        in_order(
            body("fn quiesce_release("),
            &[
                "control & !policy::BRIDGE_BUS_RESET,",
                "return Phase::Refused(policy::SuccessorRefusal::BridgeControl);",
                "Phase::Settling(now + policy::RESET_SETTLE_TICKS)",
            ],
        );
        in_order(
            body("fn quiesce_finish("),
            &[
                "st.evidence.reset_observed = policy::reset_observed(command, &bars, &record);",
                "if !st.evidence.reset_observed {",
                "return Phase::Refused(policy::SuccessorRefusal::ResetNotObserved);",
                "restore_containment(function, &record);",
                "let found = read_containment(function);",
                "st.evidence.restored = policy::restored(&found, &record);",
                "st.evidence.bus_master_off = !pci::bus_master(function);",
                "st.evidence.interrupts_off = discover(&mut Config(function)).is_ok_and(|caps| {\n        !caps.msi.is_some_and(|m| m.enabled) && !caps.msix.is_some_and(|m| m.enabled)",
                "if st.evidence.restored && st.evidence.bus_master_off {\n        match helper_stop(function, &record, true) {\n            Ok(stopped) => st.evidence.device_stopped = stopped,\n            Err(refusal) => return Phase::Refused(refusal),",
                "st.evidence.no_orphans = ORPHANED.load(Ordering::Acquire) == st.orphans_at_stop;",
                "st.evidence.old_mappings_gone = st.old_space.is_none();",
                "if let Err(refusal) = policy::may_zero(&st.evidence) {\n        return Phase::Refused(refusal);",
                "core::ptr::write_bytes(st.region as *mut u8, 0, DMA_BYTES)",
                "st.evidence.region_zero = region_is_zero();",
                "st.evidence.bus_master_off = !pci::bus_master(function);",
                "st.evidence.no_orphans = ORPHANED.load(Ordering::Acquire) == st.orphans_at_stop;",
                "match policy::admit_successor(&st.evidence) {\n        Ok(()) => {",
                "Phase::Free\n        }\n        Err(refusal) => Phase::Refused(refusal),",
            ],
        );
        in_order(
            body("fn region_is_zero("),
            &[
                "(0..DMA_BYTES / 8).all(|index| unsafe { core::ptr::read_volatile(words.add(index)) } == 0)",
            ],
        );
        // Grantable in three places only: the boot state, the arm open
        // accepts, and the gate above. The read-only query skips that state.
        let observation = body("pub(super) fn accounting_consumer(");
        assert_eq!(observation.matches("Phase::Free").count(), 1);
        assert!(observation.contains("Phase::Free => return None"));
        assert_eq!(
            udev.replace(observation, "").matches("Phase::Free").count(),
            3
        );
        // Evidence is set from read-backs in the quiesce only, and begins
        // each teardown with everything else unproven.
        assert_eq!(udev.matches("..Default::default()").count(), 1);
        assert_eq!(udev.matches("\n    st.evidence.").count(), 9);
        assert_eq!(udev.matches("st.evidence.device_stopped = ").count(), 1);
        // The helper: only the known device, only its I/O window, the
        // native release sequence, then the read-back that decides.
        in_order(
            body("fn helper_stop("),
            &[
                "policy::helper_for(pci::read32(function, 0))",
                "return Err(policy::SuccessorRefusal::NoHelper);",
                "policy::helper_ports(record)",
                "return Err(policy::SuccessorRefusal::NoHelper);",
                "let stop = if quiescing && state().knob == policy::TestKnob::NoHelper {\n        Ok(rtl8125::Waits::default())\n    } else {\n        rtl8125::chip(txcfg)\n            .and_then(|_| rtl8125::quiesce(&mut io))",
                "for register in policy::RTL8125_CLEARED {\n                    io.write32(register, 0);",
                "io.write32(rtl8125::TXCFG, loopback & !policy::RTL8125_TX_LOOPBACK);",
                "io.write32(rtl8125::ISR, pending);",
                "command: io.read8(rtl8125::CMD),",
                "mask: io.read32(rtl8125::IMR),",
                "status: io.read32(rtl8125::ISR),",
                "rings: policy::RTL8125_RINGS.map(|ring| io.read32(ring)),",
                "cleared: policy::RTL8125_CLEARED.map(|register| io.read32(register)),",
                "rxcfg: io.read32(rtl8125::RXCFG),",
                "txcfg: io.read32(rtl8125::TXCFG),",
                "Ok(stop.is_ok() && !io.stray && policy::device_stopped(&read))",
            ],
        );
        assert_eq!(
            udev.matches("offset + width > policy::HELPER_WINDOW")
                .count(),
            1
        );
        // The generation moves in one place, the teardown.
        assert_eq!(udev.matches("st.generation = ").count(), 1);
        // The bridge is written by the quiesce only; no owner call names it.
        assert_eq!(udev.matches("BRIDGE_CONTROL,").count(), 2);
        for owner_path in [
            "pub(super) unsafe fn call(",
            "pub(super) unsafe fn irq_call(",
            "unsafe fn open(",
        ] {
            assert!(
                !body(owner_path).contains("bridge"),
                "{owner_path} reaches the bridge"
            );
        }
        // The fault-injection knobs can only remove a write, never a check.
        assert_eq!(udev.matches("TestKnob::NoReset").count(), 2);
        assert_eq!(udev.matches("TestKnob::BusMasterStuck").count(), 1);
        assert_eq!(udev.matches("TestKnob::NoHelper").count(), 1);
        assert_eq!(udev.matches("TestKnob::KeepMapping").count(), 1);
    }

    const RECORD: Containment = Containment {
        command: 0x0403,
        // I/O BAR, unused, 64-bit memory BAR (two dwords), another.
        bars: [0xc001, 0, 0xc100_0004, 0, 0xc101_0004, 0],
        pcie: [0x2810, 0x0040, 0x0000],
    };
    const RESET_BARS: [u32; 6] = [0x1, 0, 0x4, 0, 0x4, 0];

    #[test]
    fn a_reset_is_observed_only_as_decode_and_bars_ending() {
        assert_eq!(
            bar_address_masks(&RECORD.bars),
            [!3, !0xf, !0xf, u32::MAX, !0xf, u32::MAX]
        );
        assert!(reset_witness_armed(0x0402, &RECORD.bars, &RECORD));
        assert!(
            !reset_witness_armed(0x0400, &RECORD.bars, &RECORD),
            "no decode"
        );
        assert!(!reset_witness_armed(0x0402, &RESET_BARS, &RECORD), "no BAR");
        assert!(reset_observed(0x0000, &RESET_BARS, &RECORD));
        // Interrupt disable alone is not decode: still a reset function.
        assert!(reset_observed(0x0400, &RESET_BARS, &RECORD));
        // Not reset: any decode bit, bus mastering, or any BAR dword.
        for command in [0x0001, 0x0002, 0x0004, 0x0403] {
            assert!(
                !reset_observed(command, &RESET_BARS, &RECORD),
                "{command:#x}"
            );
        }
        assert!(!reset_observed(0, &RECORD.bars, &RECORD), "BARs kept");
        for index in 0..6 {
            let mut bars = RESET_BARS;
            bars[index] |= 0x10_0000;
            assert!(!reset_observed(0, &bars, &RECORD), "BAR dword {index}");
        }
        // The upper half of a 64-bit BAR counts in full.
        let mut high = RESET_BARS;
        high[3] = 1;
        assert!(!reset_observed(0, &high, &RECORD));
        // A function that does not answer reads all ones: not reset.
        assert!(!reset_observed(0xffff, &[u32::MAX; 6], &RECORD));
    }

    #[test]
    fn the_restore_must_read_back_exactly() {
        let with = |change: fn(&mut Containment)| {
            let mut found = RECORD;
            change(&mut found);
            restored(&found, &RECORD)
        };
        assert!(with(|_| ()));
        assert!(!with(|f| f.command = 0x0407), "bus mastering");
        assert!(!with(|f| f.command = 0x0402));
        assert!(!with(|f| f.bars = RESET_BARS));
        assert!(!with(|f| f.bars[2] = 0xc200_0004), "a BAR moved");
        // Each PCIe control word: the reset value, or what an owner wrote.
        assert!(!with(|f| f.pcie[0] = 0x2000), "Device Control");
        assert!(!with(|f| f.pcie[1] = 0x0143), "Link Control");
        assert!(!with(|f| f.pcie[2] = 0x0010), "Device Control 2");
        // A record that itself carried bus mastering restores nothing.
        let armed = Containment {
            command: 0x0407,
            ..RECORD
        };
        assert!(!restored(&armed, &armed));
    }

    #[test]
    fn only_a_private_bridge_may_reset_the_function() {
        const BRIDGE: u32 = 0x0001_0000;
        assert_eq!(admit_bridge(BRIDGE, 0x0001_0100, 1, 0), Ok(()));
        assert_eq!(
            admit_bridge(BRIDGE | 0x0080_0000, 0x0005_0500, 5, 0),
            Ok(())
        );
        // Root bus, an endpoint header, or a bridge to another bus.
        assert_eq!(
            admit_bridge(BRIDGE, 0x0000_0000, 0, 0),
            Err(SuccessorRefusal::NoBridge)
        );
        assert_eq!(
            admit_bridge(0, 0x0001_0100, 1, 0),
            Err(SuccessorRefusal::NoBridge)
        );
        assert_eq!(
            admit_bridge(BRIDGE, 0x0002_0200, 1, 0),
            Err(SuccessorRefusal::NoBridge)
        );
        // The reset would reach more than this function.
        assert_eq!(
            admit_bridge(BRIDGE, 0x0001_0100, 1, 1),
            Err(SuccessorRefusal::BridgeShared)
        );
        assert_eq!(
            admit_bridge(BRIDGE, 0x0002_0100, 1, 0),
            Err(SuccessorRefusal::BridgeShared)
        );
    }

    #[test]
    fn every_unproven_step_refuses_the_successor() {
        let proven = Quiesce {
            teardown_bus_master_off: true,
            teardown_msi_off: true,
            reset_observed: true,
            restored: true,
            bus_master_off: true,
            interrupts_off: true,
            device_stopped: true,
            no_orphans: true,
            old_mappings_gone: true,
            region_zero: true,
        };
        assert_eq!(admit_successor(&proven), Ok(()));
        assert_eq!(may_zero(&proven), Ok(()));
        // Nothing read back: nothing granted, nothing zeroed.
        assert!(admit_successor(&Quiesce::default()).is_err());
        assert!(may_zero(&Quiesce::default()).is_err());
        use SuccessorRefusal::*;
        type Unprove = fn(&mut Quiesce);
        let cases: [(Unprove, SuccessorRefusal, bool); 10] = [
            (
                |q| q.teardown_bus_master_off = false,
                TeardownBusMaster,
                false,
            ),
            (|q| q.teardown_msi_off = false, TeardownMsi, false),
            (|q| q.reset_observed = false, ResetNotObserved, false),
            (|q| q.restored = false, RestoreMismatch, false),
            (|q| q.bus_master_off = false, BusMasterOn, false),
            (|q| q.interrupts_off = false, InterruptsOn, false),
            (|q| q.device_stopped = false, DeviceNotStopped, false),
            (|q| q.no_orphans = false, OrphanedInterrupt, false),
            (|q| q.old_mappings_gone = false, OldMappings, false),
            // The region is zeroed after `may_zero`, so that gate cannot ask.
            (|q| q.region_zero = false, RegionNotZero, true),
        ];
        for (unprove, refusal, zero_allowed) in cases {
            let mut evidence = proven;
            unprove(&mut evidence);
            assert_eq!(admit_successor(&evidence), Err(refusal));
            assert_eq!(may_zero(&evidence).is_ok(), zero_allowed, "{refusal:?}");
        }
    }

    #[test]
    fn only_a_known_device_read_back_stopped_counts() {
        assert_eq!(helper_for(0x8125_10ec), Some(Helper::Rtl8125));
        // The Wi-Fi card of #218, another Realtek NIC, nothing at all.
        for id in [0xc822_10ec, 0x8168_10ec, 0x10d3_8086, 0xffff_ffff, 0] {
            assert_eq!(helper_for(id), None, "{id:#x}");
        }
        assert_eq!(helper_ports(&RECORD), Some(0xc000));
        let ports = |command: u16, bar0: u32| {
            helper_ports(&Containment {
                command,
                bars: [bar0, 0, 0, 0, 0, 0],
                pcie: [0; 3],
            })
        };
        assert_eq!(ports(0x0403, 0x6001), Some(0x6000));
        assert_eq!(ports(0x0402, 0x6001), None, "I/O decode off");
        assert_eq!(ports(0x0403, 0x6000), None, "a memory BAR");
        assert_eq!(ports(0x0403, 0x0001), None, "unassigned");
        assert_eq!(ports(0x0403, 0x0c01), None, "legacy and config ports");
        assert_eq!(ports(0x0403, 0x6081), None, "not a 256-port window");
        assert_eq!(ports(0x0403, 0x0001_0001), None, "beyond the port space");
        const STOPPED: Rtl8125Readback = Rtl8125Readback {
            command: 0,
            mask: 0,
            status: 0,
            rings: [0; 4],
            cleared: [0; 4],
            // As read on a test host after the stop: no accept bit, no loopback.
            rxcfg: 0x4000_0e00,
            txcfg: 0x6710_0f00,
        };
        let with = |change: fn(&mut Rtl8125Readback)| {
            let mut read = STOPPED;
            change(&mut read);
            device_stopped(&read)
        };
        assert!(with(|_| ()));
        // Transmit enable, receive enable, reset in progress, no answer.
        assert!(!with(|r| r.command = 0x04));
        assert!(!with(|r| r.command = 0x08));
        assert!(!with(|r| r.command = 0x10));
        assert!(!with(|r| r.command = 0xff));
        assert!(!with(|r| r.mask = 0xc0af), "interrupts unmasked");
        assert!(!with(|r| r.status = 0x20), "an interrupt pending");
        assert!(!with(|r| r.rings[0] = 0x005f_6000));
        assert!(!with(|r| r.rings[1] = 1));
        assert!(!with(|r| r.rings[2] = 0x005f_6000));
        assert!(!with(|r| r.rings[3] = 1));
        assert!(!with(|r| r.cleared[0] = 0x005f_6008), "counter dump");
        assert!(!with(|r| r.cleared[1] = 1));
        assert!(
            !with(|r| r.cleared[2] = 0x005f_7000),
            "second transmit ring"
        );
        assert!(!with(|r| r.cleared[3] = 1));
        for bit in 0..6 {
            let mut read = STOPPED;
            read.rxcfg |= 1 << bit;
            assert!(!device_stopped(&read), "receive accept bit {bit}");
        }
        assert!(!with(|r| r.rxcfg = u32::MAX));
        assert!(!with(|r| r.txcfg |= 0x0002_0000), "MAC loopback");
        assert!(!with(|r| r.txcfg |= 0x0004_0000));
        assert!(!with(|r| r.txcfg = u32::MAX));
    }

    #[test]
    fn device_supplied_offsets_cannot_leave_config_space() {
        // As on a test host and on the RTL8822CE.
        assert_eq!(pcie_capability(0x70), 0x70);
        // The last place the whole capability fits, and the first it does not.
        assert_eq!(pcie_capability(PCIE_CAPABILITY_MAX), 0xc4);
        assert_eq!(pcie_capability(0xc8), 0);
        // A pointer at 0xd8: its Device Control 2 would be dword 0x100.
        assert_eq!(pcie_capability(0xd8), 0);
        assert_eq!(pcie_capability(0xfc), 0);
        assert_eq!(pcie_capability(0x3c), 0, "below the capability area");
        assert_eq!(pcie_capability(0x71), 0, "unaligned");
        assert_eq!(pcie_capability(0), 0);
        // Every register the kernel derives from an admitted capability is
        // inside the space, for every admitted capability.
        for cap in (0x40..=PCIE_CAPABILITY_MAX).step_by(4) {
            for offset in PCIE_CONTROL {
                let register = config_register(cap, offset).expect("fits");
                assert_eq!(u16::from(register), u16::from(cap) + u16::from(offset));
                assert!(u16::from(register) + 4 <= 0x100);
            }
        }
        assert_eq!(config_register(0xc4, 0x28), Some(0xec));
        // The raw pointers, had they not been bounded first: refused, not
        // wrapped and not a panic.
        assert_eq!(config_register(0xd8, 0x28), None, "0x100");
        assert_eq!(config_register(0xd8, 0x08), Some(0xe0));
        assert_eq!(config_register(0xfc, 0x08), None);
        assert_eq!(config_register(0xfc, 0x10), None);
        assert_eq!(config_register(0xfc, 0x28), None);
        assert_eq!(config_register(0xfc, 0), Some(0xfc));
        assert_eq!(config_register(0xf8, 4), Some(0xfc));
        assert_eq!(config_register(0xf8, 8), None, "wraps to 0");
        assert_eq!(config_register(0xff, 0xff), None);
        assert_eq!(config_register(0x70, 0x09), None, "unaligned");
        // No capability: no register, whatever the offset.
        for offset in [0, 4, 8, 0x10, 0x28] {
            assert_eq!(config_register(0, offset), None);
            assert_eq!(config_register(0x3c, offset), None);
        }
        // MSI at its highest walk-admitted places, every layout's registers.
        assert_eq!(config_register(0xf0, 12), Some(0xfc));
        assert_eq!(config_register(0xf0, 16), None);
        assert_eq!(config_register(0xf4, 8), Some(0xfc));
        assert_eq!(config_register(0xf4, 12), None);
        // The register lists name distinct registers.
        fn distinct<T: PartialEq>(list: &[T]) -> bool {
            list.iter().enumerate().all(|(i, a)| !list[..i].contains(a))
        }
        assert!(distinct(&PCIE_CONTROL));
        assert_eq!(PCIE_CONTROL, [0x08, 0x10, 0x28]);
        assert!(distinct(&RTL8125_RINGS));
        assert_eq!(RTL8125_RINGS, [0x20, 0x24, 0xe4, 0xe8]);
        assert!(distinct(&RTL8125_CLEARED));
        assert_eq!(RTL8125_CLEARED, [0x10, 0x14, 0x28, 0x2c]);
        assert!(RTL8125_RINGS.iter().all(|r| !RTL8125_CLEARED.contains(r)));
        assert_eq!(RTL8125_TX_LOOPBACK, 0x0006_0000);
        assert_eq!(RTL8125_RX_ACCEPT, 0x3f);
    }

    #[test]
    fn msi_is_programmed_by_its_declared_layout() {
        const ADDRESS: u32 = 0xfee0_3000;
        const VECTOR: u8 = 0xd1;
        const WIDE: u16 = 1 << 7;
        const MASK: u16 = 1 << 8;
        let program = |cap, control| msi_program(cap, control, ADDRESS, VECTOR);
        // 32-bit: address, then data. Enable and multi-message bits in the
        // control word do not change the layout.
        for control in [0, 1, 0x000e, 0x0070] {
            assert_eq!(
                program(0x50, control),
                Some([Some((0x54, ADDRESS)), Some((0x58, 0xd1)), None, None])
            );
        }
        // 32-bit with per-vector masking: the mask register is left alone.
        assert_eq!(
            program(0x50, MASK),
            Some([Some((0x54, ADDRESS)), Some((0x58, 0xd1)), None, None])
        );
        // 64-bit (test host's RTL8125B, control 0x0080 at 0x50): address low,
        // address high zero, data at +12. Never data at +8.
        assert_eq!(
            program(0x50, WIDE),
            Some([
                Some((0x54, ADDRESS)),
                Some((0x58, 0)),
                Some((0x5c, 0xd1)),
                None
            ])
        );
        // 64-bit with per-vector masking: the mask register is cleared.
        assert_eq!(
            program(0x50, WIDE | MASK),
            Some([
                Some((0x54, ADDRESS)),
                Some((0x58, 0)),
                Some((0x5c, 0xd1)),
                Some((0x60, 0))
            ])
        );
        // Every write names a distinct register, and the address is the
        // first write in every layout.
        for control in [0, MASK, WIDE, WIDE | MASK] {
            let writes = program(0x50, control).unwrap();
            let registers: std::vec::Vec<u8> = writes.iter().flatten().map(|w| w.0).collect();
            assert!(registers.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(writes[0], Some((0x54, ADDRESS)));
            assert_eq!(
                writes.iter().flatten().filter(|w| w.1 == 0xd1).count(),
                1,
                "the vector is written exactly once"
            );
        }
        // A layout that does not fit is refused whole, each at its edge.
        assert!(program(0xf4, 0).is_some(), "32-bit ends at 0xfc");
        assert_eq!(program(0xf8, 0), None);
        assert!(program(0xf0, WIDE).is_some(), "64-bit data at 0xfc");
        assert_eq!(program(0xf4, WIDE), None);
        assert!(program(0xec, WIDE | MASK).is_some(), "mask at 0xfc");
        assert_eq!(program(0xf0, WIDE | MASK), None);
        assert_eq!(program(0xfc, 0), None);
        assert_eq!(program(0, WIDE), None, "no capability");
    }

    #[test]
    fn the_bridge_search_finds_one_private_bridge_or_refuses() {
        const BRIDGE: u32 = 0x0001_0000;
        const ENDPOINT: u32 = 0;
        const TARGET: Address = (1, 0, 0);
        // A q35 guest as on a test host: host bridge, VGA, NIC, the root port at
        // 00:03.0 with the target behind it, the LPC bridge and AHCI.
        let guest: [(Address, u32, u32); 6] = [
            ((0, 0, 0), ENDPOINT, 0),
            ((0, 1, 0), ENDPOINT, 0),
            ((0, 3, 0), BRIDGE, 0x0001_0100),
            ((0, 31, 0), 0x0080_0000, 0),
            ((0, 31, 2), ENDPOINT, 0),
            (TARGET, ENDPOINT, 0),
        ];
        let search = |functions: &[(Address, u32, u32)]| {
            let mut search = BridgeSearch::new(TARGET);
            for (at, header, buses) in functions {
                search.visit(*at, *header, *buses);
            }
            search.finish()
        };
        assert_eq!(search(&guest), Ok((0, 3, 0)));
        // No bridge leads to the bus (the original launcher's topology).
        assert_eq!(search(&guest[..2]), Err(SuccessorRefusal::NoBridge));
        // A second function behind the bridge, before or after the target
        // in scan order, and on another device or the same one.
        for other in [(1, 0, 1), (1, 1, 0), (1, 31, 7)] {
            let mut shared = guest.to_vec();
            shared.push((other, ENDPOINT, 0));
            let mut observed = BridgeSearch::new(TARGET);
            for &(at, header, buses) in &shared {
                observed.visit(at, header, buses);
            }
            assert_eq!(observed.conflict(), (Some((0, 3, 0)), Some(other)));
            assert_eq!(
                search(&shared),
                Err(SuccessorRefusal::BridgeShared),
                "{other:?}"
            );
            shared.rotate_right(1);
            assert_eq!(
                search(&shared),
                Err(SuccessorRefusal::BridgeShared),
                "{other:?}"
            );
        }
        // The target itself is not counted as sharing.
        let mut twice = guest.to_vec();
        twice.push((TARGET, ENDPOINT, 0));
        assert_eq!(search(&twice), Ok((0, 3, 0)));
        // A deeper bus behind the bridge.
        let mut deep = guest;
        deep[2].2 = 0x0002_0100;
        assert_eq!(search(&deep), Err(SuccessorRefusal::BridgeShared));
        // Two bridges claim the bus: refused in either scan order, never
        // the first or the last one taken.
        let mut two = guest.to_vec();
        two.push(((0, 4, 0), BRIDGE, 0x0001_0100));
        assert_eq!(search(&two), Err(SuccessorRefusal::BridgeShared));
        two.reverse();
        assert_eq!(search(&two), Err(SuccessorRefusal::BridgeShared));
        // Bridges to other buses are not candidates, wherever they sit.
        let mut elsewhere = guest.to_vec();
        elsewhere.insert(0, ((0, 2, 0), BRIDGE, 0x0002_0200));
        elsewhere.push(((0, 5, 0), BRIDGE, 0x0003_0300));
        assert_eq!(search(&elsewhere), Ok((0, 3, 0)));
    }

    #[test]
    fn a_handle_dies_with_its_generation() {
        assert_eq!(next_generation(FIRST_GENERATION), Some(2));
        assert_eq!(next_generation(u32::MAX), None, "exhausted, not wrapped");
        assert!(handle_current(1, 1, true));
        assert!(!handle_current(1, 2, true), "stale after re-grant");
        assert!(!handle_current(2, 1, true), "from the future");
        assert!(!handle_current(1, 1, false), "no owner");
        assert!(!handle_current(0, 0, true), "generation 0 is never issued");
    }

    #[test]
    fn test_knobs_need_their_exact_word() {
        assert_eq!(test_knob(None), TestKnob::None);
        assert_eq!(test_knob(Some(b"no-reset")), TestKnob::NoReset);
        assert_eq!(test_knob(Some(b"bme-stuck")), TestKnob::BusMasterStuck);
        assert_eq!(test_knob(Some(b"no-helper")), TestKnob::NoHelper);
        assert_eq!(test_knob(Some(b"keep-mapping")), TestKnob::KeepMapping);
        for word in [&b""[..], b"no-reset ", b"NO-RESET", b"grant"] {
            assert_eq!(test_knob(Some(word)), TestKnob::None);
        }
        assert_eq!(split_word(b"01:00.0"), (&b"01:00.0"[..], None));
        assert_eq!(
            split_word(b"01:00.0,no-reset"),
            (&b"01:00.0"[..], Some(&b"no-reset"[..]))
        );
        // The address part still has to parse exactly.
        assert_eq!(parse(split_word(b"01:00.0,bme-stuck").0), Some((1, 0, 0)));
        assert_eq!(parse(b"01:00.0,no-reset"), None);
    }
}
