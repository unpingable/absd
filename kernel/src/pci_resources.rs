//! PCI memory resource assignment (docs/PCI-RESOURCES.md): giving a memory
//! BAR an address inside an aperture forwarded by firmware. A closed
//! leaf window can take an exclusive slice of its parent's aperture.
//!
//! Two parts, both host-tested. The planner (`classify`, `plan`,
//! `prospect`) is pure: it reads an inventory of configuration-space facts
//! and returns an address or a named refusal. The sequencer (`assign`,
//! `release`, `size_in_place`) performs the configuration writes through a
//! [`Config`], writes a BAR only once a read shows memory decode off, and
//! restores what it changed on every failure. The kernel side (src/pci.rs)
//! supplies the inventory, the port access and the console lines.
//!
//! Only the endpoint BAR and a validated leaf's non-prefetchable window
//! may be programmed. There is no root aperture allocator: without the
//! host bridge's `_CRS` no range there is provably forwarded and free.

pub use crate::pci_selection::Function;

const COMMAND: u8 = 0x04;
const MEMORY: u16 = 1 << 1;
const BUS_MASTER: u16 = 1 << 2;
const BAR0: u8 = 0x10;
const FOUR_GIB: u64 = 1 << 32;
const ONE_MIB: u64 = 1 << 20;
/// The largest BAR this will place; larger sizes are refused by name.
pub const MAX_SIZE: u64 = 1 << 30;
const MIN_SIZE: u64 = 16;
/// IOAPIC, HPET, TPM, local APIC and firmware flash: never PCI memory.
pub const FIXED_X86: (u64, u64) = (0xfec0_0000, FOUR_GIB);
/// Bridges between a function and its root bus.
const MAX_DEPTH: usize = 8;

/// One function's configuration-space facts, by reads only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Facts {
    pub function: Function,
    /// Dword 0x00: device and vendor identifiers.
    pub id: u32,
    /// Dword 0x08: class code, subclass, interface, revision.
    pub class: u32,
    /// Header type without the multifunction bit.
    pub header: u8,
    pub command: u16,
    /// Raw BAR dwords; slots the header type lacks are zero.
    pub bars: [u32; 6],
    /// Raw expansion ROM dword, zero when the header has none.
    pub rom: u32,
    /// Header 1: dwords 0x18, 0x20, 0x24, 0x28, 0x2c. Header 2: 0x18,
    /// 0x1c, 0x20, 0x24, 0x28. Otherwise zero.
    pub bridge: [u32; 5],
}

/// A bridge memory window `[start, end)` as programmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    pub start: u64,
    pub end: u64,
    pub prefetchable: bool,
    /// The window registers are 64 bits wide.
    pub wide: bool,
}

impl Window {
    fn contains(&self, start: u64, end: u64) -> bool {
        self.start <= start && end <= self.end
    }
}

impl Facts {
    pub const EMPTY: Self = Self {
        function: Function {
            bus: 0,
            device: 0,
            function: 0,
        },
        id: 0,
        class: 0,
        header: 0,
        command: 0,
        bars: [0; 6],
        rom: 0,
        bridge: [0; 5],
    };

    pub fn read(function: Function, mut read: impl FnMut(u8) -> u32) -> Self {
        let header = ((read(0x0c) >> 16) & 0x7f) as u8;
        let (count, rom, extra): (usize, u8, [u8; 5]) = match header {
            0 => (6, 0x30, [0; 5]),
            1 => (2, 0x38, [0x18, 0x20, 0x24, 0x28, 0x2c]),
            2 => (1, 0, [0x18, 0x1c, 0x20, 0x24, 0x28]),
            _ => (0, 0, [0; 5]),
        };
        let mut bars = [0; 6];
        for (index, bar) in bars.iter_mut().enumerate().take(count) {
            *bar = read(BAR0 + 4 * index as u8);
        }
        let mut bridge = [0; 5];
        for (value, offset) in bridge.iter_mut().zip(extra) {
            if offset != 0 {
                *value = read(offset);
            }
        }
        Self {
            function,
            id: read(0),
            class: read(0x08),
            header,
            command: read(COMMAND) as u16,
            bars,
            rom: if rom == 0 { 0 } else { read(rom) },
            bridge,
        }
    }

    /// `(index, base, wide, prefetchable)` of each memory BAR slot.
    fn memory_bars(&self) -> impl Iterator<Item = (u8, u64, bool, bool)> + '_ {
        let mut index = 0usize;
        core::iter::from_fn(move || {
            while index < 6 {
                let at = index;
                let low = self.bars[at];
                let wide = low & 1 == 0 && (low >> 1) & 3 == 2 && at < 5;
                index += if wide { 2 } else { 1 };
                if low & 1 != 0 {
                    continue;
                }
                let mut base = u64::from(low & !0xf);
                if wide {
                    base |= u64::from(self.bars[at + 1]) << 32;
                }
                return Some((at as u8, base, wide, low & 8 != 0));
            }
            None
        })
    }

    fn is_bridge(&self) -> bool {
        self.header == 1 || self.header == 2
    }

    /// A PCI-PCI bridge that forwards only its programmed windows.
    fn positive_decode(&self) -> bool {
        self.header == 1 && self.class >> 8 == 0x06_0400
    }

    fn primary(&self) -> u8 {
        self.bridge[0] as u8
    }

    fn secondary(&self) -> u8 {
        (self.bridge[0] >> 8) as u8
    }

    /// The non-prefetchable and the prefetchable window of a PCI-PCI
    /// bridge, each `None` when closed (base above limit) or malformed.
    pub fn windows(&self) -> [Option<Window>; 2] {
        if self.header != 1 {
            return [None; 2];
        }
        let field = |raw: u32| (u64::from(raw) & 0xfff0) << 16;
        let memory = {
            let (base, limit) = (self.bridge[1] & 0xffff, self.bridge[1] >> 16);
            let (start, end) = (field(base), field(limit) + ONE_MIB);
            (base & 0xf == 0 && limit & 0xf == 0 && start < end).then_some(Window {
                start,
                end,
                prefetchable: false,
                wide: false,
            })
        };
        let prefetch = {
            let (base, limit) = (self.bridge[2] & 0xffff, self.bridge[2] >> 16);
            let kind = base & 0xf;
            let wide = kind == 1;
            let upper = |raw: u32| if wide { u64::from(raw) << 32 } else { 0 };
            let start = field(base) | upper(self.bridge[3]);
            let end = (field(limit) | upper(self.bridge[4])).checked_add(ONE_MIB);
            match end {
                Some(end) if kind == limit & 0xf && kind <= 1 && start < end => Some(Window {
                    start,
                    end,
                    prefetchable: true,
                    wide,
                }),
                _ => None,
            }
        };
        [memory, prefetch]
    }

    /// Every range this function is known to occupy or forward, except the
    /// BAR `skip`. A BAR's size is not known without sizing it, so each
    /// assigned BAR counts from its base to base plus the base's lowest set
    /// bit: a BAR is a naturally aligned power of two, so it cannot be
    /// larger.
    fn occupied(&self, skip: Option<u8>, windows: bool, f: &mut dyn FnMut(u64, u64)) {
        let mut bound = |base: u64| {
            if base != 0 {
                f(base, base.saturating_add(1u64 << base.trailing_zeros()));
            }
        };
        for (index, base, _, _) in self.memory_bars() {
            if Some(index) != skip {
                bound(base);
            }
        }
        bound(u64::from(self.rom & !0x7ff));
        if !windows {
            return;
        }
        for window in self.windows().into_iter().flatten() {
            f(window.start, window.end);
        }
        if self.header == 2 {
            for pair in [
                (self.bridge[1], self.bridge[2]),
                (self.bridge[3], self.bridge[4]),
            ] {
                let (start, end) = (u64::from(pair.0 & !0xfff), u64::from(pair.1 | 0xfff) + 1);
                if start != 0 && start < end {
                    f(start, end);
                }
            }
        }
    }
}

/// Every memory-map row `[start, end)`, of any type.
pub type Rows<'a> = &'a dyn Fn(&mut dyn FnMut(u64, u64));

pub struct Environment<'a> {
    pub functions: &'a [Facts],
    /// False when the inventory could not hold every function.
    pub complete: bool,
    pub memory: Option<Rows<'a>>,
    /// Ranges that are never PCI memory ([`FIXED_X86`], ECAM).
    pub fixed: &'a [(u64, u64)],
    /// Lowest address the kernel can map as device memory.
    pub floor: u64,
    /// CPUID physical address width.
    pub physical_bits: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Missing,
    Inventory,
    Header,
    Index,
    NotMemory,
    Type,
    Assigned,
    Changed,
    BusMaster,
    DecodeStuck,
    Vanished,
    Readback,
    Unimplemented,
    Size,
    SizeLimit,
    RootBus,
    BridgeAmbiguous,
    BridgeKind,
    BridgeDecodeOff,
    BridgeWindows,
    NoWindow,
    NoPrefetchableWindow,
    BridgeChain,
    NoMemoryMap,
    AddressWidth,
    WindowFull,
    Command,
    /// Kernel side only: the caller does not own the function.
    NotClaimed,
}

impl Refusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::Missing => "no-such-function",
            Self::Inventory => "inventory-incomplete",
            Self::Header => "not-a-device-header",
            Self::Index => "bar-index",
            Self::NotMemory => "io-bar",
            Self::Type => "bar-type",
            Self::Assigned => "already-assigned",
            Self::Changed => "changed-since-inventory",
            Self::BusMaster => "bus-master-on",
            Self::DecodeStuck => "decode-stuck",
            Self::Vanished => "function-vanished",
            Self::Readback => "bar-readback",
            Self::Unimplemented => "bar-unimplemented",
            Self::Size => "size-not-power-of-two",
            Self::SizeLimit => "size-over-limit",
            Self::RootBus => "root-bus",
            Self::BridgeAmbiguous => "bridge-ambiguous",
            Self::BridgeKind => "not-pci-pci-bridge",
            Self::BridgeDecodeOff => "bridge-decode-off",
            Self::BridgeWindows => "bridge-windows-overlap",
            Self::NoWindow => "no-memory-window",
            Self::NoPrefetchableWindow => "no-prefetchable-window",
            Self::BridgeChain => "ancestor-does-not-forward",
            Self::NoMemoryMap => "no-memory-map",
            Self::AddressWidth => "address-width",
            Self::WindowFull => "window-full",
            Self::Command => "command-readback",
            Self::NotClaimed => "not-claimed",
        }
    }
}

/// Which proof admitted the window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rule {
    /// The parent bridge's programmed non-prefetchable window.
    BridgeMemory,
    /// The parent bridge's programmed prefetchable window.
    BridgePrefetchable,
    /// A closed leaf window opened under a forwarding ancestor.
    OpenLeaf {
        original: u32,
        bridge_id: u32,
        endpoint_id: u32,
    },
}

impl Rule {
    pub fn name(self) -> &'static str {
        match self {
            Self::OpenLeaf { .. } => "open-leaf",
            Self::BridgeMemory => "bridge-mem",
            Self::BridgePrefetchable => "bridge-pref",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub function: Function,
    pub index: u8,
    pub size: u64,
    pub wide: bool,
    pub prefetchable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub base: u64,
    pub size: u64,
    pub rule: Rule,
    pub bridge: Function,
    pub window: Window,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Assigned(u64),
    Unassigned,
}

fn find<'a>(env: &Environment<'a>, function: Function) -> Result<&'a Facts, Refusal> {
    env.functions
        .iter()
        .find(|facts| facts.function == function)
        .ok_or(Refusal::Missing)
}

/// The one bridge whose secondary bus is `bus`; `None` on a root bus.
fn parent<'a>(env: &Environment<'a>, bus: u8) -> Result<Option<&'a Facts>, Refusal> {
    let mut bridges = env
        .functions
        .iter()
        .filter(|facts| facts.is_bridge() && facts.secondary() == bus && bus != 0);
    let first = bridges.next();
    if bridges.next().is_some() {
        return Err(Refusal::BridgeAmbiguous);
    }
    Ok(first)
}

/// The raw low dword's `(wide, prefetchable)` for a memory BAR at `index`
/// of a type 0 function.
fn kind(facts: &Facts, index: u8) -> Result<(bool, bool), Refusal> {
    if facts.header != 0 {
        return Err(Refusal::Header);
    }
    if index > 5 {
        return Err(Refusal::Index);
    }
    let low = facts.bars[usize::from(index)];
    if low & 1 != 0 {
        return Err(Refusal::NotMemory);
    }
    // The slot must not be the upper half of the 64-bit BAR before it.
    if !facts.memory_bars().any(|(at, _, _, _)| at == index) {
        return Err(Refusal::Index);
    }
    match (low >> 1) & 3 {
        0 => Ok((false, low & 8 != 0)),
        2 if index < 5 => Ok((true, low & 8 != 0)),
        2 => Err(Refusal::Index),
        _ => Err(Refusal::Type),
    }
}

/// Whether memory BAR `index` holds an address. Zero is unassigned. A
/// nonzero address is unassigned only when the function sits behind a
/// positively decoding PCI-PCI bridge with memory decode on and neither of
/// that bridge's windows contains it: nothing can reach it there. Anything
/// this cannot judge (root bus, subtractive or CardBus bridge) is assigned.
pub fn classify(env: &Environment, function: Function, index: u8) -> Result<State, Refusal> {
    let facts = find(env, function)?;
    let (wide, _) = kind(facts, index)?;
    let mut base = u64::from(facts.bars[usize::from(index)] & !0xf);
    if wide {
        base |= u64::from(facts.bars[usize::from(index) + 1]) << 32;
    }
    if base == 0 {
        return Ok(State::Unassigned);
    }
    if cfg!(absd_mutant_pcires_assign_assigned) {
        return Ok(State::Unassigned);
    }
    let undecoded = match parent(env, function.bus) {
        Ok(Some(bridge)) => {
            bridge.positive_decode()
                && bridge.command & MEMORY != 0
                && !bridge
                    .windows()
                    .into_iter()
                    .flatten()
                    .any(|window| window.start <= base && base < window.end)
        }
        _ => false,
    };
    Ok(if undecoded {
        State::Unassigned
    } else {
        State::Assigned(base)
    })
}

/// The lowest naturally aligned address for `request` inside its parent
/// bridge's window, or why there is none.
pub fn plan(env: &Environment, request: &Request) -> Result<Plan, Refusal> {
    if !env.complete || env.functions.iter().any(|facts| facts.header > 2) {
        return Err(Refusal::Inventory);
    }
    let facts = find(env, request.function)?;
    kind(facts, request.index)?;
    if !request.size.is_power_of_two() || request.size < MIN_SIZE {
        return Err(Refusal::Size);
    }
    if request.size > MAX_SIZE {
        return Err(Refusal::SizeLimit);
    }
    let rows = env.memory.ok_or(Refusal::NoMemoryMap)?;
    if !(32..=52).contains(&env.physical_bits) {
        return Err(Refusal::AddressWidth);
    }
    let bridge = parent(env, request.function.bus)?.ok_or(Refusal::RootBus)?;
    if bridge.header != 1 {
        return Err(Refusal::BridgeKind);
    }
    if bridge.command & MEMORY == 0 {
        return Err(Refusal::BridgeDecodeOff);
    }
    let [memory, prefetch] = bridge.windows();
    if let (Some(a), Some(b)) = (memory, prefetch)
        && a.start < b.end
        && b.start < a.end
    {
        return Err(Refusal::BridgeWindows);
    }
    let (window, rule) = if request.prefetchable {
        (
            prefetch.ok_or(Refusal::NoPrefetchableWindow)?,
            Rule::BridgePrefetchable,
        )
    } else if let Some(memory) = memory {
        (memory, Rule::BridgeMemory)
    } else {
        // No guess at host apertures, no moving other functions. Opening
        // 0x20 is local only when the leaf leads to this endpoint alone.
        let outer = parent(env, bridge.primary())?.ok_or(Refusal::NoWindow)?;
        if !bridge.positive_decode()
            || env.functions.iter().any(|f| {
                f.header == 1
                    && (f.bridge[2] & 0x000f_000f != 0 && f.bridge[2] & 0x000f_000f != 0x0001_0001
                        || f.bridge[1] & 0x000f_000f != 0)
            })
            || bridge.secondary() != (bridge.bridge[0] >> 16) as u8
            || facts.command & (MEMORY | BUS_MASTER) != 0
            || env.functions.iter().any(|other| {
                other.function.bus == facts.function.bus && other.function != facts.function
            })
        {
            return Err(Refusal::NoWindow);
        }
        let mut child = bridge;
        // Verify all bus-number routes, including overlapping claims
        // whose secondary bus is different. Depth is bounded below.
        loop {
            let bus = child.secondary();
            if child.id as u16 == 0xffff
                || !child.positive_decode()
                || child.primary() != child.function.bus
                || child.primary() >= bus
                || ((child.bridge[0] >> 16) as u8) < facts.function.bus
                || child.command & MEMORY == 0
                || env.functions.iter().any(|other| {
                    other.function.bus == child.primary()
                        && other.is_bridge()
                        && other.function != child.function
                        && (other.secondary()..=(other.bridge[0] >> 16) as u8)
                            .contains(&facts.function.bus)
                })
            {
                return Err(Refusal::BridgeChain);
            }
            if child.primary() == 0 {
                break;
            }
            child = parent(env, child.primary())?.ok_or(Refusal::BridgeChain)?;
        }
        let aperture = outer.windows()[0].ok_or(Refusal::NoWindow)?;
        (
            aperture,
            Rule::OpenLeaf {
                original: bridge.bridge[1],
                bridge_id: bridge.id,
                endpoint_id: facts.id,
            },
        )
    };
    let opening = matches!(rule, Rule::OpenLeaf { .. });
    let span = if opening {
        request.size.max(ONE_MIB)
    } else {
        request.size
    };
    // Every ancestor must forward the whole window to the bus below it.
    let mut ancestors = [None; MAX_DEPTH];
    ancestors[0] = Some(bridge.function);
    let mut current = bridge;
    let mut depth = 1;
    while let Some(above) = parent(env, current.primary())? {
        let forwards = above.header == 1
            && above.command & MEMORY != 0
            && above.windows().into_iter().flatten().any(|outer| {
                (window.prefetchable || !outer.prefetchable)
                    && outer.contains(window.start, window.end)
            });
        if !forwards || depth == MAX_DEPTH {
            return Err(Refusal::BridgeChain);
        }
        ancestors[depth] = Some(above.function);
        depth += 1;
        current = above;
    }
    let limit =
        window
            .end
            .min(1 << env.physical_bits)
            .min(if request.wide { u64::MAX } else { FOUR_GIB });
    let align = |value: u64| value.checked_next_multiple_of(span);
    let mut base = align(window.start.max(env.floor)).ok_or(Refusal::WindowFull)?;
    loop {
        let end = base
            .checked_add(span)
            .filter(|&end| end <= limit)
            .ok_or(Refusal::WindowFull)?;
        // The furthest end of anything overlapping the candidate.
        let mut past = 0;
        let mut overlap = |start: u64, stop: u64| {
            if start < end && base < stop {
                past = past.max(stop);
            }
        };
        for other in env.functions {
            let skip = (other.function == request.function).then_some(request.index);
            let windows = !ancestors.contains(&Some(other.function));
            other.occupied(skip, windows, &mut overlap);
            // The ancestor's prefetchable aperture and the leaf's
            // existing prefetchable window remain occupied.
            if opening
                && !windows
                && let Some(w) = other.windows()[1]
            {
                overlap(w.start, w.end);
            }
        }
        rows(&mut overlap);
        for &(start, stop) in env.fixed {
            overlap(start, stop);
        }
        if past == 0 || cfg!(absd_mutant_pcires_overlap_unchecked) {
            return Ok(Plan {
                base,
                size: request.size,
                rule,
                bridge: bridge.function,
                window: if opening {
                    Window {
                        start: base,
                        end,
                        ..window
                    }
                } else {
                    window
                },
            });
        }
        // Each pass moves beyond at least one occupant, so this ends.
        base = align(past).ok_or(Refusal::WindowFull)?;
    }
}

/// For the survey, which may not size anything: the largest size (at most
/// [`MAX_SIZE`], at least 4 KiB) that `plan` would place for this
/// unassigned BAR, with where and by which rule.
pub fn prospect(env: &Environment, function: Function, index: u8) -> Result<Plan, Refusal> {
    if let State::Assigned(_) = classify(env, function, index)? {
        return Err(Refusal::Assigned);
    }
    let (wide, prefetchable) = kind(find(env, function)?, index)?;
    let mut size = MAX_SIZE;
    loop {
        let request = Request {
            function,
            index,
            size,
            wide,
            prefetchable,
        };
        match plan(env, &request) {
            Err(Refusal::WindowFull) if size > 4096 => size /= 2,
            other => return other,
        }
    }
}

/// The driver that would claim a function and the memory BAR it needs,
/// for the survey's report.
pub fn driver_bar(id: u32, class: u32) -> Option<(&'static str, u8)> {
    match (id, class >> 8) {
        (0x100e_8086, _) => Some(("e1000", 0)),
        (0x8125_10ec, _) => Some(("rtl8125", 2)),
        (_, 0x01_0802) => Some(("nvme", 0)),
        (_, 0x01_0601) => Some(("ahci", 5)),
        (_, 0x0c_0330) => Some(("xhci", 0)),
        _ => None,
    }
}

/// One function's configuration space.
pub trait Config {
    fn read(&mut self, offset: u8) -> u32;
    fn write(&mut self, offset: u8, value: u32);

    /// Re-read the full inventory with only the staged BAR changed.
    fn unchanged(&mut self, _env: &Environment, _staged: Facts) -> bool {
        false
    }
    /// Return an unclaimed bridge with the same sole downstream endpoint.
    fn leaf(&mut self, _bridge: Function, _endpoint: Function) -> Option<Facts> {
        None
    }
    fn write_window(&mut self, _bridge: Function, _raw: u32) {}
}

/// A completed assignment and what it replaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assignment {
    pub function: Function,
    pub index: u8,
    pub wide: bool,
    pub plan: Plan,
    /// The BAR dwords and command register as found.
    pub original: (u32, u32),
    pub command: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure {
    pub reason: Refusal,
    /// The BAR and command register read back as found (also true when
    /// nothing was written).
    pub restored: bool,
}

/// The size a sizing read-back states. `high` is ignored for a 32-bit BAR.
pub fn size_from_mask(low: u32, high: u32, wide: bool) -> Result<u64, Refusal> {
    let high = if wide { high } else { u32::MAX };
    if low & !0xf == 0 && (!wide || high == 0) {
        return Err(Refusal::Unimplemented);
    }
    let mask = u64::from(low & !0xf) | u64::from(high) << 32;
    let size = (!mask).wrapping_add(1);
    if !size.is_power_of_two() || mask != !(size - 1) {
        return Err(Refusal::Size);
    }
    if size > MAX_SIZE {
        return Err(Refusal::SizeLimit);
    }
    Ok(size)
}

struct Found {
    offset: u8,
    wide: bool,
    low: u32,
    high: u32,
    command: u16,
}

/// How a restore ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Restored {
    /// The BAR and the command register read back as found.
    Exactly,
    /// The writes were made but something reads back differently.
    Differs,
    /// Memory decode or bus mastering did not turn off, so the BAR was not
    /// written: it still holds the assigned address and may be decoding it.
    Stuck,
}

/// Writes the original BAR and command register back and reads them back.
/// `quiesce` first turns memory decode and bus mastering off, for when the
/// command register may have been written since `assign` turned them off;
/// the BAR is then written only once a read shows both off. A function
/// that ignores that write keeps its BAR and command register as they are.
fn restore<C: Config>(config: &mut C, found: &Found, quiesce: bool) -> Restored {
    if quiesce {
        config.write(COMMAND, u32::from(found.command & !(MEMORY | BUS_MASTER)));
        if !cfg!(absd_mutant_pcires_release_unverified)
            && config.read(COMMAND) as u16 & (MEMORY | BUS_MASTER) != 0
        {
            return Restored::Stuck;
        }
    }
    config.write(found.offset, found.low);
    if found.wide {
        config.write(found.offset + 4, found.high);
    }
    // The BAR must read back as found before the saved command can turn
    // decode on again: a function that ignored the restore would otherwise
    // decode whatever the BAR still holds (the sizing pattern, or the
    // planned address). Then it is left with decode and bus mastering off.
    let bar = config.read(found.offset) == found.low
        && (!found.wide || config.read(found.offset + 4) == found.high);
    if !bar && !cfg!(absd_mutant_pcires_command_before_bar) {
        return Restored::Differs;
    }
    // Zeros into the status half: its bits are write-one-to-clear.
    config.write(COMMAND, u32::from(found.command));
    if bar && config.read(COMMAND) as u16 == found.command {
        Restored::Exactly
    } else {
        Restored::Differs
    }
}

impl Plan {
    fn window_register(self) -> u32 {
        ((self.window.start >> 16) as u32 & 0xfff0)
            | ((self.window.end - ONE_MIB) as u32 & 0xfff0_0000)
    }
    fn leaf(self, config: &mut impl Config, function: Function) -> Option<u32> {
        let Rule::OpenLeaf {
            bridge_id,
            endpoint_id,
            ..
        } = self.rule
        else {
            return None;
        };
        let found = config.leaf(self.bridge, function)?;
        (found.id == bridge_id
            && found.positive_decode()
            && found.primary() == self.bridge.bus
            && found.secondary() == function.bus
            && (found.bridge[0] >> 16) as u8 == function.bus
            && found.command & MEMORY != 0
            && config.read(0) == endpoint_id
            && config.read(COMMAND) as u16 & (MEMORY | BUS_MASTER) == 0)
            .then_some(found.bridge[1])
    }
    fn close(self, config: &mut impl Config, function: Function) -> bool {
        let Rule::OpenLeaf { original, .. } = self.rule else {
            return true;
        };
        if self.leaf(config, function) != Some(self.window_register()) {
            return false;
        }
        config.write_window(self.bridge, original);
        self.leaf(config, function) == Some(original)
    }
}

/// Sizes and programs unassigned memory BAR `index` of `function`. Reads
/// first: an assigned BAR, a function that differs from the inventory, one
/// with bus mastering on, or one with no window is refused with nothing
/// written. From the
/// first write on, any failure restores the BAR and the command register.
/// A newly opened leaf is retained with the BAR until release.
pub fn assign<C: Config>(
    config: &mut C,
    env: &Environment,
    function: Function,
    index: u8,
) -> Result<Assignment, Failure> {
    let untouched = |reason| Failure {
        reason,
        restored: true,
    };
    if let State::Assigned(_) = classify(env, function, index).map_err(untouched)? {
        return Err(untouched(Refusal::Assigned));
    }
    let facts = find(env, function).map_err(untouched)?;
    let (wide, prefetchable) = kind(facts, index).map_err(untouched)?;
    let offset = BAR0 + 4 * index;
    let id = config.read(0);
    let low = config.read(offset);
    let high = if wide { config.read(offset + 4) } else { 0 };
    let slot = usize::from(index);
    if id != facts.id
        || id as u16 == 0xffff
        || low != facts.bars[slot]
        || (wide && high != facts.bars[slot + 1])
    {
        return Err(untouched(Refusal::Changed));
    }
    let command = config.read(COMMAND) as u16;
    if command & BUS_MASTER != 0 {
        return Err(untouched(Refusal::BusMaster));
    }
    // A function with no provable window at all (the root bus, a closed or
    // full window) is refused here, before anything is written: what cannot
    // hold the smallest BAR cannot hold this one.
    let mut request = Request {
        function,
        index,
        size: MIN_SIZE,
        wide,
        prefetchable,
    };
    let prospective = plan(env, &request).map_err(untouched)?;
    let opening = matches!(prospective.rule, Rule::OpenLeaf { .. });
    if opening && command != facts.command {
        return Err(untouched(Refusal::Changed));
    }
    let found = Found {
        offset,
        wide,
        low,
        high,
        command,
    };
    // Every BAR write below happens with decode and bus mastering off. If
    // the function will not turn them off, the BAR is not written at all.
    if !cfg!(absd_mutant_pcires_decode_on) {
        config.write(COMMAND, u32::from(command & !(MEMORY | BUS_MASTER)));
        if config.read(COMMAND) as u16 & (MEMORY | BUS_MASTER) != 0 {
            config.write(COMMAND, u32::from(command));
            return Err(Failure {
                reason: Refusal::DecodeStuck,
                restored: config.read(COMMAND) as u16 == command,
            });
        }
    }
    // Set once the command register is written back: a failure after that
    // must turn decode off again before it touches the BAR.
    let mut live = false;
    let mut route_restored = true;
    let mut program = || {
        config.write(offset, u32::MAX);
        let mask_low = config.read(offset);
        let mut mask_high = 0;
        if wide {
            config.write(offset + 4, u32::MAX);
            mask_high = config.read(offset + 4);
        }
        if config.read(0) != id {
            return Err(Refusal::Vanished);
        }
        // The type bits are read-only.
        if mask_low & 0xf != low & 0xf {
            return Err(Refusal::Readback);
        }
        request.size = size_from_mask(mask_low, mask_high, wide)?;
        let plan = plan(env, &request)?;
        config.write(offset, plan.base as u32);
        if wide {
            config.write(offset + 4, (plan.base >> 32) as u32);
        }
        if config.read(offset) != plan.base as u32 | (low & 0xf)
            || (wide && config.read(offset + 4) != (plan.base >> 32) as u32)
        {
            return Err(Refusal::Readback);
        }
        if config.read(0) != id {
            return Err(Refusal::Vanished);
        }
        live = true;
        config.write(COMMAND, u32::from(command));
        if config.read(COMMAND) as u16 != command {
            return Err(Refusal::Command);
        }
        if let Rule::OpenLeaf { original, .. } = plan.rule {
            // Endpoint decode must remain off through the route commit.
            let mut staged = *facts;
            staged.bars[slot] = plan.base as u32 | (low & 0xf);
            if wide {
                staged.bars[slot + 1] = 0;
            }
            if !config.unchanged(env, staged) || plan.leaf(config, function) != Some(original) {
                return Err(Refusal::Changed);
            }
            config.write_window(plan.bridge, plan.window_register());
            let observed = plan.leaf(config, function);
            if observed != Some(plan.window_register()) {
                if observed.is_some() && observed != Some(original) {
                    config.write_window(plan.bridge, original);
                }
                route_restored = plan.leaf(config, function) == Some(original);
                return Err(Refusal::Readback);
            }
        }
        Ok(plan)
    };
    let result = program();
    match result {
        Ok(plan) => Ok(Assignment {
            function,
            index,
            wide,
            plan,
            original: (low, high),
            command,
        }),
        Err(reason) => Err(Failure {
            reason,
            restored: !cfg!(absd_mutant_pcires_restore_skipped)
                && (!opening
                    || (config.read(0) == id
                        && config.read(COMMAND) as u16 & (MEMORY | BUS_MASTER) == 0))
                && restore(config, &found, live) == Restored::Exactly
                && route_restored,
        }),
    }
}

/// Undoes `assignment`: decode and bus mastering off, verified by a read,
/// then the original BAR back, then the original command register.
/// `Err(DecodeStuck)`: the function would not stop decoding, so nothing
/// else was written and the BAR keeps the assigned address. `Err(Readback)`:
/// the writes were made but do not all read back.
pub fn release<C: Config>(config: &mut C, assignment: &Assignment) -> Result<(), Refusal> {
    let found = Found {
        offset: BAR0 + 4 * assignment.index,
        wide: assignment.wide,
        low: assignment.original.0,
        high: assignment.original.1,
        command: assignment.command,
    };
    if let Rule::OpenLeaf { endpoint_id, .. } = assignment.plan.rule
        && (config.read(0) != endpoint_id
            || config.read(found.offset) & !0xf != assignment.plan.base as u32
            || (assignment.wide && config.read(found.offset + 4) != 0))
    {
        return Err(Refusal::Changed);
    }
    match restore(config, &found, true) {
        Restored::Exactly if assignment.plan.close(config, assignment.function) => Ok(()),
        Restored::Exactly => Err(Refusal::Readback),
        Restored::Differs => Err(Refusal::Readback),
        Restored::Stuck => Err(Refusal::DecodeStuck),
    }
}

/// The number of bytes memory BAR `index` decodes. For a BAR this boot
/// assigned (`assignment` for the same index) that is the size `assign`
/// measured, with no access at all: a BAR is never sized twice. Otherwise
/// the BAR is sized where it is (`size_in_place`).
pub fn sized<C: Config>(
    config: &mut C,
    index: u8,
    assignment: Option<&Assignment>,
) -> Result<u64, Failure> {
    match assignment {
        Some(assignment) if assignment.index == index => Ok(assignment.plan.size),
        _ => size_in_place(config, index),
    }
}

/// Sizes memory BAR `index` where firmware put it, by the standard
/// all-ones write, and puts it back. The pattern is written only after a
/// read shows memory decode off; if decode will not turn off the BAR is
/// never written. Bus mastering is left as found: it does not change what
/// the BAR decodes, and a controller firmware still drives (an xHCI before
/// its BIOS handoff) may be using it. Afterwards the BAR and the command
/// register must read back as found, or the failure says it did not.
pub fn size_in_place<C: Config>(config: &mut C, index: u8) -> Result<u64, Failure> {
    let untouched = |reason| Failure {
        reason,
        restored: true,
    };
    if index > 5 {
        return Err(untouched(Refusal::Index));
    }
    let offset = BAR0 + 4 * index;
    let id = config.read(0);
    let low = config.read(offset);
    if id as u16 == 0xffff {
        return Err(untouched(Refusal::Vanished));
    }
    if low & 1 != 0 {
        return Err(untouched(Refusal::NotMemory));
    }
    let wide = (low >> 1) & 3 == 2;
    if wide && index == 5 {
        return Err(untouched(Refusal::Index));
    }
    let high = if wide { config.read(offset + 4) } else { 0 };
    let command = config.read(COMMAND) as u16;
    config.write(COMMAND, u32::from(command & !MEMORY));
    if !cfg!(absd_mutant_pcires_size_unverified) && config.read(COMMAND) as u16 & MEMORY != 0 {
        config.write(COMMAND, u32::from(command));
        return Err(Failure {
            reason: Refusal::DecodeStuck,
            restored: config.read(COMMAND) as u16 == command,
        });
    }
    config.write(offset, u32::MAX);
    let mask_low = config.read(offset);
    config.write(offset, low);
    let mut mask_high = u32::MAX;
    if wide {
        config.write(offset + 4, u32::MAX);
        mask_high = config.read(offset + 4);
        config.write(offset + 4, high);
    }
    let vanished = config.read(0) != id;
    // As in `restore`: the BAR reads back as found before decode may come
    // back on; otherwise decode stays off and the failure says so.
    let bar = config.read(offset) == low && (!wide || config.read(offset + 4) == high);
    let restored = (bar || cfg!(absd_mutant_pcires_command_before_bar)) && {
        // Zeros into the status half: its bits are write-one-to-clear.
        config.write(COMMAND, u32::from(command));
        bar && config.read(COMMAND) as u16 == command
    };
    let failed = |reason| Failure { reason, restored };
    if vanished {
        return Err(failed(Refusal::Vanished));
    }
    if !restored {
        return Err(failed(Refusal::Readback));
    }
    let mask = u64::from(mask_low & !0xf) | u64::from(mask_high) << 32;
    match (!mask).wrapping_add(1) {
        0 => Err(failed(Refusal::Unimplemented)),
        size => Ok(size),
    }
}

#[cfg(test)]
mod tests;
