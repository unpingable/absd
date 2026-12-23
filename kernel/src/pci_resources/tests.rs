extern crate std;
use super::*;
use std::vec::Vec;

const BRIDGE: Function = Function {
    bus: 0,
    device: 0x1c,
    function: 0,
};
const TARGET: Function = Function {
    bus: 2,
    device: 0,
    function: 0,
};
const SIBLING: Function = Function {
    bus: 2,
    device: 0,
    function: 1,
};
const ROOT_DEVICE: Function = Function {
    bus: 0,
    device: 3,
    function: 0,
};
/// The bridge's windows in most tests: 2 MiB below 4 GiB and 256 MiB,
/// 64-bit, at 224 GiB.
const MEMORY_WINDOW: (u64, u64) = (0xfe40_0000, 0xfe60_0000);
const PREFETCH_WINDOW: (u64, u64) = (0x38_0000_0000, 0x38_1000_0000);
const KIB64: u32 = 0xffff_0000;

fn bridge(
    function: Function,
    buses: (u8, u8, u8),
    memory: Option<(u64, u64)>,
    prefetch: Option<(u64, u64, bool)>,
) -> Facts {
    let field = |address: u64| ((address >> 16) & 0xfff0) as u32;
    let closed = 0x0000_fff0;
    let mut facts = Facts {
        function,
        id: 0x1234_8086,
        class: 0x0604_0000,
        header: 1,
        command: 0x0007,
        ..Facts::EMPTY
    };
    facts.bridge[0] = u32::from(buses.0) | u32::from(buses.1) << 8 | u32::from(buses.2) << 16;
    facts.bridge[1] = memory.map_or(closed, |(start, end)| {
        field(end - ONE_MIB) << 16 | field(start)
    });
    if let Some((start, end, wide)) = prefetch {
        let kind = u32::from(wide);
        facts.bridge[2] = (field(end - ONE_MIB) | kind) << 16 | field(start) | kind;
        facts.bridge[3] = (start >> 32) as u32;
        facts.bridge[4] = ((end - ONE_MIB) >> 32) as u32;
    } else {
        facts.bridge[2] = closed;
    }
    facts
}

fn standard_bridge() -> Facts {
    bridge(
        BRIDGE,
        (0, 2, 2),
        Some(MEMORY_WINDOW),
        Some((PREFETCH_WINDOW.0, PREFETCH_WINDOW.1, true)),
    )
}

fn device(function: Function, bars: [u32; 6]) -> Facts {
    Facts {
        function,
        id: 0x5678_1af4,
        class: 0x0200_0000,
        bars,
        ..Facts::EMPTY
    }
}

struct World {
    functions: Vec<Facts>,
    rows: Vec<(u64, u64)>,
    fixed: Vec<(u64, u64)>,
    memory: bool,
    complete: bool,
    bits: u8,
}

impl World {
    fn new(functions: &[Facts]) -> Self {
        Self {
            functions: functions.to_vec(),
            rows: [
                (0, 0x9_f000),
                (0x10_0000, 0x8000_0000),
                (0x1_0000_0000, 0x2_8000_0000),
            ]
            .to_vec(),
            fixed: [FIXED_X86].to_vec(),
            memory: true,
            complete: true,
            bits: 39,
        }
    }

    fn run<T>(&self, f: impl FnOnce(&Environment) -> T) -> T {
        let rows = |visit: &mut dyn FnMut(u64, u64)| {
            for &(start, end) in &self.rows {
                visit(start, end);
            }
        };
        let rows: Rows = &rows;
        f(&Environment {
            functions: &self.functions,
            complete: self.complete,
            memory: self.memory.then_some(rows),
            fixed: &self.fixed,
            floor: 1 << 30,
            physical_bits: self.bits,
        })
    }

    fn plan(&self, size: u64, wide: bool, prefetchable: bool) -> Result<Plan, Refusal> {
        self.run(|env| {
            plan(
                env,
                &Request {
                    function: TARGET,
                    index: 0,
                    size,
                    wide,
                    prefetchable,
                },
            )
        })
    }

    fn base(&self, size: u64) -> Result<u64, Refusal> {
        self.plan(size, false, false).map(|plan| plan.base)
    }
}

fn target(low: u32) -> Facts {
    device(TARGET, [low, 0, 0, 0, 0, 0])
}

#[test]
fn bridge_windows_decode_as_programmed() {
    let [memory, prefetch] = standard_bridge().windows();
    assert_eq!(
        memory,
        Some(Window {
            start: MEMORY_WINDOW.0,
            end: MEMORY_WINDOW.1,
            prefetchable: false,
            wide: false
        })
    );
    assert_eq!(
        prefetch,
        Some(Window {
            start: PREFETCH_WINDOW.0,
            end: PREFETCH_WINDOW.1,
            prefetchable: true,
            wide: true
        })
    );
    // Closed windows (base above limit), as firmware leaves an unused one.
    assert_eq!(bridge(BRIDGE, (0, 2, 2), None, None).windows(), [None; 2]);
    // Reserved low bits set in the memory window, mismatched or unknown
    // prefetchable types: not a window.
    let mut odd = standard_bridge();
    odd.bridge[1] |= 1;
    assert_eq!(odd.windows()[0], None);
    let mut odd = standard_bridge();
    odd.bridge[2] &= !(1 << 16);
    assert_eq!(odd.windows()[1], None);
    let mut odd = standard_bridge();
    odd.bridge[2] = (odd.bridge[2] & !0x000f_000f) | 0x0002_0002;
    assert_eq!(odd.windows()[1], None);
    // A 64-bit limit at the top of the address space does not wrap.
    let mut odd = standard_bridge();
    odd.bridge[2] = 0xfff1_0001;
    odd.bridge[4] = u32::MAX;
    assert_eq!(odd.windows()[1], None);
    // A device header has no windows whatever its dwords hold.
    let mut plain = target(0);
    plain.bridge = standard_bridge().bridge;
    assert_eq!(plain.windows(), [None; 2]);
}

#[test]
fn facts_read_each_header_type() {
    let mut config = [0u32; 64];
    for (index, value) in config.iter_mut().enumerate() {
        *value = 0x1000 + index as u32;
    }
    let read = |header: u32| {
        let mut config = config;
        config[3] = (0x80 | header) << 16;
        Facts::read(TARGET, |offset| config[usize::from(offset / 4)])
    };
    let plain = read(0);
    assert_eq!((plain.header, plain.id, plain.class), (0, 0x1000, 0x1002));
    assert_eq!(plain.command, 0x1001);
    assert_eq!(plain.bars, [0x1004, 0x1005, 0x1006, 0x1007, 0x1008, 0x1009]);
    assert_eq!((plain.rom, plain.bridge), (0x100c, [0; 5]));
    let bridge = read(1);
    assert_eq!(bridge.bars, [0x1004, 0x1005, 0, 0, 0, 0]);
    assert_eq!(bridge.rom, 0x100e);
    assert_eq!(bridge.bridge, [0x1006, 0x1008, 0x1009, 0x100a, 0x100b]);
    let cardbus = read(2);
    assert_eq!(cardbus.bars, [0x1004, 0, 0, 0, 0, 0]);
    assert_eq!(cardbus.bridge, [0x1006, 0x1007, 0x1008, 0x1009, 0x100a]);
    assert_eq!(read(3).bars, [0; 6]);
}

#[test]
fn zero_and_undecoded_bars_are_unassigned_and_everything_else_is_assigned() {
    let state = |functions: &[Facts], function, index| {
        World::new(functions).run(|env| classify(env, function, index))
    };
    let behind = |low: u32, high: u32| {
        state(
            &[standard_bridge(), device(TARGET, [low, high, 0, 0, 0, 0])],
            TARGET,
            0,
        )
    };
    assert_eq!(behind(0, 0), Ok(State::Unassigned));
    assert_eq!(behind(0x4, 0), Ok(State::Unassigned));
    assert_eq!(behind(0xc, 0), Ok(State::Unassigned));
    // Inside either window: assigned, whatever the BAR's own kind (firmware
    // may put a PCIe function's non-prefetchable 64-bit BAR in the
    // prefetchable window).
    assert_eq!(behind(0xfe41_0000, 0), Ok(State::Assigned(0xfe41_0000)));
    assert_eq!(
        behind(0x0000_0004, 0x38),
        Ok(State::Assigned(0x38_0000_0000))
    );
    // In neither window of a positively decoding bridge: nothing reaches it.
    assert_eq!(behind(0xfe60_0000, 0), Ok(State::Unassigned));
    assert_eq!(behind(0xe000_0000, 0), Ok(State::Unassigned));
    assert_eq!(behind(0x0000_0004, 0x39), Ok(State::Unassigned));
    // The same address is left alone behind a subtractive bridge, a bridge
    // with decode off, two bridges claiming the bus, and on a root bus.
    let outside = device(TARGET, [0xe000_0000, 0, 0, 0, 0, 0]);
    let mut subtractive = standard_bridge();
    subtractive.class |= 0x100;
    let mut quiet = standard_bridge();
    quiet.command = 0;
    let mut twin = standard_bridge();
    twin.function.device = 0x1d;
    for bridges in [
        &[subtractive][..],
        &[quiet],
        &[standard_bridge(), twin],
        &[],
    ] {
        let mut functions = bridges.to_vec();
        functions.push(outside);
        assert_eq!(
            state(&functions, TARGET, 0),
            Ok(State::Assigned(0xe000_0000)),
            "{bridges:x?}"
        );
    }
    assert_eq!(
        state(
            &[device(ROOT_DEVICE, [0xe000_0000, 0, 0, 0, 0, 0])],
            ROOT_DEVICE,
            0
        ),
        Ok(State::Assigned(0xe000_0000))
    );
    // Not a memory BAR this can name.
    let odd = device(TARGET, [0x6001, 0x4, 0x38, 0x2, 0x6, 0x4]);
    let all = [standard_bridge(), odd];
    assert_eq!(state(&all, TARGET, 0), Err(Refusal::NotMemory));
    assert_eq!(state(&all, TARGET, 2), Err(Refusal::Index));
    assert_eq!(state(&all, TARGET, 3), Err(Refusal::Type));
    assert_eq!(state(&all, TARGET, 4), Err(Refusal::Type));
    assert_eq!(state(&all, TARGET, 5), Err(Refusal::Index));
    assert_eq!(state(&all, TARGET, 6), Err(Refusal::Index));
    assert_eq!(state(&all, SIBLING, 0), Err(Refusal::Missing));
    assert_eq!(state(&all, BRIDGE, 0), Err(Refusal::Header));
}

#[test]
fn the_first_fit_avoids_every_occupant() {
    let bare = World::new(&[standard_bridge(), target(0)]);
    assert_eq!(
        bare.plan(0x1_0000, false, false),
        Ok(Plan {
            base: 0xfe40_0000,
            size: 0x1_0000,
            rule: Rule::BridgeMemory,
            bridge: BRIDGE,
            window: standard_bridge().windows()[0].unwrap(),
        })
    );
    // Natural alignment: a 1 MiB BAR after a 64 KiB neighbour.
    let with = |others: &[Facts]| {
        let mut functions = [standard_bridge(), target(0)].to_vec();
        functions.extend_from_slice(others);
        World::new(&functions)
    };
    let neighbour = device(SIBLING, [0xfe40_0000 | 0x8, 0, 0, 0, 0, 0]);
    // 0xfe400000's lowest set bit is 4 MiB: the neighbour may be that big,
    // which covers the whole 2 MiB window.
    assert_eq!(with(&[neighbour]).base(0x1000), Err(Refusal::WindowFull));
    // A neighbour at 0xfe410000 can be at most 64 KiB.
    let neighbour = device(SIBLING, [0, 0xfe41_0000, 0, 0, 0, 0]);
    assert_eq!(with(&[neighbour]).base(0x1_0000), Ok(0xfe40_0000));
    assert_eq!(with(&[neighbour]).base(0x2_0000), Ok(0xfe42_0000));
    assert_eq!(with(&[neighbour]).base(0x10_0000), Ok(0xfe50_0000));
    // Firmware BARs that overlap each other, one of them 64-bit, an
    // expansion ROM, the target's own other BAR, a BAR of a function with
    // decode off, and a BAR on another bus all count.
    let mut rom = device(SIBLING, [0; 6]);
    rom.rom = 0xfe42_0001;
    let wide = device(
        Function {
            bus: 2,
            device: 1,
            function: 0,
        },
        [0xfe40_0004 | 0x1_0000, 0, 0xfe41_8000, 0, 0, 0],
    );
    let elsewhere = device(ROOT_DEVICE, [0, 0, 0xfe44_0000, 0, 0, 0]);
    let mut own = target(0);
    own.bars[3] = 0xfe40_0000 | 0x8000;
    let world = World::new(&[standard_bridge(), own, rom, wide, elsewhere]);
    // 0xfe400000..0xfe408000 is free; the own BAR takes ..0xfe410000, the
    // wide one ..0xfe420000 (0xfe418000 inside it), the ROM ..0xfe440000,
    // the root-bus BAR ..0xfe480000.
    assert_eq!(world.base(0x8000), Ok(0xfe40_0000));
    assert_eq!(world.base(0x1_0000), Ok(0xfe48_0000));
    assert_eq!(world.base(0x10_0000), Ok(0xfe50_0000));
    // An I/O BAR and the upper half of a 64-bit BAR are not addresses.
    let io = device(SIBLING, [0xfe40_0001, 0x4, 0xfe40_0000, 0, 0, 0]);
    assert_eq!(with(&[io]).base(0x1_0000), Ok(0xfe40_0000));
    // A bridge below the same bus owns its windows; a CardBus bridge too.
    let nested = bridge(
        Function {
            bus: 2,
            device: 2,
            function: 0,
        },
        (2, 3, 3),
        Some((0xfe40_0000, 0xfe50_0000)),
        Some((0xfe50_0000, 0xfe58_0000 + 0x8_0000, false)),
    );
    assert_eq!(with(&[nested]).base(0x1_0000), Err(Refusal::WindowFull));
    let nested = bridge(
        nested.function,
        (2, 3, 3),
        Some((0xfe40_0000, 0xfe50_0000)),
        None,
    );
    assert_eq!(with(&[nested]).base(0x1_0000), Ok(0xfe50_0000));
    let mut cardbus = Facts {
        header: 2,
        ..device(SIBLING, [0; 6])
    };
    cardbus.bridge = [
        0x0005_0502,
        0xfe40_0000,
        0xfe4f_f000,
        0xfe58_0000,
        0xfe5f_f000,
    ];
    assert_eq!(with(&[cardbus]).base(0x1_0000), Ok(0xfe50_0000));
    assert_eq!(with(&[cardbus]).base(0x10_0000), Err(Refusal::WindowFull));
}

#[test]
fn a_nested_bridge_window_outside_its_parent_is_an_occupant_not_a_proof() {
    // The target sits behind the inner bridge, whose window is not inside
    // the outer bridge's: the outer bridge does not forward it.
    let inner = Function {
        bus: 2,
        device: 2,
        function: 0,
    };
    let deep = Function {
        bus: 3,
        device: 0,
        function: 0,
    };
    let plan_behind = |inner_window, outer_command: u16| {
        let mut outer = standard_bridge();
        outer.bridge[0] = 0x0003_0200;
        outer.command = outer_command;
        let world = World::new(&[
            outer,
            bridge(inner, (2, 3, 3), Some(inner_window), None),
            device(deep, [0; 6]),
        ]);
        world.run(|env| {
            plan(
                env,
                &Request {
                    function: deep,
                    index: 0,
                    size: 0x1000,
                    wide: false,
                    prefetchable: false,
                },
            )
            .map(|plan| (plan.base, plan.bridge))
        })
    };
    assert_eq!(
        plan_behind((0xfe50_0000, 0xfe60_0000), 7),
        Ok((0xfe50_0000, inner))
    );
    assert_eq!(
        plan_behind((0xfe50_0000, 0xfe70_0000), 7),
        Err(Refusal::BridgeChain)
    );
    assert_eq!(
        plan_behind((0xfe50_0000, 0xfe60_0000), 5),
        Err(Refusal::BridgeChain)
    );
}

#[test]
fn memory_map_rows_and_fixed_ranges_bound_the_gap_exactly() {
    let mut world = World::new(&[standard_bridge(), target(0)]);
    // Rows abutting the candidate on both sides do not block it.
    world.rows.push((0xfe3f_0000, 0xfe40_0000));
    world.rows.push((0xfe41_0000, 0xfe42_0000));
    assert_eq!(world.base(0x1_0000), Ok(0xfe40_0000));
    assert_eq!(world.base(0x2_0000), Ok(0xfe42_0000));
    // One byte into the gap does, whatever the row's type.
    world.rows.push((0xfe40_ffff, 0xfe41_0000));
    assert_eq!(world.base(0x1_0000), Ok(0xfe42_0000));
    world.rows.push((0xfe42_0000, 0xfe42_0001));
    assert_eq!(world.base(0x1_0000), Ok(0xfe43_0000));
    // A row covering the window leaves nothing.
    world.rows.push((0xf000_0000, 0xff00_0000));
    assert_eq!(world.base(0x1000), Err(Refusal::WindowFull));
    // Fixed ranges count the same way, and so does the mapping floor.
    let mut world = World::new(&[standard_bridge(), target(0)]);
    world.fixed.push((0xfe40_0000, 0xfe5f_f000));
    assert_eq!(world.base(0x1000), Ok(0xfe5f_f000));
    assert_eq!(world.base(0x2000), Err(Refusal::WindowFull));
    let low = bridge(BRIDGE, (0, 2, 2), Some((0x3ff0_0000, 0x4010_0000)), None);
    let world = World::new(&[low, target(0)]);
    assert_eq!(world.run(|env| env.floor), 0x4000_0000);
    let mut world = World::new(&[low, target(0)]);
    world.rows.clear();
    assert_eq!(world.base(0x1000), Ok(0x4000_0000));
    // A window that reaches into the fixed top of the 32-bit space.
    let high = bridge(BRIDGE, (0, 2, 2), Some((0xfeb0_0000, 0xfed0_0000)), None);
    let world = World::new(&[high, target(0)]);
    assert_eq!(world.base(0x10_0000), Ok(0xfeb0_0000));
    assert_eq!(world.base(0x20_0000), Err(Refusal::WindowFull));
}

#[test]
fn a_window_too_small_or_absent_is_refused_by_name() {
    let world = World::new(&[standard_bridge(), target(0)]);
    assert_eq!(world.base(0x20_0000), Ok(0xfe40_0000));
    assert_eq!(world.base(0x40_0000), Err(Refusal::WindowFull));
    // No parent bridge at all: the root bus has no proven window.
    assert_eq!(World::new(&[target(0)]).base(0x1000), Err(Refusal::RootBus));
    let root = World::new(&[standard_bridge(), device(ROOT_DEVICE, [0; 6])]);
    assert_eq!(
        root.run(|env| plan(
            env,
            &Request {
                function: ROOT_DEVICE,
                index: 0,
                size: 0x1000,
                wide: false,
                prefetchable: false
            }
        )),
        Err(Refusal::RootBus)
    );
    let closed = bridge(BRIDGE, (0, 2, 2), None, None);
    let world = World::new(&[closed, target(0)]);
    assert_eq!(world.base(0x1000), Err(Refusal::NoWindow));
    assert_eq!(
        world.plan(0x1000, true, true),
        Err(Refusal::NoPrefetchableWindow)
    );
    let mut quiet = standard_bridge();
    quiet.command = 5;
    assert_eq!(
        World::new(&[quiet, target(0)]).base(0x1000),
        Err(Refusal::BridgeDecodeOff)
    );
    let mut twin = standard_bridge();
    twin.function.device = 0x1d;
    assert_eq!(
        World::new(&[standard_bridge(), twin, target(0)]).base(0x1000),
        Err(Refusal::BridgeAmbiguous)
    );
    let mut cardbus = standard_bridge();
    cardbus.header = 2;
    assert_eq!(
        World::new(&[cardbus, target(0)]).base(0x1000),
        Err(Refusal::BridgeKind)
    );
    let overlapping = bridge(
        BRIDGE,
        (0, 2, 2),
        Some(MEMORY_WINDOW),
        Some((0xfe50_0000, 0xfe70_0000, false)),
    );
    assert_eq!(
        World::new(&[overlapping, target(0)]).base(0x1000),
        Err(Refusal::BridgeWindows)
    );
    // What the planner needs to know and does not.
    let mut world = World::new(&[standard_bridge(), target(0)]);
    world.memory = false;
    assert_eq!(world.base(0x1000), Err(Refusal::NoMemoryMap));
    let mut world = World::new(&[standard_bridge(), target(0)]);
    world.complete = false;
    assert_eq!(world.base(0x1000), Err(Refusal::Inventory));
    let unknown = Facts {
        header: 5,
        ..device(SIBLING, [0; 6])
    };
    assert_eq!(
        World::new(&[standard_bridge(), target(0), unknown]).base(0x1000),
        Err(Refusal::Inventory)
    );
    for bits in [0, 31, 53, 64] {
        let mut world = World::new(&[standard_bridge(), target(0)]);
        world.bits = bits;
        assert_eq!(world.base(0x1000), Err(Refusal::AddressWidth), "{bits}");
    }
    assert_eq!(
        World::new(&[standard_bridge()]).base(0x1000),
        Err(Refusal::Missing)
    );
}

#[test]
fn sixty_four_bit_and_prefetchable_rules() {
    let world = World::new(&[standard_bridge(), target(0xc)]);
    // A 64-bit prefetchable BAR goes to the 64-bit prefetchable window.
    let high = world.plan(0x100_0000, true, true).unwrap();
    assert_eq!(
        (high.base, high.rule),
        (0x38_0000_0000, Rule::BridgePrefetchable)
    );
    // A 32-bit prefetchable BAR cannot take an address above 4 GiB, and
    // there is no prefetchable space below it here.
    assert_eq!(world.plan(0x1000, false, true), Err(Refusal::WindowFull));
    // A non-prefetchable BAR never goes to the prefetchable window, even
    // when 64-bit and too large for the other one.
    assert_eq!(world.plan(0x40_0000, true, false), Err(Refusal::WindowFull));
    assert_eq!(
        world.plan(0x1000, true, false).map(|p| p.base),
        Ok(0xfe40_0000)
    );
    // The window lies beyond what this CPU can address.
    let mut narrow = World::new(&[standard_bridge(), target(0xc)]);
    narrow.bits = 36;
    assert_eq!(narrow.plan(0x1000, true, true), Err(Refusal::WindowFull));
    assert_eq!(
        narrow.plan(0x1000, true, false).map(|p| p.base),
        Ok(0xfe40_0000)
    );
    // A window straddling the CPU's limit is usable only below it.
    let straddle = bridge(
        BRIDGE,
        (0, 2, 2),
        None,
        Some((0xf_f000_0000, 0x10_1000_0000, true)),
    );
    let mut world = World::new(&[straddle, target(0xc)]);
    world.bits = 36;
    assert_eq!(
        world.plan(0x1000_0000, true, true).map(|p| p.base),
        Ok(0xf_f000_0000)
    );
    assert_eq!(
        world.plan(0x2000_0000, true, true),
        Err(Refusal::WindowFull)
    );
    // A 32-bit prefetchable window serves a 32-bit prefetchable BAR.
    let low = bridge(
        BRIDGE,
        (0, 2, 2),
        Some(MEMORY_WINDOW),
        Some((0xe000_0000, 0xe010_0000, false)),
    );
    let plan = World::new(&[low, target(0x8)])
        .plan(0x1000, false, true)
        .unwrap();
    assert_eq!((plan.base, plan.window.wide), (0xe000_0000, false));
}

#[test]
fn sizes_are_sane_or_refused() {
    assert_eq!(size_from_mask(0xffff_0000, 0, false), Ok(0x1_0000));
    assert_eq!(size_from_mask(0xffff_fff0, 0, false), Ok(16));
    assert_eq!(size_from_mask(0xffff_000c, u32::MAX, true), Ok(0x1_0000));
    assert_eq!(size_from_mask(0xc000_0008, 0, false), Ok(MAX_SIZE));
    // Nothing writable: the BAR is not implemented.
    assert_eq!(size_from_mask(0, 0, false), Err(Refusal::Unimplemented));
    assert_eq!(
        size_from_mask(0xc, 0x1234, false),
        Err(Refusal::Unimplemented)
    );
    assert_eq!(size_from_mask(0x4, 0, true), Err(Refusal::Unimplemented));
    // Larger than this places: 2 GiB, 4 GiB, 64 GiB.
    assert_eq!(
        size_from_mask(0x8000_0000, 0, false),
        Err(Refusal::SizeLimit)
    );
    assert_eq!(size_from_mask(0x4, u32::MAX, true), Err(Refusal::SizeLimit));
    assert_eq!(
        size_from_mask(0x4, 0xffff_fff0, true),
        Err(Refusal::SizeLimit)
    );
    // Holes in the mask: not a power of two.
    assert_eq!(size_from_mask(0xfff0_f000, 0, false), Err(Refusal::Size));
    assert_eq!(size_from_mask(0x0000_f000, 0, false), Err(Refusal::Size));
    assert_eq!(
        size_from_mask(0xffff_0004, 0x7fff_ffff, true),
        Err(Refusal::Size)
    );
    assert_eq!(
        size_from_mask(0x0000_0004, 0x0000_0001, true),
        Err(Refusal::Size)
    );
    let world = World::new(&[standard_bridge(), target(0)]);
    for size in [0, 1, 8, 3 << 12, 0x1_8000] {
        assert_eq!(world.base(size), Err(Refusal::Size), "{size:#x}");
    }
    for size in [MAX_SIZE << 1, 1 << 40, 1 << 63] {
        assert_eq!(world.base(size), Err(Refusal::SizeLimit), "{size:#x}");
    }
    assert_eq!(world.base(16), Ok(0xfe40_0000));
}

/// The target function's configuration space, with hostile behaviours.
struct Fake {
    regs: [u32; 64],
    /// Writable address bits of each BAR dword.
    masks: [u32; 6],
    log: Vec<(u8, u32)>,
    /// Once this many writes have been made, the function is gone.
    vanish_after: Option<usize>,
    /// Command bits a write cannot clear, and bits it cannot set.
    command_stuck: u16,
    command_dead: u16,
    /// Address bits of BAR0 that hold only the all-ones probe.
    bar_weak: u32,
    /// Bits BAR0 sets on every write.
    bar_sets: u32,
    /// BAR writes made while memory decode or bus mastering was on.
    hot_writes: usize,
    /// BAR writes made while memory decode was on.
    decoding_writes: usize,
    /// BAR0 takes the all-ones probe but ignores every other write.
    bar_ignores_restore: bool,
    leaf: Option<Facts>,
    window_log: Vec<u32>,
    ignore_window: bool,
    changed: bool,
}

impl Fake {
    fn new(command: u16, bars: [u32; 6], masks: [u32; 6]) -> Self {
        let mut regs = [0; 64];
        regs[0] = 0x5678_1af4;
        regs[1] = u32::from(command) | 0x0010_0000;
        regs[2] = 0x0200_0000;
        regs[4..10].copy_from_slice(&bars);
        Self {
            regs,
            masks,
            log: Vec::new(),
            vanish_after: None,
            command_stuck: 0,
            command_dead: 0,
            bar_weak: 0,
            bar_sets: 0,
            hot_writes: 0,
            decoding_writes: 0,
            bar_ignores_restore: false,
            leaf: None,
            window_log: Vec::new(),
            ignore_window: false,
            changed: false,
        }
    }

    fn narrow(command: u16) -> Self {
        Self::new(command, [0; 6], [KIB64, 0, 0, 0, 0, 0])
    }

    fn gone(&self) -> bool {
        self.vanish_after
            .is_some_and(|after| self.log.len() >= after)
    }

    fn facts(&self) -> Facts {
        Facts::read(TARGET, |offset| self.regs[usize::from(offset / 4)])
    }

    fn world(&self) -> World {
        World::new(&[standard_bridge(), self.facts()])
    }

    fn assign(&mut self, index: u8) -> Result<Assignment, Failure> {
        let world = self.world();
        world.run(|env| assign(self, env, TARGET, index))
    }
}

impl Config for Fake {
    fn leaf(&mut self, bridge: Function, endpoint: Function) -> Option<Facts> {
        assert_eq!(endpoint, TARGET);
        self.leaf.filter(|leaf| leaf.function == bridge)
    }
    fn unchanged(&mut self, _env: &Environment, staged: Facts) -> bool {
        self.facts() == staged && !self.changed
    }
    fn write_window(&mut self, bridge: Function, raw: u32) {
        assert_eq!(self.read(COMMAND) & 6, 0);
        assert_eq!(self.leaf.unwrap().function, bridge);
        self.window_log.push(raw);
        if !self.ignore_window {
            self.leaf.as_mut().unwrap().bridge[1] = raw;
        }
    }
    fn read(&mut self, offset: u8) -> u32 {
        if self.gone() {
            u32::MAX
        } else {
            self.regs[usize::from(offset / 4)]
        }
    }

    fn write(&mut self, offset: u8, value: u32) {
        let gone = self.gone();
        self.log.push((offset, value));
        if gone {
            return;
        }
        let slot = usize::from(offset / 4);
        match offset {
            0x04 => {
                let command = (value as u16 | self.command_stuck) & !self.command_dead;
                self.regs[1] = (self.regs[1] & 0xffff_0000) | u32::from(command);
            }
            0x10..=0x24 => {
                if self.regs[1] & 6 != 0 {
                    self.hot_writes += 1;
                }
                if self.regs[1] & 2 != 0 {
                    self.decoding_writes += 1;
                }
                let index = slot - 4;
                if index == 0 && self.bar_ignores_restore && value != u32::MAX {
                    return;
                }
                let mut mask = self.masks[index];
                if index == 0 && value != u32::MAX {
                    mask &= !self.bar_weak;
                }
                let sets = if index == 0 { self.bar_sets } else { 0 };
                self.regs[slot] =
                    (value & mask) | (self.regs[slot] & !self.masks[index] & 0xf) | sets;
            }
            _ => panic!("write to {offset:#x}"),
        }
    }
}

#[test]
fn a_successful_assignment_is_these_writes_and_changes_only_the_bar() {
    for command in [0x0000, 0x0002, 0x0403] {
        let mut fake = Fake::narrow(command);
        let before = fake.regs;
        let assignment = fake.assign(0).unwrap();
        assert_eq!(
            fake.log,
            [
                (0x04, u32::from(command & !6)),
                (0x10, u32::MAX),
                (0x10, 0xfe40_0000),
                (0x04, u32::from(command)),
            ],
            "{command:#x}"
        );
        assert_eq!(fake.hot_writes, 0);
        assert_eq!(assignment.plan.base, 0xfe40_0000);
        assert_eq!(assignment.plan.size, 0x1_0000);
        assert_eq!((assignment.original, assignment.command), ((0, 0), command));
        let mut expected = before;
        expected[4] = 0xfe40_0000;
        assert_eq!(fake.regs, expected);
    }
    // 64-bit prefetchable BAR2 of 16 MiB, firmware value zero.
    let mut fake = Fake::new(
        0x0002,
        [0, 0, 0xc, 0, 0, 0],
        [0, 0, 0xff00_0000, u32::MAX, 0, 0],
    );
    let assignment = fake.assign(2).unwrap();
    assert_eq!(
        fake.log,
        [
            (0x04, 0),
            (0x18, u32::MAX),
            (0x1c, u32::MAX),
            (0x18, 0),
            (0x1c, 0x38),
            (0x04, 2),
        ]
    );
    assert_eq!(fake.hot_writes, 0);
    assert_eq!((fake.regs[6], fake.regs[7]), (0xc, 0x38));
    assert_eq!(assignment.plan.base, 0x38_0000_0000);
    assert_eq!(assignment.plan.rule, Rule::BridgePrefetchable);
    assert!(assignment.wide);
    // A BAR that held an address outside the bridge's windows is replaced,
    // and the old value is what a release would put back.
    let mut fake = Fake::new(0, [0xe000_0000, 0, 0, 0, 0, 0], [KIB64, 0, 0, 0, 0, 0]);
    let assignment = fake.assign(0).unwrap();
    assert_eq!(fake.regs[4], 0xfe40_0000);
    assert_eq!(assignment.original, (0xe000_0000, 0));
}

#[test]
fn an_assigned_or_unsafe_function_is_refused_with_nothing_written() {
    let untouched = |mut fake: Fake, index, reason| {
        let before = fake.regs;
        assert_eq!(
            fake.assign(index),
            Err(Failure {
                reason,
                restored: true
            })
        );
        assert_eq!(fake.log, []);
        assert_eq!(fake.regs, before);
    };
    // Assigned by firmware inside either bridge window: never moved.
    for (low, high) in [(0xfe41_0000, 0), (0xfe5f_0000, 0), (0x4, 0x38)] {
        let fake = Fake::new(
            0,
            [low, high, 0, 0, 0, 0],
            [KIB64, if high == 0 { 0 } else { u32::MAX }, 0, 0, 0, 0],
        );
        untouched(fake, 0, Refusal::Assigned);
    }
    // Bus mastering on: the device may be in use.
    untouched(Fake::narrow(0x0004), 0, Refusal::BusMaster);
    untouched(Fake::narrow(0x0006), 0, Refusal::BusMaster);
    // An I/O BAR, the upper half of a 64-bit BAR, no such BAR.
    untouched(
        Fake::new(
            0,
            [0x1, 0x4, 0, 0, 0, 0],
            [0xffff_ff00, KIB64, u32::MAX, 0, 0, 0],
        ),
        0,
        Refusal::NotMemory,
    );
    untouched(
        Fake::new(
            0,
            [0x1, 0x4, 0, 0, 0, 0],
            [0xffff_ff00, KIB64, u32::MAX, 0, 0, 0],
        ),
        2,
        Refusal::Index,
    );
    untouched(Fake::narrow(0), 6, Refusal::Index);
}

#[test]
fn a_function_with_no_window_is_refused_before_it_is_sized() {
    let refused = |world: &dyn Fn(&Fake) -> World, reason| {
        let mut fake = Fake::narrow(2);
        let before = fake.regs;
        let world = world(&fake);
        let result = world.run(|env| assign(&mut fake, env, TARGET, 0));
        assert_eq!(
            result,
            Err(Failure {
                reason,
                restored: true
            })
        );
        assert_eq!((fake.log.len(), fake.regs), (0, before), "{reason:?}");
    };
    // The root bus: no parent bridge.
    refused(&|fake| World::new(&[fake.facts()]), Refusal::RootBus);
    // A window with not even 16 bytes free.
    refused(
        &|fake| {
            let mut world = fake.world();
            world.rows.push((0xfe00_0000, 0xff00_0000));
            world
        },
        Refusal::WindowFull,
    );
    refused(
        &|fake| {
            let mut world = fake.world();
            world.memory = false;
            world
        },
        Refusal::NoMemoryMap,
    );
    refused(
        &|fake| World::new(&[bridge(BRIDGE, (0, 2, 2), None, None), fake.facts()]),
        Refusal::NoWindow,
    );
}

#[test]
fn a_function_that_differs_from_the_inventory_is_refused_unwritten() {
    for (slot, value) in [(0, 0x5678_1af5), (0, u32::MAX), (4, 0xc), (5, 0x38)] {
        let mut fake = Fake::new(0, [0x4, 0, 0, 0, 0, 0], [KIB64, u32::MAX, 0, 0, 0, 0]);
        let world = fake.world();
        fake.regs[slot] = value;
        let result = world.run(|env| assign(&mut fake, env, TARGET, 0));
        assert_eq!(
            result,
            Err(Failure {
                reason: Refusal::Changed,
                restored: true
            }),
            "{slot}"
        );
        assert_eq!(fake.log, []);
    }
}

/// The writes of a failed attempt on the 32-bit fake after sizing: decode
/// off, probe, the original value back, the original command back.
fn undone(command: u16, programmed: Option<u32>) -> Vec<(u8, u32)> {
    let mut log = [(0x04, u32::from(command & !6)), (0x10, u32::MAX)].to_vec();
    log.extend(programmed.map(|base| (0x10, base)));
    log.extend([(0x10, 0), (0x04, u32::from(command))]);
    log
}

/// The same when the BAR does not read back as found: the command is not
/// written back, so decode stays off.
fn undone_left_off(programmed: Option<u32>) -> Vec<(u8, u32)> {
    let mut log = undone(0, programmed);
    log.pop();
    log
}

/// The same once the command register was written back: decode goes off
/// again before the BAR is restored.
fn undone_live(command: u16) -> Vec<(u8, u32)> {
    let off = (0x04, u32::from(command & !6));
    let on = (0x04, u32::from(command));
    [
        off,
        (0x10, u32::MAX),
        (0x10, 0xfe40_0000),
        on,
        off,
        (0x10, 0),
        on,
    ]
    .to_vec()
}

#[test]
fn every_failure_after_the_first_write_restores_the_function() {
    let failed = |mut fake: Fake, world: Option<World>, reason, log: Vec<(u8, u32)>| {
        let before = fake.regs;
        let world = world.unwrap_or_else(|| fake.world());
        let result = world.run(|env| assign(&mut fake, env, TARGET, 0));
        assert_eq!(
            result,
            Err(Failure {
                reason,
                restored: true
            })
        );
        assert_eq!(fake.log, log, "{reason:?}");
        assert_eq!(fake.regs, before, "{reason:?}");
        assert_eq!(fake.hot_writes, 0, "{reason:?}");
    };
    // The BAR is not implemented, or sizes to nonsense.
    let mut fake = Fake::narrow(2);
    fake.masks[0] = 0;
    failed(fake, None, Refusal::Unimplemented, undone(2, None));
    let mut fake = Fake::narrow(2);
    fake.masks[0] = 0xfff0_f000;
    failed(fake, None, Refusal::Size, undone(2, None));
    let mut fake = Fake::narrow(0x0403);
    fake.masks[0] = 0x8000_0000;
    failed(fake, None, Refusal::SizeLimit, undone(0x0403, None));
    // Read-only type bits that change under the probe.
    let mut fake = Fake::narrow(0);
    fake.bar_sets = 0x4;
    fake.regs[4] = 0;
    let before = fake.regs;
    let result = fake.assign(0);
    assert_eq!(result.unwrap_err().reason, Refusal::Readback);
    // The BAR does not read back, so the command is not written back.
    assert_eq!(fake.log, undone_left_off(None));
    assert_eq!(fake.regs[1], before[1]);
    // Room for something, but not for the size the BAR turns out to have.
    let fake = Fake::narrow(2);
    let mut world = fake.world();
    world.rows.push((0xfe40_1000, 0xff00_0000));
    failed(fake, Some(world), Refusal::WindowFull, undone(2, None));
    // The BAR does not hold the address it was given.
    let mut fake = Fake::narrow(2);
    fake.bar_weak = 0x0040_0000;
    failed(fake, None, Refusal::Readback, undone(2, Some(0xfe40_0000)));
    // 64-bit: both halves are probed and both restored.
    let mut fake = Fake::new(2, [0xc, 0, 0, 0, 0, 0], [0xfff0_f000, u32::MAX, 0, 0, 0, 0]);
    let before = fake.regs;
    assert_eq!(fake.assign(0).unwrap_err().reason, Refusal::Size);
    assert_eq!(
        fake.log,
        [
            (0x04, 0),
            (0x10, u32::MAX),
            (0x14, u32::MAX),
            (0x10, 0xc),
            (0x14, 0),
            (0x04, 2)
        ]
    );
    assert_eq!(fake.regs, before);
}

#[test]
fn decode_that_will_not_turn_off_leaves_the_bar_unwritten() {
    let mut fake = Fake::narrow(2);
    fake.command_stuck = 2;
    let before = fake.regs;
    assert_eq!(
        fake.assign(0),
        Err(Failure {
            reason: Refusal::DecodeStuck,
            restored: true
        })
    );
    assert_eq!(fake.log, [(0x04, 0), (0x04, 2)]);
    assert_eq!((fake.regs, fake.hot_writes), (before, 0));
}

#[test]
fn a_restore_that_does_not_read_back_is_reported() {
    // Memory decode cannot be turned back on: the command differs.
    let mut fake = Fake::narrow(2);
    fake.command_dead = 2;
    assert_eq!(
        fake.assign(0),
        Err(Failure {
            reason: Refusal::Command,
            restored: false
        })
    );
    assert_eq!(fake.log, undone_live(2));
    assert_eq!(fake.regs[4], 0);
    // A BAR that keeps a bit set whatever is written.
    let mut fake = Fake::narrow(0);
    fake.bar_sets = 0x0001_0000;
    fake.regs[4] = 0;
    let world = fake.world();
    let result = world.run(|env| assign(&mut fake, env, TARGET, 0));
    assert_eq!(
        result,
        Err(Failure {
            reason: Refusal::Readback,
            restored: false
        })
    );
    assert_eq!(fake.log, undone_left_off(Some(0xfe40_0000)));
}

#[test]
fn a_function_that_disappears_is_refused_after_the_restore_writes() {
    let expected = [
        (1, Refusal::DecodeStuck, [(0x04, 0), (0x04, 0)].to_vec()),
        // Gone: the BAR reads all ones, so the command is not written back.
        (2, Refusal::Vanished, undone_left_off(None)),
        (3, Refusal::Readback, undone_left_off(Some(0xfe40_0000))),
        // Gone after decode was turned back on: the read that should show
        // decode off again shows all ones, so the BAR is not written.
        (4, Refusal::Command, undone_live(0)[..5].to_vec()),
    ];
    for (after, reason, log) in expected {
        let mut fake = Fake::narrow(0);
        fake.vanish_after = Some(after);
        assert_eq!(
            fake.assign(0),
            Err(Failure {
                reason,
                restored: false
            }),
            "{after}"
        );
        assert_eq!(fake.log, log, "{after}");
        assert_eq!(fake.hot_writes, 0);
    }
    // Gone before the first read: it no longer matches the inventory.
    let mut fake = Fake::narrow(0);
    let world = fake.world();
    fake.vanish_after = Some(0);
    let result = world.run(|env| assign(&mut fake, env, TARGET, 0));
    assert_eq!(result.unwrap_err().reason, Refusal::Changed);
    assert_eq!(fake.log, []);
}

#[test]
fn release_puts_back_exactly_what_was_found() {
    for command in [0x0000, 0x0002] {
        let mut fake = Fake::narrow(command);
        let before = fake.regs;
        let assignment = fake.assign(0).unwrap();
        // The driver turned decode and bus mastering on before refusing.
        fake.regs[1] |= 6;
        fake.log.clear();
        assert_eq!(release(&mut fake, &assignment), Ok(()));
        assert_eq!(
            fake.log,
            [
                (0x04, u32::from(command & !6)),
                (0x10, 0),
                (0x04, u32::from(command))
            ]
        );
        assert_eq!((fake.regs, fake.hot_writes), (before, 0));
    }
    let mut fake = Fake::new(
        0,
        [0, 0, 0xc, 0x39, 0, 0],
        [0, 0, 0xff00_0000, u32::MAX, 0, 0],
    );
    let before = fake.regs;
    let assignment = fake.assign(2).unwrap();
    assert_eq!((fake.regs[6], fake.regs[7]), (0xc, 0x38));
    fake.log.clear();
    assert_eq!(release(&mut fake, &assignment), Ok(()));
    assert_eq!(fake.log, [(0x04, 0), (0x18, 0xc), (0x1c, 0x39), (0x04, 0)]);
    assert_eq!(fake.regs, before);
    // A release that does not read back says so.
    let mut fake = Fake::narrow(2);
    let assignment = fake.assign(0).unwrap();
    fake.command_dead = 2;
    assert_eq!(release(&mut fake, &assignment), Err(Refusal::Readback));
}

#[test]
fn a_release_whose_decode_will_not_turn_off_writes_no_bar() {
    // Codex review 2026-12-03: a function that ignores the command write
    // must keep its BAR; restoring it while decoding would move a live
    // decoder. Also the case where the command as found had decode on, so
    // the final read-back alone would have reported success.
    for (command, stuck) in [(0x0000, 2), (0x0002, 2), (0x0000, 4), (0x0002, 6)] {
        let mut fake = Fake::narrow(command);
        let assignment = fake.assign(0).unwrap();
        // The driver turned decode (and perhaps bus mastering) on, and the
        // function no longer lets them be cleared.
        fake.regs[1] |= u32::from(stuck) | 2;
        fake.command_stuck = stuck;
        let live = fake.regs;
        fake.log.clear();
        assert_eq!(
            release(&mut fake, &assignment),
            Err(Refusal::DecodeStuck),
            "{command:#x} {stuck:#x}"
        );
        assert_eq!(fake.log, [(0x04, u32::from(command & !6))], "{command:#x}");
        assert_eq!(fake.regs[4], 0xfe40_0000);
        assert_eq!(fake.regs[4..10], live[4..10]);
        assert_eq!((fake.hot_writes, fake.decoding_writes), (0, 0));
    }
}

/// A firmware-assigned BAR0 of 64 KiB inside the bridge window.
fn firmware_bar(command: u16) -> Fake {
    Fake::new(
        command,
        [0xfe41_0000, 0, 0, 0, 0, 0],
        [KIB64, 0, 0, 0, 0, 0],
    )
}

#[test]
fn sizing_in_place_writes_the_pattern_only_with_decode_verified_off() {
    // Bus mastering is left as found (an xHCI firmware still drives);
    // decode is off, by read, for every BAR write.
    for command in [0x0000, 0x0002, 0x0006, 0x0406] {
        let mut fake = firmware_bar(command);
        let before = fake.regs;
        assert_eq!(size_in_place(&mut fake, 0), Ok(0x1_0000), "{command:#x}");
        assert_eq!(
            fake.log,
            [
                (0x04, u32::from(command & !2)),
                (0x10, u32::MAX),
                (0x10, 0xfe41_0000),
                (0x04, u32::from(command)),
            ]
        );
        assert_eq!((fake.regs, fake.decoding_writes), (before, 0));
    }
    // 64-bit: both halves probed and put back.
    let mut fake = Fake::new(
        0x0006,
        [0x3800_000c, 0x38, 0, 0, 0, 0],
        [0xff00_0000, u32::MAX, 0, 0, 0, 0],
    );
    let before = fake.regs;
    assert_eq!(size_in_place(&mut fake, 0), Ok(0x100_0000));
    assert_eq!(
        fake.log,
        [
            (0x04, 4),
            (0x10, u32::MAX),
            (0x10, 0x3800_000c),
            (0x14, u32::MAX),
            (0x14, 0x38),
            (0x04, 6),
        ]
    );
    assert_eq!((fake.regs, fake.decoding_writes), (before, 0));
}

#[test]
fn sizing_in_place_refuses_when_decode_will_not_turn_off() {
    for command in [0x0002, 0x0006] {
        let mut fake = firmware_bar(command);
        fake.command_stuck = 2;
        let before = fake.regs;
        assert_eq!(
            size_in_place(&mut fake, 0),
            Err(Failure {
                reason: Refusal::DecodeStuck,
                restored: true
            })
        );
        assert_eq!(
            fake.log,
            [(0x04, u32::from(command & !2)), (0x04, u32::from(command))]
        );
        assert_eq!((fake.regs, fake.decoding_writes), (before, 0));
    }
    // Gone before the command read: nothing is written.
    let mut fake = firmware_bar(2);
    fake.vanish_after = Some(0);
    assert_eq!(
        size_in_place(&mut fake, 0).unwrap_err().reason,
        Refusal::Vanished
    );
    assert_eq!(fake.log, []);
}

#[test]
fn sizing_in_place_reports_what_does_not_read_back() {
    // Decode cannot be turned back on.
    let mut fake = firmware_bar(2);
    fake.command_dead = 2;
    assert_eq!(
        size_in_place(&mut fake, 0),
        Err(Failure {
            reason: Refusal::Readback,
            restored: false
        })
    );
    assert_eq!(fake.decoding_writes, 0);
    // An I/O BAR, the upper half of a 64-bit BAR, no such BAR: untouched.
    for (bars, index, reason) in [
        ([0x1, 0, 0, 0, 0, 0], 0, Refusal::NotMemory),
        ([0, 0, 0, 0, 0, 0x4], 5, Refusal::Index),
        ([0, 0, 0, 0, 0, 0], 6, Refusal::Index),
    ] {
        let mut fake = Fake::new(2, bars, [0; 6]);
        assert_eq!(
            size_in_place(&mut fake, index),
            Err(Failure {
                reason,
                restored: true
            })
        );
        assert_eq!(fake.log, []);
    }
}

#[test]
fn an_assigned_bar_is_not_sized_again() {
    let mut fake = Fake::narrow(0);
    let assignment = fake.assign(0).unwrap();
    fake.log.clear();
    assert_eq!(sized(&mut fake, 0, Some(&assignment)), Ok(0x1_0000));
    assert_eq!(fake.log, []);
    // Another BAR of the same function, or no assignment: sized in place.
    let mut fake = firmware_bar(0);
    assert_eq!(sized(&mut fake, 0, None), Ok(0x1_0000));
    assert_eq!(fake.log.len(), 4);
}

/// The text of `name`'s body in `source` (from its opening brace).
fn body<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(name).unwrap_or_else(|| panic!("{name}"));
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (at, byte) in source[open..].bytes().enumerate() {
        depth += i32::from(byte == b'{') - i32::from(byte == b'}');
        if depth == 0 {
            return &source[open..=open + at];
        }
    }
    panic!("{name} unclosed");
}

#[test]
fn the_xhci_probe_sizes_bar0_once_through_the_verified_paths() {
    // Codex review 2026-12-03: the probe sized BAR0 a second time, through
    // a helper that did not verify decode was off, before the BIOS handoff.
    let xhci = include_str!("../xhci.rs");
    let probe = &xhci[xhci
        .find("pci::memory_bar_or_assign(function, 0, \"xhci\")")
        .expect("xhci assigns BAR0")
        ..xhci.find("quiesce::handoff(").expect("handoff")];
    assert!(
        !xhci.contains("memory_bar_size("),
        "xhci sizes outside the assignment"
    );
    assert_eq!(
        probe
            .matches("pci::memory_bar_sized(function, 0, assigned.as_ref())")
            .count(),
        1
    );
    // The kernel's sizing helpers go through the verified sequencer and
    // write no pattern of their own.
    let pci = include_str!("../pci.rs");
    let size = body(pci, "pub fn memory_bar_size(");
    let sized = body(pci, "pub fn memory_bar_sized(");
    assert!(size.contains("memory_bar_sized(function, index, None)"));
    assert!(sized.contains("resources::sized(&mut Port(function), index,"));
    for helper in [size, sized] {
        assert!(!helper.contains("write32") && !helper.contains("u32::MAX"));
    }
}

#[test]
fn the_survey_prospect_writes_nothing_and_names_the_rule() {
    let world = World::new(&[
        standard_bridge(),
        device(TARGET, [0, 0xc, 0, 0xfe41_0000, 0x8, 0]),
        device(ROOT_DEVICE, [0; 6]),
    ]);
    let at = |function, index| world.run(|env| prospect(env, function, index));
    // The whole 2 MiB window is not free (a 64 KiB BAR sits at +64 KiB),
    // so the largest size that fits is 1 MiB, in its upper half.
    let plan = at(TARGET, 0).unwrap();
    assert_eq!(
        (plan.base, plan.size, plan.rule, plan.bridge),
        (0xfe50_0000, 0x10_0000, Rule::BridgeMemory, BRIDGE)
    );
    let plan = at(TARGET, 1).unwrap();
    assert_eq!(
        (plan.base, plan.size, plan.rule),
        (0x38_0000_0000, 0x1000_0000, Rule::BridgePrefetchable)
    );
    assert_eq!(at(TARGET, 3), Err(Refusal::Assigned));
    // 32-bit prefetchable, and the only prefetchable window is above 4 GiB.
    assert_eq!(at(TARGET, 4), Err(Refusal::WindowFull));
    assert_eq!(at(ROOT_DEVICE, 0), Err(Refusal::RootBus));
}

#[test]
fn the_survey_knows_which_bar_each_driver_needs() {
    assert_eq!(driver_bar(0x100e_8086, 0x0200_0003), Some(("e1000", 0)));
    assert_eq!(driver_bar(0x8125_10ec, 0x0200_0005), Some(("rtl8125", 2)));
    assert_eq!(driver_bar(0x0010_1b36, 0x0108_0202), Some(("nvme", 0)));
    assert_eq!(driver_bar(0x2922_8086, 0x0106_0102), Some(("ahci", 5)));
    assert_eq!(driver_bar(0x000d_1b36, 0x0c03_3001), Some(("xhci", 0)));
    assert_eq!(driver_bar(0x2918_8086, 0x0601_0002), None);
    assert_eq!(driver_bar(0x100f_8086, 0x0200_0000), None);
}

#[test]
fn every_refusal_has_its_own_name() {
    let all = [
        Refusal::Missing,
        Refusal::Inventory,
        Refusal::Header,
        Refusal::Index,
        Refusal::NotMemory,
        Refusal::Type,
        Refusal::Assigned,
        Refusal::Changed,
        Refusal::BusMaster,
        Refusal::DecodeStuck,
        Refusal::Vanished,
        Refusal::Readback,
        Refusal::Unimplemented,
        Refusal::Size,
        Refusal::SizeLimit,
        Refusal::RootBus,
        Refusal::BridgeAmbiguous,
        Refusal::BridgeKind,
        Refusal::BridgeDecodeOff,
        Refusal::BridgeWindows,
        Refusal::NoWindow,
        Refusal::NoPrefetchableWindow,
        Refusal::BridgeChain,
        Refusal::NoMemoryMap,
        Refusal::AddressWidth,
        Refusal::WindowFull,
        Refusal::Command,
        Refusal::NotClaimed,
    ];
    for (index, refusal) in all.iter().enumerate() {
        assert!(!refusal.name().contains(' '));
        for other in &all[index + 1..] {
            assert_ne!(refusal.name(), other.name());
        }
    }
    assert_ne!(Rule::BridgeMemory.name(), Rule::BridgePrefetchable.name());
}

#[test]
fn decode_stays_off_when_the_bar_does_not_restore() {
    // Codex review round 2 (2026-12-03): the saved command was written back
    // before the restored BAR was read, so a function that ignored the
    // restore decoded the sizing pattern with decode on again. Command as
    // found with decode on in each case.
    // Assignment failure after the probe (size not a power of two).
    let mut fake = Fake::narrow(0x0002);
    fake.masks[0] = 0xfff0_f000;
    fake.bar_ignores_restore = true;
    assert_eq!(
        fake.assign(0),
        Err(Failure {
            reason: Refusal::Size,
            restored: false
        })
    );
    assert_eq!(fake.log, [(0x04, 0), (0x10, u32::MAX), (0x10, 0)]);
    assert_eq!((fake.regs[4], fake.regs[1] & 6), (0xfff0_f000, 0));
    // Release of an assignment whose BAR then ignores the restore.
    let mut fake = Fake::narrow(0x0002);
    let assignment = fake.assign(0).unwrap();
    fake.regs[1] |= 6;
    fake.bar_ignores_restore = true;
    fake.log.clear();
    assert_eq!(release(&mut fake, &assignment), Err(Refusal::Readback));
    assert_eq!(fake.log, [(0x04, 0), (0x10, 0)]);
    assert_eq!((fake.regs[4], fake.regs[1] & 6), (0xfe40_0000, 0));
    // Sizing a firmware BAR in place: bus mastering stays as found, decode
    // stays off.
    for command in [0x0002, 0x0006] {
        let mut fake = firmware_bar(command);
        fake.bar_ignores_restore = true;
        assert_eq!(
            size_in_place(&mut fake, 0),
            Err(Failure {
                reason: Refusal::Readback,
                restored: false
            })
        );
        assert_eq!(
            fake.log,
            [
                (0x04, u32::from(command & !2)),
                (0x10, u32::MAX),
                (0x10, 0xfe41_0000)
            ]
        );
        assert_eq!(fake.regs[4], 0xffff_0000);
        assert_eq!(fake.regs[1] as u16, command & !2);
    }
}

fn closed_leaf(fake: &Fake) -> World {
    let mut upstream = standard_bridge();
    upstream.bridge[0] = 0x0002_0100;
    let leaf = bridge(Function { bus: 1, ..BRIDGE }, (1, 2, 2), None, None);
    World::new(&[upstream, leaf, fake.facts()])
}

#[test]
fn closed_leaf_reserves_a_whole_granule_in_an_existing_aperture() {
    let mut world = closed_leaf(&Fake::narrow(0));
    world
        .rows
        .push((MEMORY_WINDOW.0 + 4096, MEMORY_WINDOW.0 + 4097));
    let placed = world.plan(4096, false, false).unwrap();
    assert_eq!(placed.base, MEMORY_WINDOW.0 + ONE_MIB);
    assert_eq!(placed.window.end, MEMORY_WINDOW.1);
    assert_eq!(placed.window.start, placed.base);
    assert_eq!(placed.size, 4096);
    assert_eq!(placed.rule.name(), "open-leaf");
    assert_eq!(world.base(2 * ONE_MIB), Err(Refusal::WindowFull));
    world.fixed.push((MEMORY_WINDOW.1 - 1, MEMORY_WINDOW.1));
    assert_eq!(world.base(4096), Err(Refusal::WindowFull));
}

#[test]
fn closed_leaf_requires_exclusive_forwarding_and_quiet_decode() {
    let mut world = closed_leaf(&Fake::narrow(0));
    assert!(world.base(4096).is_ok());
    for (at, offset, value) in [(0, 0, 0x0001_0100), (1, 0, 0x0003_0201), (1, 1, 0xfff1)] {
        let before = world.functions[at].bridge[offset];
        world.functions[at].bridge[offset] = value;
        assert!(world.base(4096).is_err());
        world.functions[at].bridge[offset] = before;
    }
    for extra in [
        device(SIBLING, [0; 6]),
        bridge(ROOT_DEVICE, (0, 2, 2), None, None),
    ] {
        world.functions.push(extra);
        assert!(world.base(4096).is_err());
        world.functions.pop();
    }
    for cmd in [MEMORY, BUS_MASTER] {
        world.functions[2].command = cmd;
        assert!(world.base(4096).is_err());
    }
}

#[test]
fn closed_leaf_opens_after_bar_readback_and_unwinds_both() {
    for scenario in 0..6 {
        let mut fake = Fake::narrow(0);
        let before = fake.regs;
        let world = closed_leaf(&fake);
        fake.leaf = Some(world.functions[1]);
        fake.changed = scenario == 1;
        fake.ignore_window = scenario == 2;
        if scenario == 5 {
            fake.regs[1] |= u32::from(MEMORY);
            assert_eq!(
                world
                    .run(|env| assign(&mut fake, env, TARGET, 0))
                    .unwrap_err()
                    .reason,
                Refusal::Changed
            );
            assert!(fake.log.is_empty() && fake.window_log.is_empty());
            continue;
        }
        let result = world.run(|env| assign(&mut fake, env, TARGET, 0));
        let register = 0xfe40_fe40;
        match scenario {
            1 | 2 => {
                assert_eq!(
                    result.unwrap_err(),
                    Failure {
                        reason: if scenario == 1 {
                            Refusal::Changed
                        } else {
                            Refusal::Readback
                        },
                        restored: true
                    }
                );
                assert_eq!(fake.window_log.len(), usize::from(scenario == 2));
            }
            _ => {
                let assignment = result.unwrap();
                assert_eq!(fake.window_log, [register]);
                if scenario == 3 {
                    fake.leaf.as_mut().unwrap().id ^= 1;
                    assert!(release(&mut fake, &assignment).is_err());
                    assert_eq!(fake.window_log, [register]);
                } else if scenario == 4 {
                    fake.regs[0] ^= 1;
                    let writes = fake.log.len();
                    assert_eq!(release(&mut fake, &assignment), Err(Refusal::Changed));
                    assert_eq!(fake.log.len(), writes);
                    continue;
                } else {
                    release(&mut fake, &assignment).unwrap();
                    assert_eq!(fake.window_log, [register, 0xfff0]);
                }
            }
        }
        assert_eq!(fake.regs, before);
        assert_eq!(fake.hot_writes, 0);
    }
}
