//! Zero-dependency deterministic property tests for the ARM64 kernel port and
//! its shared I/O, ELF, FDT, and fault-classification boundaries.
extern crate std;

use super::arm64_fdt::{Board, Gic, MAX_BANKS, Psci, Uart as FdtUart, parse as parse_fdt};
use super::console_input::{CAPACITY as INPUT_CAPACITY, Input, Source};
use super::elf::{self, MAX_LOAD_SEGMENTS, PF_EXECUTE, PF_READ, PF_WRITE};
use super::kernel_log::Log;
use super::serial_tx::{CAPACITY as TX_CAPACITY, Tx, Uart as TxUart};
use std::collections::{HashMap, VecDeque};
use std::string::String;
use std::vec::Vec;

/// Deterministic SplitMix64 PRNG so every property test is reproducible
/// without external crates.
#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        (self.next_u64() as usize) % bound
    }

    fn bool(&mut self) -> bool {
        self.next_u64() & 1 != 0
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.next_u64() as u8);
        }
        out
    }
}

/// Minimal flattened device-tree builder for randomized valid/mutated DTBs.
#[derive(Default)]
struct PropFdt {
    structure: Vec<u8>,
    strings: Vec<u8>,
    names: HashMap<String, u32>,
}

impl PropFdt {
    fn be(&mut self, value: u32) {
        self.structure.extend_from_slice(&value.to_be_bytes());
    }

    fn pad(&mut self) {
        while !self.structure.len().is_multiple_of(4) {
            self.structure.push(0);
        }
    }

    fn begin(&mut self, name: &str) -> &mut Self {
        self.be(1);
        self.structure.extend_from_slice(name.as_bytes());
        self.structure.push(0);
        self.pad();
        self
    }

    fn end(&mut self) -> &mut Self {
        self.be(2);
        self
    }

    fn prop(&mut self, name: &str, data: &[u8]) -> &mut Self {
        let offset = match self.names.get(name) {
            Some(offset) => *offset,
            None => {
                let offset = self.strings.len() as u32;
                self.strings.extend_from_slice(name.as_bytes());
                self.strings.push(0);
                self.names.insert(String::from(name), offset);
                offset
            }
        };
        self.be(3);
        self.be(data.len() as u32);
        self.be(offset);
        self.structure.extend_from_slice(data);
        self.pad();
        self
    }

    fn str(&mut self, name: &str, values: &[&str]) -> &mut Self {
        let mut data = Vec::new();
        for value in values {
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        self.prop(name, &data)
    }

    fn u32s(&mut self, name: &str, values: &[u32]) -> &mut Self {
        let data: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
        self.prop(name, &data)
    }

    fn reg64(&mut self, pairs: &[(u64, u64)]) -> &mut Self {
        let mut data = Vec::with_capacity(pairs.len() * 16);
        for &(addr, size) in pairs {
            data.extend_from_slice(&addr.to_be_bytes());
            data.extend_from_slice(&size.to_be_bytes());
        }
        self.prop("reg", &data)
    }

    fn finish(mut self) -> Vec<u8> {
        self.be(9);
        let header = 40usize;
        let rsvmap = header;
        let structure = rsvmap + 16;
        let strings = structure + self.structure.len();
        let total = strings + self.strings.len();
        let mut out = Vec::with_capacity(total);
        for word in [
            0xd00d_feedu32,
            total as u32,
            structure as u32,
            strings as u32,
            rsvmap as u32,
            17,
            16,
            0,
            self.strings.len() as u32,
            self.structure.len() as u32,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&self.structure);
        out.extend_from_slice(&self.strings);
        out
    }
}

struct BoardSpec<'a> {
    gic: Gic,
    psci: Psci,
    cpu_count: usize,
    aff1: bool,
    banks: &'a [(u64, u64)],
    uart_base: u64,
    uart_kind: FdtUart,
}

fn build_valid_dtb(rng: &mut Rng, spec: &BoardSpec<'_>) -> Vec<u8> {
    let mut f = PropFdt::default();
    f.begin("")
        .u32s("#address-cells", &[2])
        .u32s("#size-cells", &[2])
        .str("compatible", &["absd,prop-board"]);
    f.begin("psci")
        .str("compatible", &["arm,psci-1.0", "arm,psci-0.2"])
        .str(
            "method",
            &[match spec.psci {
                Psci::Hvc => "hvc",
                Psci::Smc => "smc",
            }],
        )
        .end();
    for (idx, &(base, size)) in spec.banks.iter().enumerate() {
        f.begin(&std::format!("memory@{base:x}_{idx}"))
            .str("device_type", &["memory"])
            .reg64(&[(base, size)])
            .end();
    }
    let mut cpus: Vec<u32> = (0..spec.cpu_count)
        .map(|i| if spec.aff1 { (i as u32) << 8 } else { i as u32 })
        .collect();
    // Shuffle CPU node order to check sorting invariance.
    for i in (1..cpus.len()).rev() {
        let j = rng.range(i + 1);
        cpus.swap(i, j);
    }
    f.begin("cpus")
        .u32s("#address-cells", &[1])
        .u32s("#size-cells", &[0]);
    for id in cpus {
        f.begin(&std::format!("cpu@{id:x}"))
            .str("device_type", &["cpu"])
            .str("compatible", &["arm,cortex-a72"])
            .str("enable-method", &["psci"])
            .u32s("reg", &[id])
            .end();
    }
    f.end();

    let (gic_compat, gic_regs): (&str, [(u64, u64); 2]) = match spec.gic {
        Gic::V3 => (
            "arm,gic-v3",
            [(0x0800_0000, 0x1_0000), (0x080a_0000, 0xf6_0000)],
        ),
        Gic::V2 => (
            "arm,cortex-a15-gic",
            [(0x0800_0000, 0x1_0000), (0x0801_0000, 0x1_0000)],
        ),
    };
    f.begin("intc@8000000")
        .str("compatible", &[gic_compat])
        .prop("interrupt-controller", &[])
        .reg64(&gic_regs);
    if spec.gic == Gic::V3 {
        f.u32s("#redistributor-regions", &[1]);
    }
    f.end();

    // Add 0..=2 disabled decoy UARTs that must be ignored.
    let decoys = rng.range(3);
    for d in 0..decoys {
        let decoy_base = 0x0910_0000 + (d as u64) * 0x1000;
        f.begin(&std::format!("decoy-uart@{decoy_base:x}"))
            .str("compatible", &["arm,pl011"])
            .str("status", &["disabled"])
            .reg64(&[(decoy_base, 0x1000)])
            .end();
    }

    match spec.uart_kind {
        FdtUart::Pl011 => {
            f.begin(&std::format!("pl011@{:x}", spec.uart_base))
                .str("compatible", &["arm,pl011", "arm,primecell"])
                .reg64(&[(spec.uart_base, 0x1000)])
                .end();
        }
        FdtUart::DwApb => {
            f.begin(&std::format!("serial@{:x}", spec.uart_base))
                .str("compatible", &["rockchip,rk3568-uart", "snps,dw-apb-uart"])
                .str("status", &["okay"])
                .u32s("reg-shift", &[2])
                .u32s("reg-io-width", &[4])
                .reg64(&[(spec.uart_base, 0x100)])
                .end();
        }
    }

    // Add a harmless unrelated node with random properties.
    let junk_len = rng.range(24);
    let junk = rng.bytes(junk_len);
    f.begin("noise@1234")
        .str("compatible", &["vendor,unrelated-device"])
        .prop("opaque", &junk)
        .end();

    f.end();
    f.finish()
}

#[test]
fn fdt_random_and_mutated_blobs_never_panic() {
    let mut rng = Rng::new(0x5eed_f00d_0001);
    let early = (0x0900_0000, FdtUart::Pl011);

    // 1. Pure random blobs (and random blobs with a valid DTB magic prefix).
    for case in 0..400usize {
        let len = rng.range(512);
        let mut blob = rng.bytes(len);
        if case % 2 == 0 && blob.len() >= 40 {
            let total = blob.len() as u32;
            blob[0..4].copy_from_slice(&0xd00d_feedu32.to_be_bytes());
            blob[4..8].copy_from_slice(&total.to_be_bytes());
        }
        if let Ok(board) = parse_fdt(&blob, early) {
            assert!(board.bank_count >= 1 && board.bank_count <= MAX_BANKS);
            assert!(board.cpu_count >= 1 && board.cpu_count <= 4);
            assert!(board.gic.is_some());
            assert!(board.psci.is_some());
            assert_eq!(board.dtb_bytes, blob.len());
        }
    }

    // 2. Truncations and byte mutations of a valid virt-shaped DTB.
    let seed_dtb = build_valid_dtb(
        &mut rng,
        &BoardSpec {
            gic: Gic::V3,
            psci: Psci::Hvc,
            cpu_count: 2,
            aff1: false,
            banks: &[(0x4000_0000, 0x2000_0000)],
            uart_base: early.0,
            uart_kind: early.1,
        },
    );
    assert!(parse_fdt(&seed_dtb, early).is_ok());

    for case in 0..400usize {
        let mut mutated = seed_dtb.clone();
        match case % 4 {
            0 => {
                // Truncate at an arbitrary byte offset.
                let cut = rng.range(mutated.len());
                mutated.truncate(cut);
            }
            1 => {
                // Flip 1..=8 random bytes.
                let flips = 1 + rng.range(8);
                for _ in 0..flips {
                    let idx = rng.range(mutated.len());
                    mutated[idx] ^= 1u8 << rng.range(8);
                }
            }
            2 => {
                // Corrupt one header u32 word.
                let word_idx = rng.range(10) * 4;
                let value = (rng.next_u64() as u32).to_be_bytes();
                mutated[word_idx..word_idx + 4].copy_from_slice(&value);
            }
            _ => {
                // Overwrite a random 4-byte token inside the structure block.
                let off = 56 + rng.range(mutated.len().saturating_sub(60).max(1));
                if off + 4 <= mutated.len() {
                    let token = [0u32, 1, 2, 3, 4, 9, 0xffff_ffff][rng.range(7)];
                    mutated[off..off + 4].copy_from_slice(&token.to_be_bytes());
                }
            }
        }
        if let Ok(board) = parse_fdt(&mutated, early) {
            assert!(board.bank_count >= 1 && board.bank_count <= MAX_BANKS);
            assert!(board.cpu_count >= 1 && board.cpu_count <= 4);
            assert!(board.gic.is_some());
            assert!(board.psci.is_some());
        }
    }
}

#[test]
fn fdt_randomized_valid_boards_round_trip_facts() {
    let mut rng = Rng::new(0x5eed_f00d_0002);
    let allowed_cpus = [1usize, 2, 4];
    for case in 0..160usize {
        let gic = if rng.bool() { Gic::V3 } else { Gic::V2 };
        let psci = if rng.bool() { Psci::Hvc } else { Psci::Smc };
        let cpu_count = allowed_cpus[rng.range(allowed_cpus.len())];
        let aff1 = rng.bool();
        let uart_kind = if rng.bool() {
            FdtUart::Pl011
        } else {
            FdtUart::DwApb
        };
        let uart_base = match uart_kind {
            FdtUart::Pl011 => 0x0900_0000,
            FdtUart::DwApb => 0xfe66_0000,
        };
        let bank_count = 1 + rng.range(MAX_BANKS);
        let mut banks = Vec::with_capacity(bank_count);
        let mut cursor = 0x4000_0000u64;
        for _ in 0..bank_count {
            let size = (1 + rng.range(16)) as u64 * 0x0100_0000;
            banks.push((cursor, size));
            cursor += size + 0x0100_0000;
        }
        let blob = build_valid_dtb(
            &mut rng,
            &BoardSpec {
                gic,
                psci,
                cpu_count,
                aff1,
                banks: &banks,
                uart_base,
                uart_kind,
            },
        );
        let board = parse_fdt(&blob, (uart_base, uart_kind))
            .unwrap_or_else(|e| panic!("case {case}: valid DTB rejected: {e}"));
        assert_eq!(board.gic, Some(gic), "case {case}");
        assert_eq!(board.psci, Some(psci), "case {case}");
        assert_eq!(board.cpu_count, cpu_count, "case {case}");
        assert_eq!(
            board.cpu_shift,
            if aff1 && cpu_count > 1 { 8 } else { 0 },
            "case {case}"
        );
        for i in 0..cpu_count {
            let expected = if aff1 { (i as u64) << 8 } else { i as u64 };
            assert_eq!(board.cpus[i], expected, "case {case} cpu {i}");
        }
        assert_eq!(board.bank_count, bank_count, "case {case}");
        assert_eq!(&board.banks[..bank_count], banks.as_slice(), "case {case}");
        assert_eq!(board.uart, uart_base, "case {case}");
        assert_eq!(board.uart_kind, uart_kind, "case {case}");
        assert_eq!(board.dtb_bytes, blob.len(), "case {case}");
    }

    // Non-power-of-two CPU counts (3) must always be refused.
    let bad_cpus = build_valid_dtb(
        &mut rng,
        &BoardSpec {
            gic: Gic::V3,
            psci: Psci::Hvc,
            cpu_count: 3,
            aff1: false,
            banks: &[(0x4000_0000, 0x2000_0000)],
            uart_base: 0x0900_0000,
            uart_kind: FdtUart::Pl011,
        },
    );
    assert_eq!(
        parse_fdt(&bad_cpus, (0x0900_0000, FdtUart::Pl011)).unwrap_err(),
        "FDT CPU topology"
    );
}

#[test]
fn fdt_placement_matches_interval_containment_oracle() {
    let mut rng = Rng::new(0x5eed_f00d_0003);
    for case in 0..1000usize {
        let bank_count = rng.range(MAX_BANKS + 1);
        let mut banks = [(0u64, 0u64); MAX_BANKS];
        for bank in banks.iter_mut().take(bank_count) {
            if rng.range(10) == 0 {
                // Edge case near u64::MAX to test checked_add overflow safety.
                let base = u64::MAX - (rng.range(4096) as u64);
                let size = 1 + (rng.range(8192) as u64);
                *bank = (base, size);
            } else {
                let base = (rng.range(16) as u64) * 0x1000_0000;
                let size = (1 + rng.range(8) as u64) * 0x0100_0000;
                *bank = (base, size);
            }
        }
        let board = Board {
            cpus: [0; 4],
            cpu_count: 1,
            cpu_shift: 0,
            smp_request: 0,
            early_publication: false,
            reset: false,
            virtio: [0; 32],
            virtio_count: 0,
            banks,
            bank_count,
            uart: 0x0900_0000,
            uart_kind: FdtUart::Pl011,
            gicd: 0x0800_0000,
            gicc: 0x080a_0000,
            gic_region_bytes: 0xf6_0000,
            gic: Some(Gic::V3),
            psci: Some(Psci::Hvc),
            psci_02: true,
            dtb_bytes: 4096,
        };

        let pick_interval = |rng: &mut Rng| -> (u64, u64) {
            if bank_count > 0 && rng.bool() {
                let (base, size) = banks[rng.range(bank_count)];
                let start = base.saturating_add(rng.range(size.min(0x0200_0000) as usize) as u64);
                let len = 1 + rng.range(0x10_0000) as u64;
                (start, start.saturating_add(len))
            } else {
                let start = (rng.range(20) as u64) * 0x1000_0000;
                (start, start + 0x1000)
            }
        };
        let kernel = pick_interval(&mut rng);
        let dtb = pick_interval(&mut rng);

        let oracle_find = |interval: (u64, u64)| {
            banks[..bank_count].iter().copied().find(|&(base, size)| {
                let Some(top) = base.checked_add(size) else {
                    return false;
                };
                interval.0 >= base && interval.1 <= top
            })
        };
        let expected = match (oracle_find(kernel), oracle_find(dtb)) {
            (Some(kbank), Some(_)) => Ok(kbank),
            _ => Err(()),
        };
        let actual = board.placement(kernel, dtb);
        assert_eq!(actual.is_ok(), expected.is_ok(), "case {case}");
        if let (Ok(got), Ok(want)) = (actual, expected) {
            assert_eq!(got, want, "case {case}");
        }
    }
}

#[cfg(target_arch = "aarch64")]
const SEED_ELFS: [&[u8]; 3] = [
    include_bytes!(env!("ABSD_ARM_INIT_ELF")),
    include_bytes!(env!("ABSD_ARM_EXIT7_ELF")),
    include_bytes!(env!("ABSD_ARM_FAULT_ELF")),
];
#[cfg(target_arch = "x86_64")]
const SEED_ELFS: [&[u8]; 2] = [
    include_bytes!(env!("ABSD_USER_HELLO_B_ELF")),
    include_bytes!(env!("ABSD_USER_EXIT7_ELF")),
];

fn assert_valid_elf_invariants(
    bytes: &[u8],
    image: &elf::Image,
    strict_loader_checks: bool,
    context: &str,
) {
    assert!(
        image.segment_count >= 1 && image.segment_count <= MAX_LOAD_SEGMENTS,
        "{context}: bad segment_count {}",
        image.segment_count
    );
    let mut entry_executable = false;
    let mut page_ranges: Vec<(u64, u64)> = Vec::with_capacity(image.segment_count);
    for seg in &image.segments[..image.segment_count] {
        assert!(seg.memory_size > 0, "{context}: zero memsz");
        assert!(
            seg.file_size <= seg.memory_size,
            "{context}: filesz > memsz"
        );
        assert!(
            seg.offset
                .checked_add(seg.file_size)
                .is_some_and(|end| end <= bytes.len()),
            "{context}: segment file range past image end"
        );
        assert!(
            seg.alignment.is_power_of_two(),
            "{context}: non-power-of-two alignment {}",
            seg.alignment
        );
        assert_eq!(
            seg.virtual_address % seg.alignment,
            (seg.offset as u64) % seg.alignment,
            "{context}: misaligned vaddr/offset"
        );
        assert_eq!(
            seg.flags & !(PF_READ | PF_WRITE | PF_EXECUTE),
            0,
            "{context}: unknown segment flag bits {:#x}",
            seg.flags
        );
        let end = seg
            .virtual_address
            .checked_add(seg.memory_size as u64)
            .expect("non-overflowing segment vaddr");
        if seg.flags & PF_EXECUTE != 0 && image.entry >= seg.virtual_address && image.entry < end {
            entry_executable = true;
        }
        if strict_loader_checks {
            assert_ne!(
                seg.flags & (PF_WRITE | PF_EXECUTE),
                PF_WRITE | PF_EXECUTE,
                "{context}: W^X segment in seed binary"
            );
            let page_start = seg.virtual_address & !0xfff;
            let page_end = (end.checked_add(0xfff).expect("page end overflow")) & !0xfff;
            for &(other_start, other_end) in &page_ranges {
                assert!(
                    page_end <= other_start || other_end <= page_start,
                    "{context}: overlapping page ranges in seed binary"
                );
            }
            page_ranges.push((page_start, page_end));
        }
    }
    assert!(
        entry_executable,
        "{context}: entry {:#x} not inside an executable segment",
        image.entry
    );
}

#[test]
fn elf_random_and_mutated_images_never_panic_and_hold_invariants() {
    let mut rng = Rng::new(0x5eed_e1f0_0001);

    // Every seed ELF must parse cleanly and hold all parser + loader invariants.
    for (idx, seed) in SEED_ELFS.iter().enumerate() {
        let image = elf::parse(seed).unwrap_or_else(|e| panic!("seed {idx} failed: {e:?}"));
        assert_valid_elf_invariants(seed, &image, true, &std::format!("seed-{idx}"));
    }

    // Pure random blobs (half with ELF magic prefix).
    for case in 0..400usize {
        let len = rng.range(1024);
        let mut blob = rng.bytes(len);
        if case % 2 == 0 && blob.len() >= 16 {
            blob[0..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        }
        if let Ok(image) = elf::parse(&blob) {
            assert_valid_elf_invariants(&blob, &image, false, &std::format!("random-{case}"));
        }
    }

    // Mutations of real freestanding ELF binaries (truncations, header flips,
    // PHDR flag/address/size mutations).
    for case in 0..500usize {
        let seed = SEED_ELFS[case % SEED_ELFS.len()];
        let mut mutated = seed.to_vec();
        match case % 4 {
            0 => {
                let cut = rng.range(mutated.len());
                mutated.truncate(cut);
            }
            1 => {
                // Mutate bytes inside the ELF header or program headers (first 512 bytes).
                let limit = mutated.len().min(512);
                let flips = 1 + rng.range(4);
                for _ in 0..flips {
                    let idx = rng.range(limit);
                    mutated[idx] ^= 1u8 << rng.range(8);
                }
            }
            2 => {
                // Overwrite a random u64 inside the header/PHDR table with an edge value.
                let limit = mutated.len().min(512);
                if limit >= 8 {
                    let off = rng.range(limit - 7);
                    let edges = [
                        0u64,
                        1,
                        0xfff,
                        0x1000,
                        u32::MAX as u64,
                        u64::MAX - 0xfff,
                        u64::MAX,
                    ];
                    let val = edges[rng.range(edges.len())];
                    mutated[off..off + 8].copy_from_slice(&val.to_le_bytes());
                }
            }
            _ => {
                // Mutate arbitrary offset anywhere in the binary.
                let idx = rng.range(mutated.len());
                mutated[idx] = rng.next_u64() as u8;
            }
        }
        if let Ok(image) = elf::parse(&mutated) {
            assert_valid_elf_invariants(&mutated, &image, false, &std::format!("mutated-{case}"));
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn aarch64_stack_growth_and_fault_classification_model() {
    use super::arch::{Access, FaultClass, memory_fault, normalize_user_exception};
    use super::layout::{USER_STACK_BASE, USER_STACK_TOP};
    use super::memory::PAGE_SIZE;
    use super::process::{USER_STACK_RED_ZONE, stack_growth_page};

    assert_eq!(USER_STACK_RED_ZONE, 0);

    let mut rng = Rng::new(0x5eed_a640_0001);
    let stack_pages = ((USER_STACK_TOP - USER_STACK_BASE) / PAGE_SIZE) as usize;

    for case in 0..4000usize {
        let ec = rng.next_u64() & 0x3f;
        let fsc = rng.next_u64() & 0x3f;
        let wnr = u64::from(rng.bool());
        let il = u64::from(rng.bool());
        let esr = (ec << 26) | (il << 25) | (wnr << 6) | fsc;

        let fault = memory_fault(esr);
        let expected_class = match fsc {
            4..=7 => FaultClass::Translation,
            12..=15 => FaultClass::Permission,
            0x21 => FaultClass::Alignment,
            _ => FaultClass::Other,
        };
        let expected_access = if ec == 0x20 {
            Access::Execute
        } else if wnr != 0 {
            Access::Write
        } else {
            Access::Read
        };
        let expected_from_user = matches!(ec, 0x20 | 0x24);
        assert_eq!(fault.class, expected_class, "case {case} esr={esr:#x}");
        assert_eq!(fault.access, expected_access, "case {case} esr={esr:#x}");
        assert_eq!(
            fault.from_user, expected_from_user,
            "case {case} esr={esr:#x}"
        );

        let norm = normalize_user_exception(ec, esr, 0x1234_5678);
        assert_eq!(norm.address, 0x1234_5678, "case {case}");
        if matches!(ec, 0x20 | 0x24) {
            assert_eq!(norm.class, expected_class, "case {case}");
            assert_eq!(norm.access, Some(expected_access), "case {case}");
            assert!(norm.from_user, "case {case}");
        } else {
            assert_eq!(norm.access, None, "case {case}");
            assert!(norm.from_user, "case {case}");
        }

        // Test stack_growth_page across aligned/unaligned bottoms and SP offsets.
        let bottom_page_index = rng.range(stack_pages + 2);
        let mut mapped_bottom = USER_STACK_BASE + (bottom_page_index as u64) * PAGE_SIZE;
        if rng.range(16) == 0 {
            mapped_bottom = mapped_bottom.wrapping_add(1 + rng.range(4095) as u64);
        }
        let target_page = mapped_bottom.saturating_sub(PAGE_SIZE);
        let address = match rng.range(4) {
            0 => target_page.saturating_add(rng.range(PAGE_SIZE as usize) as u64),
            1 => target_page.saturating_sub(1 + rng.range(PAGE_SIZE as usize) as u64),
            2 => mapped_bottom.saturating_add(rng.range(PAGE_SIZE as usize) as u64),
            _ => rng.next_u64(),
        };
        let user_rsp = match rng.range(5) {
            0 => address,
            1 => address.saturating_sub(rng.range(512) as u64),
            2 => address.saturating_add(1 + rng.range(128) as u64),
            3 => target_page.saturating_sub(16),
            _ => rng.next_u64(),
        };

        let got = stack_growth_page(esr, address, user_rsp, mapped_bottom);
        let valid_fault = expected_from_user
            && expected_class == FaultClass::Translation
            && matches!(expected_access, Access::Read | Access::Write);
        let expected = if valid_fault
            && mapped_bottom > USER_STACK_BASE
            && mapped_bottom <= USER_STACK_TOP
            && mapped_bottom.is_multiple_of(PAGE_SIZE)
        {
            let page = mapped_bottom - PAGE_SIZE;
            let fault_page = address & !(PAGE_SIZE - 1);
            if page >= USER_STACK_BASE
                && fault_page == page
                && user_rsp >= page
                && user_rsp <= address
            {
                Some(page)
            } else {
                None
            }
        } else {
            None
        };
        assert_eq!(
            got, expected,
            "case {case}: esr={esr:#x} addr={address:#x} sp={user_rsp:#x} bottom={mapped_bottom:#x}"
        );
    }
}

/// ARMv8.x `ESR_EL1[55:32]` holds `ISS2`.
/// Decoding `EC` must mask bits `[31:26]` rather than assuming bits `[63:32]`
/// are zero (see `kernel/docs/ARM64-REVIEW-NOTES.md` finding #4).
#[cfg(target_arch = "aarch64")]
#[test]
fn aarch64_memory_fault_ignores_upper_iss2_bits() {
    use super::arch::memory_fault;

    for ec in [0x20u64, 0x24] {
        for fsc in [0x07u64, 0x0f, 0x21] {
            let base = (ec << 26) | (1 << 25) | fsc;
            let expected = memory_fault(base);
            for iss2 in (1u64..=0x1f).chain((0..24).map(|bit| 1u64 << bit)) {
                let with_iss2 = base | (iss2 << 32);
                assert_eq!(super::arch::exception_class(with_iss2), ec);
                let got = memory_fault(with_iss2);
                assert_eq!(
                    (got.class, got.access, got.from_user),
                    (expected.class, expected.access, expected.from_user),
                    "ISS2={iss2:#x} corrupted ESR_EL1 EC decoding (esr={with_iss2:#x})"
                );
            }
        }
    }
}

#[test]
fn console_input_matches_vecdeque_reference_model() {
    for seed in 1u64..=8 {
        let mut rng = Rng::new(0x5eed_c0de_0000 + seed);
        let mut dut = Input::new();
        let mut model: VecDeque<(Source, u8)> = VecDeque::new();
        let mut accepted = [0u64; 2];
        let mut dropped = [0u64; 2];
        let log = Log::new();
        let mut tick = 0u64;

        for step in 0..600usize {
            tick += rng.range(400) as u64;
            match rng.range(10) {
                // Burst push (occasionally pushes > capacity to test overflow & wrap).
                0..=4 => {
                    let count = if rng.range(12) == 0 {
                        INPUT_CAPACITY / 2 + rng.range(1024)
                    } else {
                        1 + rng.range(64)
                    };
                    let source = if rng.bool() {
                        Source::Serial
                    } else {
                        Source::Keyboard
                    };
                    for _ in 0..count {
                        let byte = rng.next_u64() as u8;
                        let ok = dut.push(source, byte);
                        if model.len() == INPUT_CAPACITY {
                            assert!(!ok, "seed {seed} step {step}: push accepted when full");
                            dropped[source as usize] += 1;
                        } else {
                            assert!(ok, "seed {seed} step {step}: push refused with room");
                            model.push_back((source, byte));
                            accepted[source as usize] += 1;
                        }
                    }
                }
                // Take arbitrary slice size (including 0 and > available).
                5..=7 => {
                    let want = rng.range(512);
                    let mut buf = std::vec![0u8; want];
                    let got = dut.take(&mut buf);
                    let expected_len = want.min(model.len());
                    assert_eq!(got, expected_len, "seed {seed} step {step}");
                    for &actual_byte in &buf[..got] {
                        let (_, expected_byte) = model.pop_front().unwrap();
                        assert_eq!(actual_byte, expected_byte, "seed {seed} step {step}");
                    }
                }
                // Purge one source without losing the other or altering drops.
                8 => {
                    let source = if rng.bool() {
                        Source::Serial
                    } else {
                        Source::Keyboard
                    };
                    let before = model.len();
                    model.retain(|&(s, _)| s != source);
                    let expected_removed = before - model.len();
                    let removed = dut.purge_source(source);
                    assert_eq!(removed, expected_removed, "seed {seed} step {step}");
                }
                // Exercise loss reporting without panics or ring corruption.
                _ => {
                    let _ = dut.report_loss(tick, &log);
                }
            }

            assert_eq!(dut.available(), model.len(), "seed {seed} step {step}");
            for source in [Source::Serial, Source::Keyboard] {
                assert_eq!(
                    dut.accepted(source),
                    accepted[source as usize],
                    "seed {seed} step {step}"
                );
                assert_eq!(
                    dut.dropped(source),
                    dropped[source as usize],
                    "seed {seed} step {step}"
                );
            }
        }

        // Drain the remainder and verify exact tail bytes.
        let mut tail = std::vec![0u8; INPUT_CAPACITY];
        let drained = dut.take(&mut tail);
        assert_eq!(drained, model.len(), "seed {seed} final drain");
        for &byte in &tail[..drained] {
            assert_eq!(byte, model.pop_front().unwrap().1, "seed {seed} final byte");
        }
        assert_eq!(dut.available(), 0);
    }
}

struct MockUart {
    room_schedule: VecDeque<usize>,
    sent: Vec<u8>,
}

impl MockUart {
    fn new() -> Self {
        Self {
            room_schedule: VecDeque::new(),
            sent: Vec::new(),
        }
    }
}

impl TxUart for MockUart {
    fn room(&mut self) -> usize {
        self.room_schedule.pop_front().unwrap_or(0)
    }

    fn put(&mut self, byte: u8) {
        self.sent.push(byte);
    }
}

#[test]
fn serial_tx_matches_vecdeque_reference_model_with_variable_uart() {
    for seed in 1u64..=8 {
        let mut rng = Rng::new(0x5eed_7a11_0000 + seed);
        let mut tx = Tx::new();
        let mut uart = MockUart::new();
        let mut expected_stream: Vec<u8> = Vec::new();
        let mut total_pushed: u64 = 0;

        for step in 0..500usize {
            // Queue a random readiness schedule (0 = stalled, 1..=16 = ready).
            let entries = 1 + rng.range(16);
            uart.room_schedule.clear();
            for _ in 0..entries {
                let room = match rng.range(4) {
                    0 | 1 => 0,
                    2 => 1,
                    _ => 1 + rng.range(16),
                };
                uart.room_schedule.push_back(room);
            }

            match rng.range(3) {
                0 | 1 => {
                    let burst = if rng.range(16) == 0 {
                        TX_CAPACITY / 2 + rng.range(1024)
                    } else {
                        1 + rng.range(64)
                    };
                    for _ in 0..burst {
                        let byte = rng.next_u64() as u8;
                        let lost_before = tx.lost();
                        tx.push(byte, &mut uart);
                        total_pushed += 1;
                        if tx.lost() == lost_before {
                            expected_stream.push(byte);
                        } else {
                            assert_eq!(tx.lost(), lost_before + 1, "seed {seed} step {step}");
                        }
                    }
                }
                _ => {
                    if rng.bool() {
                        let _ = tx.pump(&mut uart);
                    } else {
                        let mut budget = rng.range(32);
                        let _ = tx.pump_while(&mut uart, || {
                            if budget == 0 {
                                false
                            } else {
                                budget -= 1;
                                true
                            }
                        });
                    }
                }
            }

            assert!(tx.pending() <= TX_CAPACITY, "seed {seed} step {step}");
            assert_eq!(
                uart.sent.len() as u64 + tx.pending() as u64 + tx.lost(),
                total_pushed,
                "seed {seed} step {step}: byte conservation violated"
            );
            assert_eq!(
                uart.sent.as_slice(),
                &expected_stream[..uart.sent.len()],
                "seed {seed} step {step}: UART output diverged from FIFO order"
            );
        }

        // Final full drain must deliver every remaining pending byte in exact order.
        let remaining = tx.pending();
        uart.room_schedule.clear();
        for _ in 0..remaining + 2 {
            uart.room_schedule.push_back(1);
        }
        let sent = tx.pump(&mut uart);
        assert_eq!(sent, remaining, "seed {seed} final drain");
        assert_eq!(tx.pending(), 0, "seed {seed} final pending");
        assert_eq!(uart.sent, expected_stream, "seed {seed} final stream");
        assert_eq!(
            uart.sent.len() as u64 + tx.lost(),
            total_pushed,
            "seed {seed} final conservation"
        );
    }
}
