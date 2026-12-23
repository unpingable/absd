//! Closed Q35 VT-d/EDU boot only. No normal driver, replacement or reclaim API.
//! Tables and data remain kernel-static for the entire boot. BME-off and
//! invalidation are fences against new requests, not transaction settlement.

use crate::pci::{self, Function};
use crate::serial::Serial;
use absd_kernel::vtd::{self, Caps, Perm, Requester};
use core::fmt::Write;

const EDU: Function = Function {
    bus: 0,
    device: 5,
    function: 0,
};
const DID: u16 = 1;
const PAGE: u64 = 4096;
const REACH: u64 = 1 << 28;
const WINDOW: u64 = 4096;
const WAIT_CYCLES: u64 = 1 << 35;
const POLLS: usize = 10_000_000;
const GCMD: u64 = 0x18;
const GSTS: u64 = 0x1c;
const RTADDR: u64 = 0x20;
const CCMD: u64 = 0x28;
const FSTS: u64 = 0x34;
const FECTL: u64 = 0x38;
const TE: u32 = 1 << 31;
const SRTP: u32 = 1 << 30;
const BUSY: u64 = 1 << 63;

/// Minted only after Intel root publication and invalidation/enable completion.
/// No constructor is exposed; this sole boot never retires or re-grants it.
pub struct Contained {
    function: Function,
    domain: u16,
    unit: u8,
}
impl Contained {
    pub fn function(&self) -> Function {
        self.function
    }
    pub fn domain(&self) -> u16 {
        self.domain
    }
    pub fn unit(&self) -> u8 {
        self.unit
    }
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut ROOT: Page = Page([0; 4096]);
static mut CONTEXT: Page = Page([0; 4096]);
static mut L3: Page = Page([0; 4096]);
static mut L2: Page = Page([0; 4096]);
static mut L1_SOURCE: Page = Page([0; 4096]);
static mut L1_TARGET: Page = Page([0; 4096]);
static mut SOURCE: Page = Page([0; 4096]);
static mut TARGET: Page = Page([0; 4096]);
static mut CANARY: Page = Page([0; 4096]);

fn tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}
fn fence() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)) };
}

#[derive(Clone, Copy)]
struct Mmio(u64);
impl Mmio {
    fn r32(self, offset: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u32) }
    }
    fn r64(self, offset: u64) -> u64 {
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u64) }
    }
    fn w32(self, offset: u64, value: u32) {
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u32, value) }
    }
    fn w64(self, offset: u64, value: u64) {
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u64, value) }
    }
}
/// The EDU's registers. Every access goes through the device gate
/// (`device_mmio`, Codex review r3): none once its withdrawal is
/// unconfirmed. A refused read is `None`.
#[derive(Clone, Copy)]
struct Edu(u64);
impl Edu {
    fn r64(self, offset: u64) -> Option<u64> {
        crate::device_mmio::read64_touching(EDU, self.0 + offset)
    }
    fn w64(self, offset: u64, value: u64) {
        crate::device_mmio::write64(EDU, self.0 + offset, value);
    }
    /// The command register shows no transfer running.
    fn idle(self) -> Option<bool> {
        self.r64(0x98).map(|command| command & 1 == 0)
    }
}
fn wait(ready: impl FnMut() -> bool) -> Result<(), &'static str> {
    wait_bound(POLLS, WAIT_CYCLES, ready)
}
fn wait_bound(
    polls: usize,
    cycles: u64,
    mut ready: impl FnMut() -> bool,
) -> Result<(), &'static str> {
    let start = tsc();
    for _ in 0..polls {
        if ready() {
            return Ok(());
        }
        if tsc().wrapping_sub(start) >= cycles {
            break;
        }
        core::hint::spin_loop();
    }
    Err("bounded-wait")
}
#[cfg(test)]
mod wait_tests {
    use super::wait_bound;
    #[test]
    fn zero_budget_never_acquires_and_expiry_stops() {
        assert_eq!(
            wait_bound(0, u64::MAX, || panic!("unexpected acquisition")),
            Err("bounded-wait")
        );
        let mut calls = 0;
        assert_eq!(
            wait_bound(3, u64::MAX, || {
                calls += 1;
                false
            }),
            Err("bounded-wait")
        );
        assert_eq!(calls, 3);
        let mut calls = 0;
        assert_eq!(
            wait_bound(9, u64::MAX, || {
                calls += 1;
                calls == 2
            }),
            Ok(())
        );
        assert_eq!(calls, 2);
    }
}
fn word(page: u64, index: usize, value: u64) {
    unsafe { core::ptr::write_volatile((page as *mut u64).add(index), value) };
}
fn bytes(page: u64, value: impl Fn(usize) -> u8) {
    for i in 0..64 {
        unsafe { core::ptr::write_volatile((page as *mut u8).add(i), value(i)) };
    }
    fence();
}
fn matches(page: u64, value: impl Fn(usize) -> u8) -> bool {
    (0..64).all(|i| unsafe { core::ptr::read_volatile((page as *const u8).add(i)) == value(i) })
}
/// Where the EDU's context stands for the one stop authority (Codex review
/// r1 #4): 0 before publication, then a [`vtd::FixtureContext`].
static CUSTODY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

fn set_custody(context: vtd::FixtureContext) {
    CUSTODY.store(
        match context {
            vtd::FixtureContext::Live => 1,
            vtd::FixtureContext::Withdrawn => 2,
            vtd::FixtureContext::WithdrawnUnconfirmed => 3,
        },
        core::sync::atomic::Ordering::Release,
    );
}

/// The fixture's report for `function` to `contain::stop`: the EDU from
/// publication on, settled only once its context is withdrawn and the
/// invalidation confirmed (`vtd::fixture_settled`). `None` for anything
/// else, and before publication.
pub fn custody(function: Function) -> Option<absd_kernel::stop_authority::Settled> {
    let context = context()?;
    (function == EDU).then(|| vtd::fixture_settled(context))
}

fn context() -> Option<vtd::FixtureContext> {
    match CUSTODY.load(core::sync::atomic::Ordering::Acquire) {
        1 => Some(vtd::FixtureContext::Live),
        2 => Some(vtd::FixtureContext::Withdrawn),
        3 => Some(vtd::FixtureContext::WithdrawnUnconfirmed),
        _ => None,
    }
}

/// What the published context needs for its withdrawal on any path: the
/// unit, its capabilities, the context table and the EDU's registers.
static mut PUBLISHED: Option<(Mmio, Caps, u64, Edu)> = None;

/// R3 for the EDU (Codex review r2 (d)): its context entry zeroed, then the
/// unit's invalidation; custody says which was confirmed. Returns the
/// record's invalidation word.
fn withdraw_edu() -> &'static str {
    let Some((unit, caps, ctx, _)) = (unsafe { *core::ptr::addr_of!(PUBLISHED) }) else {
        return "none";
    };
    if vtd::fixture_step(context()) != vtd::FixtureStep::Withdraw {
        return if context() == Some(vtd::FixtureContext::Withdrawn) {
            "complete"
        } else {
            "unconfirmed"
        };
    }
    word(ctx, 0x28 * 2, 0);
    word(ctx, 0x28 * 2 + 1, 0);
    set_custody(vtd::FixtureContext::WithdrawnUnconfirmed);
    if let Err(error) = invalidate(unit, &caps, true) {
        return vtd::invalidation_word(error);
    }
    set_custody(vtd::FixtureContext::Withdrawn);
    "complete"
}

/// Inherited masters before publication. Once the EDU's context is
/// published the EDU is never cleared here: its bit is the stop
/// authority's alone (Codex review r1 #4).
fn clear_bme() -> Result<(), &'static str> {
    let held = |f: Function| f == EDU && custody(EDU).is_some();
    // Enumeration is finite (PCI configuration mechanism #1). Do not skip
    // inherited masters: none is allowed to keep issuing during publication.
    pci::each(|f| {
        if !held(f) && pci::bus_master(f) {
            pci::disable_dma(f);
        }
    });
    let mut active = false;
    pci::each(|f| {
        active |= !held(f) && pci::bus_master(f);
    });
    if active { Err("bme-readback") } else { Ok(()) }
}

/// The EDU's end after publication, through the one stop authority on
/// every path (Codex review r2 (d): before, a bit already clear returned
/// without asking and the record still said `stop=authority`). Refused
/// while its context is live or unconfirmed (nothing written, its bit left
/// on); with the context withdrawn and confirmed, its bit cleared once
/// `idle`. Returns the record's `stop=` word, or the bit left on.
fn close_edu(idle: bool) -> Result<&'static str, &'static str> {
    if custody(EDU).is_none() {
        return Ok("none");
    }
    let word = match crate::contain::stop(absd_kernel::stop_authority::Path::VtdOracle, EDU) {
        Ok(token) => {
            crate::contain::run(token, EDU, || idle);
            "authority"
        }
        Err(_) => "refused",
    };
    if pci::bus_master(EDU) {
        Err("edu-bme-left-on")
    } else {
        Ok(word)
    }
}
fn q35_observed() -> bool {
    let cpu = core::arch::x86_64::__cpuid(1);
    let hv = core::arch::x86_64::__cpuid(0x4000_0000);
    let mut vendor = [0u8; 12];
    vendor[..4].copy_from_slice(&hv.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&hv.ecx.to_le_bytes());
    vendor[8..].copy_from_slice(&hv.edx.to_le_bytes());
    cpu.ecx & (1 << 31) != 0
        && hv.eax >= 0x4000_0000
        && (vendor == *b"KVMKVMKVM\0\0\0" || vendor == *b"TCGTCGTCGTCG")
        && pci::read32(
            Function {
                bus: 0,
                device: 0,
                function: 0,
            },
            0,
        ) == 0x29c0_8086
}
fn invalidate(io: Mmio, caps: &Caps, enabled: bool) -> Result<(), &'static str> {
    if io.r64(CCMD) & BUSY != 0 || io.r64(caps.iotlb_offset) & BUSY != 0 {
        return Err("invalidation-busy");
    }
    fence();
    io.w64(CCMD, BUSY | (1 << 61)); // ICC, global context request.
    wait(|| io.r64(CCMD) & BUSY == 0)?;
    if (io.r64(CCMD) >> 59) & 3 != 1 {
        return Err("context-granularity");
    }
    let drain = (u64::from(caps.drd) << 49) | (u64::from(caps.dwd) << 48);
    io.w64(caps.iotlb_offset, BUSY | (1 << 60) | drain);
    wait(|| io.r64(caps.iotlb_offset) & BUSY == 0)?;
    if (io.r64(caps.iotlb_offset) >> 57) & 3 != 1 {
        return Err("iotlb-granularity");
    }
    if io.r32(GSTS) & TE != if enabled { TE } else { 0 } {
        return Err("translation-state");
    }
    Ok(())
}
fn publish(io: Mmio, caps: &Caps, root: u64) -> Result<(), &'static str> {
    // Never take over an active unit, queued invalidation or interrupt remap.
    if io.r32(GSTS) & !SRTP != 0 {
        return Err("unit-already-active");
    }
    io.w32(FECTL, 1 << 31); // Polled faults only, fault event interrupt masked.
    if io.r32(FECTL) & (1 << 31) == 0 {
        return Err("fault-mask");
    }
    if io.r32(FSTS) != 0 {
        return Err("preexisting-fault-status");
    }
    fence();
    io.w64(RTADDR, root); // Legacy root mode; no extended/scalable mode bits.
    if io.r64(RTADDR) != root {
        return Err("root-readback");
    }
    io.w32(GCMD, SRTP);
    wait(|| io.r32(GSTS) & SRTP != 0)?;
    invalidate(io, caps, false)?;
    io.w32(GCMD, TE);
    wait(|| io.r32(GSTS) & TE != 0)?;
    Ok(())
}
fn edu_transfer(edu: Edu, address: u64, write_ram: bool) -> Result<(), &'static str> {
    if !edu.idle().ok_or("edu-left-alone")? {
        return Err("edu-still-running");
    }
    edu.w64(0x80, if write_ram { 0x40000 } else { address });
    edu.w64(0x88, if write_ram { address } else { 0x40000 });
    edu.w64(0x90, 64);
    fence();
    edu.w64(0x98, if write_ram { 3 } else { 1 });
    Ok(())
}
fn edu_complete(edu: Edu) -> Result<(), &'static str> {
    edu.idle().ok_or("edu-left-alone")?;
    wait(|| edu.idle() == Some(true))
}
// This finite line recognizer is also exercised without hardware. Input
// segmentation does not change its result; suffix/prefix text is not an ack.
mod uart_ack {
    pub struct Ack<'a> {
        expected: &'a [u8],
        index: usize,
        invalid: bool,
    }
    impl<'a> Ack<'a> {
        pub fn new(expected: &'a [u8]) -> Self {
            Self {
                expected,
                index: 0,
                invalid: false,
            }
        }
        pub fn failed(&self) -> bool {
            self.invalid
        }
        pub fn push(&mut self, byte: u8) -> bool {
            if self.invalid {
                return false;
            }
            let complete = !self.invalid
                && self.index < self.expected.len()
                && byte == self.expected[self.index];
            if complete {
                self.index += 1;
            } else {
                self.invalid = true;
            }
            if byte == b'\n' {
                let accepted = !self.invalid && self.index == self.expected.len();
                return accepted;
            }
            false
        }
    }
    #[cfg(test)]
    mod tests {
        use super::Ack;
        #[test]
        fn exact_full_ack_and_each_segmentation() {
            let input = b"vtd-continue\n";
            for cut in 0..=input.len() {
                let mut ack = Ack::new(input);
                let mut accepted = 0;
                for chunk in [&input[..cut], &input[cut..]] {
                    for &byte in chunk {
                        accepted += usize::from(ack.push(byte));
                    }
                }
                assert_eq!(accepted, 1);
            }
        }
        #[test]
        fn rejects_unterminated_wrong_phase_and_added_text() {
            for input in [
                b"vtd-continue".as_slice(),
                b"vtd-finish\n",
                b"junkvtd-continue\n",
                b"vtd-continue!\n",
                b"vtd-continue\r\n",
            ] {
                let mut ack = Ack::new(b"vtd-continue\n");
                assert!(!input.iter().any(|&b| ack.push(b)));
            }
        }
        #[test]
        fn empty_ack_refuses_without_indexing() {
            let mut ack = Ack::new(b"");
            assert!(!ack.push(b'\n'));
            assert!(ack.failed());
        }
        #[test]
        fn malformed_line_refuses_even_if_followed_by_valid_ack() {
            let mut ack = Ack::new(b"vtd-start\n");
            for _ in 0..100_000 {
                assert!(!ack.push(b'x'));
            }
            assert!(!ack.push(b'\n'));
            let mut accepted = 0;
            for &byte in b"vtd-start\n" {
                accepted += usize::from(ack.push(byte));
            }
            assert_eq!(accepted, 0);
        }
    }
}
fn barrier(expected: &[u8]) -> Result<(), &'static str> {
    let mut ack = uart_ack::Ack::new(expected);
    let dropped = crate::serial::input_dropped();
    // Early boot has no calibrated wall clock. These are finite raw TSC and
    // poll budgets, deliberately larger than short MMIO waits; not seconds.
    wait_bound(1usize << 34, 1u64 << 38, || {
        unsafe { crate::serial::drain_input() };
        let mut byte = [0];
        while crate::serial::take_input(&mut byte) != 0 {
            if ack.push(byte[0]) || ack.failed() {
                return true;
            }
        }
        false
    })?;
    if ack.failed() {
        return Err("barrier-wrong-ack");
    }
    if crate::serial::input_dropped() != dropped {
        return Err("barrier-input-loss");
    }
    Ok(())
}

fn run(info: *const u8, total: usize) -> Result<(), &'static str> {
    if !q35_observed() {
        return Err("q35-emulator-not-observed");
    }
    clear_bme()?;
    crate::dma::enforce();
    let dmar = crate::acpi_boot::dmar(info, total)?;
    dmar.covers_root_endpoint(Requester {
        bus: 0,
        device: 5,
        function: 0,
    })
    .map_err(|_| "dmar-scope")?;
    if pci::ids(EDU) != (0x1234, 0x11e8) || pci::read32(EDU, 0x0c) & 0x007f_0000 != 0 {
        return Err("edu-identity");
    }
    pci::claim(EDU, "vtd-edu").map_err(|_| "edu-claim")?;
    let bar = pci::memory_bar(EDU, 0).map_err(|_| "edu-bar")?;
    if bar & ((1 << 20) - 1) != 0
        || bar.checked_add(1 << 20).is_none_or(|end| {
            dmar.register_base < end && bar < dmar.register_base.saturating_add(WINDOW)
        })
    {
        return Err("mmio-overlap-or-alignment");
    }
    if !absd_kernel::vtd::select::reachable(
        dmar.register_base,
        WINDOW,
        crate::acpi_boot::cpu_physical_bits(),
    ) {
        return Err("iommu-beyond-cpu-address-width");
    }
    // Both BARs must use the existing uncached device window, never RAM aliases.
    let unit = Mmio(
        crate::mmio::map(dmar.register_base, WINDOW, crate::mmio::Cache::Uncached)
            .map_err(|_| "iommu-mmio")?,
    );
    let edu =
        Edu(crate::mmio::map(bar, 1 << 20, crate::mmio::Cache::Uncached).map_err(|_| "edu-mmio")?);
    // This closed backend implements the legacy 1.0 register envelope only.
    if unit.r32(0) != 0x10 {
        return Err("unit-version");
    }
    let caps =
        Caps::decode(unit.r64(8), unit.r64(0x10), dmar.haw, WINDOW).map_err(|_| "capabilities")?;
    let pages = [
        core::ptr::addr_of!(ROOT) as u64,
        core::ptr::addr_of!(CONTEXT) as u64,
        core::ptr::addr_of!(L3) as u64,
        core::ptr::addr_of!(L2) as u64,
        core::ptr::addr_of!(L1_SOURCE) as u64,
        core::ptr::addr_of!(L1_TARGET) as u64,
        core::ptr::addr_of!(SOURCE) as u64,
        core::ptr::addr_of!(TARGET) as u64,
        core::ptr::addr_of!(CANARY) as u64,
    ];
    if pages
        .iter()
        .any(|&p| p & (PAGE - 1) != 0 || p.checked_add(PAGE).is_none_or(|e| e > REACH))
    {
        return Err("static-page-reach");
    }
    for (i, &p) in pages.iter().enumerate() {
        if pages[..i].contains(&p) {
            return Err("page-alias");
        }
        unsafe { core::ptr::write_bytes(p as *mut u8, 0, 4096) };
    }
    // Codex review r3, quarantine audit note C.
    if !crate::contain::pages_in_image(pages) {
        return Err("static-page-outside-image");
    }
    crate::dma::retain("vtd-edu", 0, &pages);
    let [root, ctx, l3, l2, pt_s, pt_t, source, target, canary] = pages;
    let si = vtd::indices39(source).map_err(|_| "source-index")?;
    let ti = vtd::indices39(target).map_err(|_| "target-index")?;
    if si[0] != 0 || ti[0] != 0 {
        return Err("static-top-index");
    }
    let pointer = |p| vtd::table_pointer(p, &caps).map_err(|_| "table-pointer");
    word(l3, 0, pointer(l2)?);
    word(l2, si[1], pointer(pt_s)?);
    let target_pt = if si[1] == ti[1] {
        pt_s
    } else {
        word(l2, ti[1], pointer(pt_t)?);
        pt_t
    };
    word(
        pt_s,
        si[2],
        vtd::leaf(source, Perm::Read, &caps).map_err(|_| "source-leaf")?,
    );
    word(
        target_pt,
        ti[2],
        vtd::leaf(target, Perm::Write, &caps).map_err(|_| "target-leaf")?,
    );
    let root_entry = vtd::root_entry(ctx, &caps).map_err(|_| "root-entry")?;
    word(root, 0, root_entry[0]);
    word(root, 1, root_entry[1]);
    let context = vtd::context_entry(l3, DID, &caps).map_err(|_| "context-entry")?;
    word(ctx, 0x28 * 2, context[0]);
    word(ctx, 0x28 * 2 + 1, context[1]);
    bytes(source, |i| (i as u8).wrapping_mul(3).wrapping_add(7));
    bytes(target, |_| 0);
    bytes(canary, |_| 0xcc);
    clear_bme()?;
    publish(unit, &caps, root)?;
    unsafe { *core::ptr::addr_of_mut!(PUBLISHED) = Some((unit, caps, ctx, edu)) };
    set_custody(vtd::FixtureContext::Live);
    let proof = Contained {
        function: EDU,
        domain: DID,
        unit: 0,
    };
    pci::enable_memory(EDU);
    if !pci::memory_enabled(EDU) || pci::bus_master(EDU) || unit.r32(FSTS) != 0 {
        return Err("initial-bme-or-fault");
    }
    let _ = writeln!(
        Serial,
        "VTD READY source={source:#x} target={target:#x} canary={canary:#x} edu-bar={bar:#x} iommu={:#x} root={root:#x} context={ctx:#x} fault-offset={:#x} fault-records={} bme=off wait=vtd-start",
        dmar.register_base, caps.fault_offset, caps.fault_records
    );
    crate::serial::finish_output();
    barrier(b"vtd-start\n")?;
    if !matches(source, |i| (i as u8).wrapping_mul(3).wrapping_add(7))
        || !matches(target, |_| 0)
        || !matches(canary, |_| 0xcc)
        || unit.r32(FSTS) != 0
    {
        return Err("initial-snapshot-integrity");
    }
    crate::dma::arm_vtd_contained(EDU, "vtd-edu", &proof).map_err(|_| "dma-admission")?;
    if !pci::bus_master(EDU) {
        return Err("edu-arm-readback");
    }
    edu_transfer(edu, source, false)?;
    edu_complete(edu)?;
    edu_transfer(edu, target, true)?;
    edu_complete(edu)?;
    if !matches(target, |i| (i as u8).wrapping_mul(3).wrapping_add(7)) {
        return Err("permitted-payload");
    }
    if unit.r32(FSTS) != 0 {
        return Err("permitted-fault");
    }
    let _ = writeln!(Serial, "VTD PERMITTED bytes=64 read=ok write=ok");
    edu_transfer(edu, canary, true)?;
    let mut observed = None;
    wait(|| {
        for i in 0..caps.fault_records {
            let offset = caps.fault_offset + u64::from(i) * 16;
            let high = unit.r64(offset + 8);
            if high & BUSY != 0 {
                observed = Some((offset, unit.r64(offset), high));
                return true;
            }
        }
        false
    })?;
    // Fault visibility is not endpoint completion. Stabilize the EDU command
    // before exposing its registers at the observation barrier. Its bus
    // mastering stays on: the context is live, so the stop authority gives
    // no stop (Codex review r1 #4: before, the `Unenforced` basis reported
    // the EDU stopped-settled here and it was re-armed on the same context).
    edu_complete(edu)?;
    if !pci::bus_master(EDU) {
        return Err("denial-bme-not-armed");
    }
    let (offset, low, high) = observed.ok_or("missing-fault")?;
    let fault = vtd::fault(low, high).ok_or("fault-invalid")?;
    // Require one attributable write-permission fault; other/stale/overflow
    // evidence is refusal, never substituted for the attempted canary write.
    if fault.requester != 0x28 || !fault.write || fault.reason != 5 || fault.address != canary {
        return Err("fault-not-denied-write");
    }
    if unit.r32(FSTS) != 2 || !matches(canary, |_| 0xcc) {
        return Err("denial-integrity");
    }
    for i in 0..caps.fault_records {
        let other = caps.fault_offset + u64::from(i) * 16;
        if other != offset && unit.r64(other + 8) & BUSY != 0 {
            return Err("additional-fault");
        }
    }
    let _ = writeln!(
        Serial,
        "VTD SNAPSHOT source={source:#x} target={target:#x} canary={canary:#x} edu-bar={bar:#x} iommu={:#x} root={root:#x} context={ctx:#x} fault-offset={offset:#x} fault-low={low:#x} fault-high={high:#x} denied-src=0x40000 denied-dst={canary:#x} denied-count=64 denied-command=3 edu-command={:#x} bme=on canary-state=unchanged wait=vtd-continue",
        dmar.register_base,
        edu.r64(0x98).unwrap_or(u64::MAX)
    );
    crate::serial::finish_output();
    barrier(b"vtd-continue\n")?;
    if !matches(canary, |_| 0xcc) {
        return Err("post-barrier-canary");
    }
    edu_complete(edu)?;
    unit.w64(offset + 8, BUSY); // F is write-one-to-clear, preserve no raw data.
    wait(|| unit.r32(FSTS) == 0)?;
    // Same still-live domain, retained grant and the arm it had since READY:
    // no stop, withdrawal or regrant at the barrier.
    if !pci::bus_master(EDU) {
        return Err("liveness-not-armed");
    }
    bytes(source, |i| (i as u8) ^ 0xa5);
    edu_transfer(edu, source, false)?;
    edu_complete(edu)?;
    edu_transfer(edu, target, true)?;
    edu_complete(edu)?;
    if !matches(target, |i| (i as u8) ^ 0xa5) || !matches(canary, |_| 0xcc) || unit.r32(FSTS) != 0 {
        return Err("liveness-payload-or-fault");
    }
    // Codex review r1 #4: R3 first (the context withdrawn and the
    // invalidation completed), then the EDU's bit through the one stop
    // authority, once its command register shows it idle. Before, the bit
    // was cleared directly with the context still live. Codex review r2
    // (d): the observer sees the order, at a barrier between the two.
    if withdraw_edu() != "complete" {
        return Err("withdrawal-invalidation");
    }
    let _ = writeln!(
        Serial,
        "VTD WITHDRAWN context=withdrawn invalidation=complete bme={} wait=vtd-withdrawn",
        if pci::bus_master(EDU) { "on" } else { "off" }
    );
    crate::serial::finish_output();
    barrier(b"vtd-withdrawn\n")?;
    let stop = close_edu(edu.idle() == Some(true))?;
    let _ = writeln!(
        Serial,
        "VTD LIVENESS bytes=64 payload=ok canary=unchanged; CLOSE context=withdrawn invalidation=complete bme={} stop={stop} pages=retained settlement=unproved wait=vtd-finish",
        if pci::bus_master(EDU) { "on" } else { "off" }
    );
    crate::serial::finish_output();
    barrier(b"vtd-finish\n")?;
    if !matches(target, |i| (i as u8) ^ 0xa5)
        || !matches(canary, |_| 0xcc)
        || unit.r32(FSTS) != 0
        || pci::bus_master(EDU)
    {
        return Err("final-snapshot-integrity");
    }
    Ok(())
}

pub fn enforce_test(info: *const u8, total: usize) -> ! {
    if !q35_observed() {
        let _ = writeln!(
            Serial,
            "VTD RESULT status=FAIL reason=q35-emulator-not-observed pci-writes=none"
        );
        crate::exit_qemu(1);
    }
    let result = run(info, total);
    // Refusals never fall through to ordinary drivers. All static storage is
    // retained even if publication/enable status became indeterminate.
    // After publication the EDU ends only through the stop authority, and
    // on a failure too its live context is withdrawn and invalidated first
    // (Codex review r2 (d)); the record says what happened.
    let closed = if result.is_err() {
        let invalidation = withdraw_edu();
        // Codex review r3 #3: the EDU's command register is read only after
        // a confirmed withdrawal; otherwise its idleness is not read.
        let idle = if vtd::fixture_reads_device(vtd::fixture_step(context())) {
            unsafe { *core::ptr::addr_of!(PUBLISHED) }.and_then(|(_, _, _, edu)| edu.idle())
        } else {
            None
        };
        let closed = close_edu(idle == Some(true));
        let _ = writeln!(
            Serial,
            "VTD CLOSE path=error context={} invalidation={invalidation} edu={} bme={} stop={}",
            match context() {
                None => "not-published",
                Some(vtd::FixtureContext::Live) => "live",
                Some(vtd::FixtureContext::Withdrawn) => "withdrawn",
                Some(vtd::FixtureContext::WithdrawnUnconfirmed) => "withdrawn-cache-unconfirmed",
            },
            match idle {
                Some(true) => "idle",
                Some(false) => "not-shown-idle",
                None => "not-read",
            },
            if pci::bus_master(EDU) { "on" } else { "off" },
            closed.unwrap_or("bit-left-on")
        );
        closed.map(|_| ())
    } else {
        Ok(())
    };
    let closed = closed.and(clear_bme());
    let ok = result.is_ok() && closed.is_ok();
    let _ = writeln!(
        Serial,
        "VTD RESULT status={} result={result:?} close={closed:?} scope=q35-closed-boot physical=unqualified",
        if ok { "PASS" } else { "FAIL" }
    );
    crate::exit_qemu(if ok { 0 } else { 1 })
}
