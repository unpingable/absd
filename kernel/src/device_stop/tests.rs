extern crate std;
use super::*;
use std::collections::BTreeMap;
use std::vec::Vec;

/// A register file. `react` models the device: called after every write
/// and every millisecond waited, it may change registers.
struct Fake {
    registers: BTreeMap<u32, u32>,
    writes: Vec<(u32, u32)>,
    waited: u32,
    clock: bool,
    react: fn(&mut BTreeMap<u32, u32>, u32),
}

impl Fake {
    fn new(registers: &[(u32, u32)], react: fn(&mut BTreeMap<u32, u32>, u32)) -> Fake {
        Fake {
            registers: registers.iter().copied().collect(),
            writes: Vec::new(),
            waited: 0,
            clock: true,
            react,
        }
    }
    fn get(&self, offset: u32) -> u32 {
        self.registers.get(&offset).copied().unwrap_or(0)
    }
}

impl Regs for Fake {
    fn read32(&mut self, offset: u32) -> u32 {
        self.get(offset)
    }
    fn write32(&mut self, offset: u32, value: u32) {
        self.writes.push((offset, value));
        self.registers.insert(offset, value);
        (self.react)(&mut self.registers, self.waited);
    }
    fn delay_ms(&mut self, milliseconds: u32) -> bool {
        self.waited += milliseconds;
        (self.react)(&mut self.registers, self.waited);
        self.clock
    }
}

fn idle(_: &mut BTreeMap<u32, u32>, _: u32) {}

/// The device follows its enable bit at once, and completes a shutdown
/// notification 3 ms after it is written (flushing its write cache).
fn nvme_follows(registers: &mut BTreeMap<u32, u32>, waited: u32) {
    let configuration = registers.get(&NVME_CC).copied().unwrap_or(0);
    let mut status = configuration & NVME_EN;
    if configuration & NVME_SHN_MASK != 0 {
        let since = *registers.entry(0xffff_0000).or_insert(waited);
        if waited >= since + 3 {
            status |= NVME_SHST_COMPLETE;
        }
    }
    registers.insert(NVME_CSTS, status);
}

/// Review R2-S2: a normal shutdown, confirmed complete, before CC.EN is
/// cleared; never the bare reset.
#[test]
fn nvme_shuts_down_then_disables_and_waits_for_ready_to_clear() {
    let mut io = Fake::new(
        &[(NVME_CAP, 2 << 24), (NVME_CC, 0x0046_0001), (NVME_CSTS, 1)],
        nvme_follows,
    );
    assert_eq!(nvme(&mut io), Ok(()));
    assert_eq!(io.writes, [(NVME_CC, 0x0046_4001), (NVME_CC, 0x0046_0000)]);
    assert!(io.waited >= 3, "the shutdown was waited: {}", io.waited);
    assert_eq!(io.get(NVME_CSTS) & NVME_RDY, 0);
    // A shutdown that never completes: reported, and EN is never cleared.
    let mut io = Fake::new(&[(NVME_CAP, 1 << 24), (NVME_CC, 1), (NVME_CSTS, 1)], idle);
    assert_eq!(
        nvme(&mut io),
        Err(Failure::Unconfirmed("shutdown-incomplete"))
    );
    assert_eq!(io.writes, [(NVME_CC, NVME_EN | NVME_SHN_NORMAL)]);
    // Fatal status: reported at once, nothing written, nothing waited.
    let mut io = Fake::new(
        &[(NVME_CAP, 60 << 24), (NVME_CC, 1), (NVME_CSTS, NVME_CFS)],
        idle,
    );
    assert_eq!(nvme(&mut io), Err(Failure::Unconfirmed("controller-fatal")));
    assert!(io.writes.is_empty());
    assert_eq!(io.waited, 0);
    // Already disabled: nothing written, ready confirmed clear.
    let mut io = Fake::new(&[(NVME_CAP, 2 << 24)], nvme_follows);
    assert_eq!(nvme(&mut io), Ok(()));
    assert!(io.writes.is_empty());
}

#[test]
fn nvme_never_confirms_what_it_did_not_see() {
    // Ready never drops: refused after CAP.TO, never reported idle.
    let mut io = Fake::new(
        &[
            (NVME_CAP, 1 << 24),
            (NVME_CC, 1),
            (NVME_CSTS, 1 | NVME_SHST_COMPLETE),
        ],
        idle,
    );
    assert_eq!(nvme(&mut io), Err(Failure::Unconfirmed("ready-stays-set")));
    assert!(io.waited >= 500 && io.waited <= 501, "{}", io.waited);
    // An enable in progress is waited out, and EN is not touched while RDY
    // stays 0.
    let mut io = Fake::new(&[(NVME_CAP, 1 << 24), (NVME_CC, 1), (NVME_CSTS, 0)], idle);
    assert_eq!(
        nvme(&mut io),
        Err(Failure::Unconfirmed("enable-in-progress"))
    );
    assert!(io.writes.is_empty());
    // A device that reads all ones is gone.
    let mut io = Fake::new(&[(NVME_CAP, u32::MAX)], idle);
    assert_eq!(nvme(&mut io), Err(Failure::Unconfirmed("device-gone")));
    // A clock that cannot be trusted bounds nothing.
    let mut io = Fake::new(&[(NVME_CAP, 1 << 24), (NVME_CC, 1), (NVME_CSTS, 1)], idle);
    io.clock = false;
    assert_eq!(nvme(&mut io), Err(Failure::Unconfirmed("clock")));
}

fn port(port: u32) -> u32 {
    AHCI_PORT_CMD + port * AHCI_PORT_STRIDE
}

/// CR follows ST and FR follows FRE.
fn ahci_follows(registers: &mut BTreeMap<u32, u32>, _: u32) {
    for index in 0..32 {
        let at = port(index);
        if let Some(command) = registers.get(&at).copied() {
            let mut next = command & !(AHCI_CR | AHCI_FR);
            if command & AHCI_ST != 0 {
                next |= AHCI_CR;
            }
            if command & AHCI_FRE != 0 {
                next |= AHCI_FR;
            }
            registers.insert(at, next);
        }
    }
}

/// Where the lagging fake records a violation.
const AHCI_VIOLATION: u32 = 0xfffe_0000;

/// A port whose command engine takes 5 ms to stop after ST clears (CR
/// lags), as hardware may. Clearing FRE while CR is still set, which AHCI
/// 1.3.1 §10.1.2 forbids, is recorded as a violation.
fn ahci_lags(registers: &mut BTreeMap<u32, u32>, waited: u32) {
    for index in 0..32 {
        let at = port(index);
        let Some(command) = registers.get(&at).copied() else {
            continue;
        };
        let since = 0xffff_0000 + index;
        let mut next = command;
        if command & AHCI_ST == 0 && command & AHCI_CR != 0 {
            let start = *registers.entry(since).or_insert(waited);
            if waited >= start + 5 {
                next &= !AHCI_CR;
            }
        }
        if command & AHCI_FRE == 0 {
            if next & AHCI_CR != 0 {
                registers.insert(AHCI_VIOLATION, 1);
            }
            next &= !AHCI_FR;
        }
        registers.insert(at, next);
    }
}

/// Review R2 N-b: FRE is cleared only once CR reads clear, against a port
/// whose engine stops late.
#[test]
fn ahci_clears_fre_only_after_the_engine_stopped() {
    let running = AHCI_ST | AHCI_CR | AHCI_FRE | AHCI_FR;
    let mut io = Fake::new(
        &[
            (AHCI_GHC, AHCI_GHC_AE),
            (AHCI_PI, 0b11),
            (port(0), running),
            (port(1), running),
        ],
        ahci_lags,
    );
    assert_eq!(ahci(&mut io), Ok(()));
    assert_eq!(io.get(AHCI_VIOLATION), 0, "FRE cleared while CR was set");
    assert!(io.waited >= 10, "{}", io.waited);
    for index in 0..2 {
        assert_eq!(
            io.get(port(index)) & (AHCI_CR | AHCI_FR | AHCI_ST | AHCI_FRE),
            0
        );
    }
}

#[test]
fn ahci_stops_every_implemented_port() {
    let running = AHCI_ST | AHCI_CR | AHCI_FRE | AHCI_FR;
    let mut io = Fake::new(
        &[
            (AHCI_GHC, AHCI_GHC_AE),
            (AHCI_PI, 0b101),
            (port(0), running),
            (port(2), running),
            (port(1), running),
        ],
        ahci_follows,
    );
    assert_eq!(ahci(&mut io), Ok(()));
    assert_eq!(io.get(port(0)) & running, 0);
    assert_eq!(io.get(port(2)) & running, 0);
    // A port the HBA does not implement is not touched.
    assert_eq!(io.get(port(1)), running);
    assert!(io.writes.iter().all(|(at, _)| *at != port(1)));
}

#[test]
fn ahci_refuses_a_firmware_owned_or_stuck_hba() {
    let mut io = Fake::new(
        &[
            (AHCI_CAP2, AHCI_CAP2_BOH),
            (AHCI_BOHC, AHCI_BOHC_BOS),
            (AHCI_GHC, AHCI_GHC_AE),
            (AHCI_PI, 1),
            (port(0), AHCI_ST | AHCI_CR),
        ],
        ahci_follows,
    );
    assert_eq!(ahci(&mut io), Err(Failure::FirmwareOwned("bios-owned")));
    assert!(io.writes.is_empty());
    // Not in AHCI mode: the port registers are not the engine's.
    let mut io = Fake::new(&[(AHCI_PI, 1)], ahci_follows);
    assert_eq!(ahci(&mut io), Err(Failure::Unconfirmed("ahci-mode-off")));
    assert!(io.writes.is_empty());
    // CR never clears.
    let mut io = Fake::new(
        &[
            (AHCI_GHC, AHCI_GHC_AE),
            (AHCI_PI, 1),
            (port(0), AHCI_ST | AHCI_CR),
        ],
        idle,
    );
    assert_eq!(ahci(&mut io), Err(Failure::Unconfirmed("port-engine")));
}

/// GIO master enable status follows the disable bit.
fn i219_follows(registers: &mut BTreeMap<u32, u32>, _: u32) {
    let disabled = registers.get(&NIC_CTRL).copied().unwrap_or(0) & I219_GIO_MASTER_DISABLE != 0;
    let status = registers.get(&NIC_STATUS).copied().unwrap_or(0);
    registers.insert(
        NIC_STATUS,
        if disabled {
            status & !I219_GIO_MASTER_ENABLED
        } else {
            status | I219_GIO_MASTER_ENABLED
        },
    );
}

#[test]
fn i219_drains_only_when_firmware_does_not_own_it() {
    let mut io = Fake::new(
        &[
            (NIC_FWSM, 0x40),
            (NIC_STATUS, I219_GIO_MASTER_ENABLED),
            (NIC_RCTL, NIC_EN),
            (NIC_TCTL, NIC_EN),
        ],
        i219_follows,
    );
    assert_eq!(i219(&mut io), Ok(()));
    assert_eq!(io.writes[0], (NIC_CTRL, I219_GIO_MASTER_DISABLE));
    assert_eq!(io.get(NIC_RCTL) & NIC_EN, 0);
    assert_eq!(io.get(NIC_TCTL) & NIC_EN, 0);
    // Review R2 N-a: a valid ME (FW_VAL, the common case on real PCHs)
    // without manageability mode does not own the MAC (FreeBSD
    // `e1000_check_mng_mode_pchlan`): drained.
    let mut io = Fake::new(
        &[
            (NIC_FWSM, 0x8040),
            (NIC_STATUS, I219_GIO_MASTER_ENABLED),
            (NIC_RCTL, NIC_EN),
        ],
        i219_follows,
    );
    assert_eq!(i219(&mut io), Ok(()));
    // iAMT manageability: firmware shares the MAC, nothing written.
    let mut io = Fake::new(&[(NIC_FWSM, 0x8044), (NIC_RCTL, NIC_EN)], i219_follows);
    assert_eq!(
        i219(&mut io),
        Err(Failure::FirmwareOwned("amt-manageability"))
    );
    assert!(io.writes.is_empty());
    // The mode bits without a valid firmware: not managed.
    let mut io = Fake::new(
        &[(NIC_FWSM, 0x0044), (NIC_STATUS, I219_GIO_MASTER_ENABLED)],
        i219_follows,
    );
    assert_eq!(i219(&mut io), Ok(()));
    // The master-enable status never clears: not drained.
    let mut io = Fake::new(
        &[(NIC_FWSM, 0x40), (NIC_STATUS, I219_GIO_MASTER_ENABLED)],
        idle,
    );
    assert_eq!(i219(&mut io), Err(Failure::Unconfirmed("master-drain")));
}

/// An enable bit that does not stay cleared.
fn sticky_rx(registers: &mut BTreeMap<u32, u32>, _: u32) {
    registers.insert(NIC_RCTL, NIC_EN);
}

#[test]
fn e1000_turns_rx_and_tx_off_and_reads_them_back() {
    let mut io = Fake::new(&[(NIC_RCTL, NIC_EN), (NIC_TCTL, NIC_EN)], idle);
    assert_eq!(e1000(&mut io), Ok(()));
    assert!(io.waited >= 10);
    let mut io = Fake::new(&[(NIC_RCTL, NIC_EN)], sticky_rx);
    assert_eq!(
        e1000(&mut io),
        Err(Failure::Unconfirmed("rx-tx-still-enabled"))
    );
}

#[test]
fn the_sequences_name_their_windows() {
    for sequence in [
        Sequence::NvmeDisable,
        Sequence::AhciPortStop,
        Sequence::I219Drain,
        Sequence::E1000RxTxOff,
    ] {
        let (bar, bytes) = sequence.window();
        assert!(bar <= 5 && bytes >= 0x1000, "{sequence:?}");
    }
    assert_eq!(Sequence::AhciPortStop.window(), (5, 0x1100));
    // The highest register each sequence touches is inside its window.
    assert!(u64::from(NVME_CSTS) < Sequence::NvmeDisable.window().1);
    assert!(u64::from(port(31)) < Sequence::AhciPortStop.window().1);
    assert!(u64::from(NIC_FWSM) < Sequence::I219Drain.window().1);
    assert!(u64::from(NIC_TCTL) < Sequence::E1000RxTxOff.window().1);
    // The two that are not register-generic never report idle from here.
    let mut io = Fake::new(&[], idle);
    for sequence in [Sequence::Rtl8125Stop, Sequence::XhciHandoffHalt] {
        assert_eq!(
            run(sequence, &mut io),
            Err(Failure::Unconfirmed("not-generic"))
        );
    }
}

/// Review R3 N3-a: every refusal a sequence makes before its first write
/// is made, identically and with nothing written, by `check`, which the
/// kernel runs before the `stopping` line. Where `check` passes, the
/// sequence writes.
#[test]
fn every_read_only_refusal_is_known_before_the_stopping_line() {
    let refusals: [(Sequence, &[(u32, u32)]); 7] = [
        (Sequence::NvmeDisable, &[(NVME_CAP, u32::MAX)]),
        (Sequence::NvmeDisable, &[(NVME_CSTS, 1 << 1)]),
        (Sequence::AhciPortStop, &[(AHCI_CAP2, u32::MAX)]),
        (Sequence::AhciPortStop, &[(AHCI_CAP2, 1), (AHCI_BOHC, 1)]),
        (Sequence::AhciPortStop, &[(AHCI_GHC, 0)]),
        (Sequence::I219Drain, &[(NIC_FWSM, 0x8044)]),
        (Sequence::E1000RxTxOff, &[(NIC_STATUS, u32::MAX)]),
    ];
    for (sequence, registers) in refusals {
        let mut checked = Fake::new(registers, idle);
        let mut ran = Fake::new(registers, idle);
        let answer = check(sequence, &mut checked);
        assert!(answer.is_err(), "{sequence:?} {registers:x?}");
        assert_eq!(answer, run(sequence, &mut ran), "{sequence:?}");
        assert!(checked.writes.is_empty());
        assert!(ran.writes.is_empty(), "{sequence:?} wrote before refusing");
    }
    let passing: [(Sequence, &[(u32, u32)]); 3] = [
        (Sequence::NvmeDisable, &[(NVME_CC, 1), (NVME_CSTS, 1)]),
        (
            Sequence::AhciPortStop,
            &[(AHCI_GHC, 1 << 31), (AHCI_PI, 1), (AHCI_PORT_CMD, AHCI_ST)],
        ),
        (Sequence::I219Drain, &[(NIC_FWSM, 0x8040)]),
    ];
    for (sequence, registers) in passing {
        let mut checked = Fake::new(registers, idle);
        assert_eq!(check(sequence, &mut checked), Ok(()), "{sequence:?}");
        assert!(checked.writes.is_empty());
        let mut ran = Fake::new(registers, idle);
        let _ = run(sequence, &mut ran);
        assert!(!ran.writes.is_empty(), "{sequence:?}");
    }
}

/// Codex r4 high 4: firmware left a command issued on port 1 (PxCI) or a
/// queued command active (PxSACT). The stop refuses before any write and
/// before the stopping line; CR and FR reaching zero after a stop would
/// not show the write completed.
#[test]
fn an_ahci_with_commands_outstanding_is_left_as_found() {
    for (offset, value) in [(0x138 + 0x80, 1u32), (0x134 + 0x80, 4)] {
        let registers = [
            (AHCI_GHC, AHCI_GHC_AE),
            (AHCI_PI, 0b11),
            (AHCI_PORT_CMD, AHCI_ST | AHCI_FRE),
            (AHCI_PORT_CMD + 0x80, AHCI_ST | AHCI_FRE | AHCI_CR),
            (offset, value),
        ];
        let mut checked = Fake::new(&registers, ahci_follows);
        assert_eq!(
            check(Sequence::AhciPortStop, &mut checked),
            Err(Failure::Unconfirmed("commands-pending"))
        );
        assert!(checked.writes.is_empty());
        let mut ran = Fake::new(&registers, ahci_follows);
        assert_eq!(
            ahci(&mut ran),
            Err(Failure::Unconfirmed("commands-pending"))
        );
        assert!(ran.writes.is_empty());
    }
}

/// Fatal status appears with the shutdown: the sample that reports
/// SHST=complete also carries CFS.
fn fatal_on_shutdown(registers: &mut BTreeMap<u32, u32>, _: u32) {
    let configuration = registers.get(&NVME_CC).copied().unwrap_or(0);
    let mut status = configuration & NVME_EN;
    if configuration & NVME_SHN_MASK != 0 {
        status |= NVME_SHST_COMPLETE | NVME_CFS;
    }
    registers.insert(NVME_CSTS, status);
}

/// Codex r5 high 4: a controller that turns fatal as its shutdown
/// completes is reported and not reset (CC.EN is never cleared).
#[test]
fn nvme_judges_the_whole_status_it_waited_for() {
    let mut io = Fake::new(
        &[(NVME_CAP, 2 << 24), (NVME_CC, 1), (NVME_CSTS, 1)],
        fatal_on_shutdown,
    );
    assert_eq!(nvme(&mut io), Err(Failure::Unconfirmed("controller-fatal")));
    assert_eq!(io.writes, [(NVME_CC, NVME_EN | NVME_SHN_NORMAL)]);
}

/// Codex r5 high 4: the selected NVMe's probe cleared Bus Master Enable
/// before reading the controller. The handoff shuts the controller down
/// with the bit as found and clears it only after; a shutdown that does
/// not complete, or a fatal controller, leaves it as found.
#[test]
fn a_selected_nvme_keeps_bus_access_until_it_is_shut_down() {
    let mut cleared = false;
    let mut io = Fake::new(
        &[(NVME_CAP, 2 << 24), (NVME_CC, 1), (NVME_CSTS, 1)],
        nvme_follows,
    );
    assert_eq!(nvme_handoff(&mut io, || cleared = true), Ok(()));
    assert!(cleared);
    assert_eq!(io.writes.len(), 2);
    for registers in [
        &[(NVME_CAP, 1 << 24), (NVME_CC, 1), (NVME_CSTS, 1)][..],
        &[(NVME_CAP, 1 << 24), (NVME_CC, 1), (NVME_CSTS, NVME_CFS)][..],
    ] {
        let mut cleared = false;
        let mut io = Fake::new(registers, idle);
        assert!(nvme_handoff(&mut io, || cleared = true).is_err());
        assert!(!cleared);
    }
}

/// Inherited with CC.EN=0 and CSTS.RDY=1: the disable completes with
/// RDY=0 and CFS=1 in the same sample.
fn fatal_on_disable(registers: &mut BTreeMap<u32, u32>, waited: u32) {
    if waited >= 1 {
        registers.insert(NVME_CSTS, NVME_CFS);
    }
}

/// Codex r6 finding 4: the sample that ends the final disable wait is
/// judged whole too. A fatal controller is refused and its Bus Master
/// Enable stays as found.
#[test]
fn nvme_refuses_a_fatal_sample_at_the_final_wait() {
    let mut io = Fake::new(
        &[(NVME_CAP, 2 << 24), (NVME_CC, 0), (NVME_CSTS, NVME_RDY)],
        fatal_on_disable,
    );
    assert_eq!(nvme(&mut io), Err(Failure::Unconfirmed("controller-fatal")));
    let mut cleared = false;
    let mut io = Fake::new(
        &[(NVME_CAP, 2 << 24), (NVME_CC, 0), (NVME_CSTS, NVME_RDY)],
        fatal_on_disable,
    );
    assert!(nvme_handoff(&mut io, || cleared = true).is_err());
    assert!(!cleared);
    assert!(io.writes.is_empty());
}

#[test]
fn an_intel_port_is_read_for_link_without_a_write() {
    for (status, up) in [(0x8008_0783, true), (0x8008_0781, false), (u32::MAX, false)] {
        let mut io = Fake::new(&[(0x8, status)], idle);
        assert_eq!(port_link(&mut io), up, "{status:#x}");
        assert!(io.writes.is_empty());
    }
}

#[test]
fn preference_reads_station_without_changing_the_device() {
    let wanted = [2, 1, 2, 3, 4, 5];
    for sequence in [Sequence::I219Drain, Sequence::E1000RxTxOff] {
        for (high, matched) in [(0x80000504, true), (0x0504, false), (0x80000505, false)] {
            let mut io = Fake::new(&[(0x5400, 0x03020102), (0x5404, high)], idle);
            assert_eq!(station_matches(sequence, &mut io, wanted), matched);
            assert!(io.writes.is_empty());
        }
    }
    use crate::rtl8125::{ADDR0, ADDR1, IDR0, IDR4};
    let mut io = Fake::new(
        &[(ADDR0, 0x03020102), (ADDR1, 0x0504), (IDR0, 2), (IDR4, 0)],
        idle,
    );
    assert!(station_matches(Sequence::Rtl8125Stop, &mut io, wanted));
    assert!(!station_matches(
        Sequence::Rtl8125Stop,
        &mut io,
        [2, 0, 0, 0, 0, 0]
    ));
    assert!(io.writes.is_empty());
}
