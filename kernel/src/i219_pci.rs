//! Intel PCH-integrated Ethernet (I217, I218, I219) identity, generation
//! table and admission, before any MMIO access.
//! Firmware must supply a 128 KiB BAR0; a function left asleep or with
//! memory decoding off is corrected by [`prepare`].

use core::fmt;

pub const VENDOR: u16 = 0x8086;
pub const REGISTER_BYTES: u64 = 128 * 1024;

/// What stands behind admitting a device ID. Neither tier is physical
/// evidence: no I219 has run this driver. A stronger tier is added only with
/// a retained physical result for that exact ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// The ID the register sequences were written for; its PCI identity comes
    /// from a retained machine inventory. No physical run.
    UnqualifiedTarget,
    /// Admitted for diagnosis and a bring-up attempt only because the
    /// reference driver gives it the same MAC type. No physical run and no
    /// inventory of a machine carrying it.
    UnqualifiedFamily,
}

impl Status {
    pub const fn name(self) -> &'static str {
        match self {
            Status::UnqualifiedTarget => "unqualified-target",
            Status::UnqualifiedFamily => "unqualified-family",
        }
    }
}

/// How a generation reaches the flash region that holds its NVM image
/// (e1000_init_nvm_params_ich8lan). Reads only: the driver never starts a
/// write or erase cycle through either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NvmAccess {
    /// `< e1000_pch_spt`: the flash registers are a separate memory BAR
    /// (configuration 0x14) with 16-bit status and control registers; the
    /// region's base and size come from its GFPREG register; cycles read
    /// one byte or one word.
    FlashBar,
    /// `>= e1000_pch_spt`: the flash registers sit in the LAN memory BAR
    /// at 0xe000 and take 32-bit accesses only; the size comes from the
    /// STRAP register; cycles read one doubleword.
    LanMemory,
}

impl NvmAccess {
    /// The `via=` token of the `I219 DIAG nvm` line.
    pub const fn name(self) -> &'static str {
        match self {
            NvmAccess::FlashBar => "flash-bar",
            NvmAccess::LanMemory => "lan-mem",
        }
    }
}

/// One PCH generation: the reference driver's MAC type and every way its
/// handling differs from the others. The driver consults this row and
/// nothing else to decide a generation-specific step; there is no MAC-type
/// conditional outside it. Each field cites the reference's condition.
#[derive(Debug, Eq, PartialEq)]
pub struct Generation {
    /// The `gen=` token of the diagnosis lines.
    pub name: &'static str,
    /// `e1000_set_mac_type`'s result for the row's device IDs.
    pub mac_type: &'static str,
    /// `>= e1000_pch_spt`: configuration register 0xe4 bit 8 reports a
    /// descriptor ring that must be flushed before reset, and the MULR fix
    /// is disabled (em_flush_desc_rings, FEXTNVM11).
    pub ring_flush_state: bool,
    /// `>= e1000_pch_spt`: inter-packet gap 12 at 10/100 full duplex.
    pub short_gap_at_full: bool,
    /// `>= e1000_pch_spt`: PHY 776.20 pointer gap by speed.
    pub pointer_gap: bool,
    /// `== e1000_pch_spt`: FEXTNVM6 K1-off follows PCIEANACFG.
    pub k1_off_mirror: bool,
    /// `== e1000_pch_spt`: IOSFPC and TARC0 transmit corruption errata.
    pub tx_dma_errata: bool,
    /// `== e1000_pch_spt`: wait before reading the PHY's link state.
    pub link_settle_ms: u32,
    /// Waits for firmware to undo ULP: 30, or 100 on `e1000_pch_cnp`.
    pub ulp_exit_waits: u32,
    /// `>= e1000_pch_tgp`: ungate the DMA clock (FFLT_DBG bit 12).
    pub dma_clock_ungate: bool,
    /// `>= e1000_pch_spt` or not: where the flash registers are and how
    /// wide a read cycle is.
    pub nvm: NvmAccess,
}

const fn generation(name: &'static str, mac_type: &'static str) -> Generation {
    // The common row: Sunrise Point and later without the SPT-only errata.
    Generation {
        name,
        mac_type,
        ring_flush_state: true,
        short_gap_at_full: true,
        pointer_gap: true,
        k1_off_mirror: false,
        tx_dma_errata: false,
        link_settle_ms: 0,
        ulp_exit_waits: 30,
        dma_clock_ungate: false,
        nvm: NvmAccess::LanMemory,
    }
}

pub const LPT: Generation = Generation {
    nvm: NvmAccess::FlashBar,
    ring_flush_state: false,
    short_gap_at_full: false,
    pointer_gap: false,
    ..generation("lpt", "e1000_pch_lpt")
};
pub const SPT: Generation = Generation {
    k1_off_mirror: true,
    tx_dma_errata: true,
    link_settle_ms: 50,
    ..generation("spt", "e1000_pch_spt")
};
pub const CNP: Generation = Generation {
    ulp_exit_waits: 100,
    ..generation("cnp", "e1000_pch_cnp")
};
pub const TGP: Generation = Generation {
    dma_clock_ungate: true,
    ..generation("tgp", "e1000_pch_tgp")
};
pub const ADP: Generation = Generation {
    dma_clock_ungate: true,
    ..generation("adp", "e1000_pch_adp")
};
pub const MTP: Generation = Generation {
    dma_clock_ungate: true,
    ..generation("mtp", "e1000_pch_mtp")
};
pub const PTP: Generation = Generation {
    dma_clock_ungate: true,
    ..generation("ptp", "e1000_pch_ptp")
};

pub const GENERATIONS: [&Generation; 7] = [&LPT, &SPT, &CNP, &TGP, &ADP, &MTP, &PTP];

/// One admitted device ID: its evidence tier, its generation, and the two
/// differences the reference keys on the device ID itself.
#[derive(Debug, Eq, PartialEq)]
pub struct Device {
    pub id: u16,
    pub status: Status,
    pub generation: &'static Generation,
    /// The part has the ULP low-power state. e1000_disable_ulp_lpt_lp
    /// returns at once for I217-LM/V and I218-LM2/V2.
    pub ulp: bool,
    /// e1000_k1_workaround_lpt_lp applies: I218-LM/V and I218-LM3/V3.
    pub k1_lpt_lp: bool,
}

const fn family(id: u16, generation: &'static Generation) -> Device {
    Device {
        id,
        status: Status::UnqualifiedFamily,
        generation,
        ulp: true,
        k1_lpt_lp: false,
    }
}
const fn no_ulp(id: u16) -> Device {
    Device {
        ulp: false,
        ..family(id, &LPT)
    }
}
const fn lpt_lp(id: u16) -> Device {
    Device {
        k1_lpt_lp: true,
        ..family(id, &LPT)
    }
}

/// The admitted device IDs, each with the MAC type `e1000_set_mac_type`
/// assigns it in the FreeBSD shared code at the revision named in `i219.rs`
/// (e1000_api.c, IDs from e1000_hw.h). None has run on hardware; all but
/// the one written-for target are admitted only because the reference
/// handles them with this table's differences and nothing else.
pub const DEVICES: [Device; 61] = [
    // Lynx Point: I217 and I218.
    no_ulp(0x153a), // I217-LM
    no_ulp(0x153b), // I217-V
    lpt_lp(0x155a), // I218-LM
    lpt_lp(0x1559), // I218-V
    no_ulp(0x15a0), // I218-LM (2)
    no_ulp(0x15a1), // I218-V (2)
    lpt_lp(0x15a2), // I218-LM (3)
    lpt_lp(0x15a3), // I218-V (3)
    // Sunrise Point, Lewisburg: I219.
    family(0x156f, &SPT), // I219-LM
    family(0x1570, &SPT), // I219-V
    Device {
        status: Status::UnqualifiedTarget,
        ..family(0x15b7, &SPT) // I219-LM (2), Sunrise Point-H
    },
    family(0x15b8, &SPT), // I219-V (2)
    family(0x15b9, &SPT), // I219-LM (3), Lewisburg
    family(0x15d7, &SPT), // I219-LM (4)
    family(0x15d8, &SPT), // I219-V (4)
    family(0x15e3, &SPT), // I219-LM (5)
    family(0x15d6, &SPT), // I219-V (5)
    family(0x0d53, &SPT), // I219-LM (12)
    family(0x0d55, &SPT), // I219-V (12)
    // Cannon Point, Ice Lake, Comet Lake.
    family(0x15bd, &CNP), // I219-LM (6)
    family(0x15be, &CNP), // I219-V (6)
    family(0x15bb, &CNP), // I219-LM (7)
    family(0x15bc, &CNP), // I219-V (7)
    family(0x15df, &CNP), // I219-LM (8)
    family(0x15e0, &CNP), // I219-V (8)
    family(0x15e1, &CNP), // I219-LM (9)
    family(0x15e2, &CNP), // I219-V (9)
    family(0x0d4e, &CNP), // I219-LM (10)
    family(0x0d4f, &CNP), // I219-V (10)
    family(0x0d4c, &CNP), // I219-LM (11)
    family(0x0d4d, &CNP), // I219-V (11)
    // Tiger Point.
    family(0x15fb, &TGP), // I219-LM (13)
    family(0x15fc, &TGP), // I219-V (13)
    family(0x15f9, &TGP), // I219-LM (14)
    family(0x15fa, &TGP), // I219-V (14)
    family(0x15f4, &TGP), // I219-LM (15)
    family(0x15f5, &TGP), // I219-V (15)
    // Alder Point, Raptor Point.
    family(0x1a1e, &ADP), // I219-LM (16)
    family(0x1a1f, &ADP), // I219-V (16)
    family(0x1a1c, &ADP), // I219-LM (17)
    family(0x1a1d, &ADP), // I219-V (17)
    family(0x550c, &ADP), // I219-LM (19)
    family(0x550d, &ADP), // I219-V (19)
    family(0x0dc7, &ADP), // I219-LM (22)
    family(0x0dc8, &ADP), // I219-V (22)
    family(0x0dc5, &ADP), // I219-LM (23)
    family(0x0dc6, &ADP), // I219-V (23)
    // Meteor Point.
    family(0x550a, &MTP), // I219-LM (18)
    family(0x550b, &MTP), // I219-V (18)
    family(0x550e, &MTP), // I219-LM (20)
    family(0x550f, &MTP), // I219-V (20)
    family(0x5510, &MTP), // I219-LM (21)
    family(0x5511, &MTP), // I219-V (21)
    // The reference's `e1000_pch_ptp` generation.
    family(0x57a0, &PTP), // I219-LM (24)
    family(0x57a1, &PTP), // I219-V (24)
    family(0x57b3, &PTP), // I219-LM (25)
    family(0x57b4, &PTP), // I219-V (25)
    family(0x57b5, &PTP), // I219-LM (26)
    family(0x57b6, &PTP), // I219-V (26)
    family(0x57b7, &PTP), // I219-LM (27)
    family(0x57b8, &PTP), // I219-V (27)
];

/// The one match function: the table row of an admitted `(vendor, device)`,
/// or `None`. Every other question about an ID is answered from the row.
pub fn device(vendor: u16, device: u16) -> Option<&'static Device> {
    if vendor != VENDOR {
        return None;
    }
    DEVICES.iter().find(|row| row.id == device)
}

/// [`device`] of configuration register 0 (`device << 16 | vendor`).
pub fn device_of(id: u32) -> Option<&'static Device> {
    device(id as u16, (id >> 16) as u16)
}

/// The evidence tier of an admitted `(vendor, device)`; `None` refuses.
pub fn status(vendor: u16, id: u16) -> Option<Status> {
    device(vendor, id).map(|row| row.status)
}

/// [`status`] of configuration register 0 (`device << 16 | vendor`).
pub fn status_of(id: u32) -> Option<Status> {
    status(id as u16, (id >> 16) as u16)
}

/// Bytes of the Lynx Point flash-register BAR this driver maps: the
/// registers it reads end at 0x14.
pub const FLASH_REGISTER_BYTES: u64 = 4096;

/// The Lynx Point flash-register BAR (configuration 0x14) as firmware
/// assigned it: a 32-bit memory BAR, page aligned, not zero and not all
/// ones. Reads only; like BAR0 it is never sized, and an unassigned one is
/// not given an address. `None` is the `FlashUnmapped` refusal of a board
/// whose PHY configuration has to come from the NVM.
pub fn flash_bar(mut read: impl FnMut(u8) -> u32) -> Option<u64> {
    let bar = read(0x14);
    let memory_32 = bar & 7 == 0;
    let address = bar & !0xf;
    (memory_32 && address != 0 && address != 0xffff_fff0 && address & 0xfff == 0)
        .then_some(u64::from(address))
}

/// Configuration words an operator needs beside a refusal. Reads only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    pub id: u32,
    pub command_status: u32,
    pub class_revision: u32,
    pub bar0: u32,
    pub subsystem: u32,
}

impl Config {
    pub fn read(mut read: impl FnMut(u8) -> u32) -> Self {
        Self {
            id: read(0),
            command_status: read(4),
            class_revision: read(8),
            bar0: read(0x10),
            subsystem: read(0x2c),
        }
    }

    /// The identity line and the `I219 DIAG pci` line (docs/hardware/INTEL-PCH-ETHERNET.md).
    pub fn write_lines(&self, out: &mut impl fmt::Write) -> fmt::Result {
        match device_of(self.id) {
            Some(row) => writeln!(
                out,
                "I219 device={:04x} status={} gen={} mac={}",
                row.id,
                row.status.name(),
                row.generation.name,
                row.generation.mac_type
            )?,
            None => writeln!(out, "I219 device={:04x} status=refused-id", self.id >> 16)?,
        }
        writeln!(
            out,
            "I219 DIAG pci id={:04x}:{:04x} sub={:04x}:{:04x} rev={:02x} cmd={:04x} sts={:04x}",
            self.id as u16,
            self.id >> 16,
            self.subsystem as u16,
            self.subsystem >> 16,
            self.class_revision as u8,
            self.command_status as u16,
            self.command_status >> 16
        )?;
        writeln!(
            out,
            "I219 DIAG pci class={:06x} bar0={:08x}",
            self.class_revision >> 8,
            self.bar0
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Identity,
    Class,
    Header,
    MemoryDecode,
    Bar,
    Capabilities,
    PowerState,
    InterruptMode,
    /// Configuration 0xe4 reports a descriptor-ring flush pending on a
    /// generation with that state, the kernel cannot arm the function for
    /// the flush, and admission would have had to write (wake the
    /// function or turn decoding on). Refused before that write: the
    /// bring-up would refuse the flush anyway, and the function is left as
    /// found.
    FlushPending,
}

/// What [`survey`] found, beside what it refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Survey {
    bar: u32,
    /// Offset of the power-management control/status register.
    pmcsr_at: u8,
    pmcsr: u32,
}

/// Capability links are untrusted register data: aligned, bounded, no loops.
/// BAR sizing is deliberately absent: writing all ones can affect a live device.
/// Reads only. `strict` also refuses the two states [`prepare`] can correct,
/// at the points the checks have always been made.
fn survey(read: &mut impl FnMut(u8) -> u32, strict: bool) -> Result<Survey, Refusal> {
    if status_of(read(0)).is_none() {
        return Err(Refusal::Identity);
    }
    if read(8) >> 8 != 0x020000 {
        return Err(Refusal::Class);
    }
    if (read(0x0c) >> 16) & 0x7f != 0 {
        return Err(Refusal::Header);
    }
    let command_status = read(4);
    if strict && command_status & 2 == 0 {
        return Err(Refusal::MemoryDecode);
    }
    let bar = read(0x10);
    // The PCH function has a 32-bit non-prefetchable 128 KiB BAR. A BAR that
    // firmware left unassigned stays refused: this kernel has no resource
    // allocator to choose an address for it.
    if bar == 0 || bar == u32::MAX || bar & 0x1ffff != 0 {
        return Err(Refusal::Bar);
    }
    if command_status & (1 << 20) == 0 {
        return Err(Refusal::Capabilities);
    }
    let mut offset = (read(0x34) & 0xff) as u8;
    let mut seen = 0u64;
    let mut pm = None;
    while offset != 0 {
        if offset < 0x40 || offset & 3 != 0 {
            return Err(Refusal::Capabilities);
        }
        let bit = 1u64 << (offset / 4);
        if seen & bit != 0 {
            return Err(Refusal::Capabilities);
        }
        seen |= bit;
        let header = read(offset);
        match header as u8 {
            1 => {
                if pm.is_some() || offset > 0xf8 {
                    return Err(Refusal::Capabilities);
                }
                let pmcsr = read(offset + 4);
                if strict && pmcsr & 3 != 0 {
                    return Err(Refusal::PowerState);
                }
                pm = Some((offset + 4, pmcsr));
            }
            5 if header & (1 << 16) != 0 => return Err(Refusal::InterruptMode),
            0x11 if header & (1 << 31) != 0 => return Err(Refusal::InterruptMode),
            0xff => return Err(Refusal::Capabilities),
            _ => {}
        }
        offset = (header >> 8) as u8;
    }
    let (pmcsr_at, pmcsr) = pm.ok_or(Refusal::Capabilities)?;
    Ok(Survey {
        bar,
        pmcsr_at,
        pmcsr,
    })
}

/// The register BAR of a function that needs no correction: memory decoding
/// on and power state D0. Reads only.
pub fn admit(mut read: impl FnMut(u8) -> u32) -> Result<u64, Refusal> {
    survey(&mut read, true).map(|found| u64::from(found.bar))
}

/// The configuration writes [`prepare`] performed, for the line printed
/// after it (whatever its result).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Prepared {
    /// The power state left (1..=3) and the PMCSR value found.
    pub woke: Option<(u8, u16)>,
    /// The transition to D0 reset the function and BAR0 was written back.
    pub bar_restored: bool,
    /// The same for the Lynx Point flash-register BAR (configuration 0x14).
    pub flash_restored: bool,
    pub decode_enabled: bool,
}

impl Prepared {
    pub fn write_line(&self, out: &mut impl fmt::Write) -> fmt::Result {
        out.write_str("I219 DIAG pci fix")?;
        if *self == Self::default() {
            return out.write_str(" none\n");
        }
        if let Some((state, pmcsr)) = self.woke {
            write!(out, " power=d{state}>d0 pmcsr={pmcsr:04x}")?;
        }
        if self.bar_restored {
            out.write_str(" bar0=restored")?;
        }
        if self.flash_restored {
            out.write_str(" flash=restored")?;
        }
        if self.decode_enabled {
            out.write_str(" decode=on")?;
        }
        out.write_str("\n")
    }
}

/// Admission that corrects what configuration accesses can correct, in this
/// order and with no other write:
///
/// 1. A function in D1, D2 or D3hot is returned to D0 (PMCSR bits 1:0
///    cleared, PME status written as zero so it is not acknowledged), then
///    the 10 ms the PCI power-management specification requires after
///    D3hot, then the state is read back. A function without No_Soft_Reset
///    comes back with its configuration reset: BAR0 is written back with
///    the value read before the transition and verified, and so is the
///    flash-register BAR (configuration 0x14) on a generation whose NVM is
///    behind it (Lynx Point), where the bring-up may need the NVM.
/// 2. Memory decoding is turned on if it is off, in one command write that
///    is read back. Bus mastering is left as found: with an engine firmware
///    left running, the MAC's own master-disable handshake must come first,
///    and the caller clears the PCI bit after the reset (or on any failure).
///
/// Everything else is decided by reads before the first write, and a
/// function that then still does not pass [`admit`] is refused.
///
/// `flush_armable`: the kernel could arm this function for a
/// descriptor-ring flush (`i219::flush_may_arm` of its DMA standing). When
/// it could not, a pending flush (configuration 0xe4 bit 8, on a
/// generation with that state) is `FlushPending` before any write if a
/// correction would be needed; a function needing none is left to the
/// bring-up, which refuses the flush by reads too (and lets a pending
/// state with an empty transmit ring through, as the reference).
pub fn prepare(
    mut read: impl FnMut(u8) -> u32,
    mut write: impl FnMut(u8, u32),
    mut delay_ms: impl FnMut(u32) -> bool,
    flush_armable: bool,
    done: &mut Prepared,
) -> Result<u64, Refusal> {
    *done = Prepared::default();
    let found = survey(&mut read, false)?;
    let state = (found.pmcsr & 3) as u8;
    let corrects = state != 0 || read(4) & 2 == 0;
    if corrects
        && !flush_armable
        && device_of(read(0)).is_some_and(|row| row.generation.ring_flush_state)
        && read(0xe4) & 0x100 != 0
        && !cfg!(absd_mutant_i219_admission_despite_pending_flush)
    {
        return Err(Refusal::FlushPending);
    }
    if state != 0 {
        // Read before the transition, like BAR0: the generation's NVM
        // access is decided by the identity `survey` admitted.
        let flash = device_of(read(0))
            .is_some_and(|row| row.generation.nvm == NvmAccess::FlashBar)
            .then(|| read(0x14));
        done.woke = Some((state, found.pmcsr as u16));
        write(found.pmcsr_at, found.pmcsr & 0x7ffc);
        if !cfg!(absd_mutant_i219_d0_without_delay) && !delay_ms(10) {
            return Err(Refusal::PowerState);
        }
        if read(found.pmcsr_at) & 3 != 0 {
            return Err(Refusal::PowerState);
        }
        if read(0x10) != found.bar {
            done.bar_restored = true;
            write(0x10, found.bar);
            if read(0x10) != found.bar {
                return Err(Refusal::Bar);
            }
        }
        if let Some(flash) = flash
            && read(0x14) != flash
            && !cfg!(absd_mutant_i219_flash_bar_not_restored)
        {
            done.flash_restored = true;
            write(0x14, flash);
            if read(0x14) != flash {
                return Err(Refusal::Bar);
            }
        }
    }
    let command = read(4) as u16;
    if command & 2 == 0 {
        done.decode_enabled = true;
        // The upper half is the status register: write zeros to its RW1C bits.
        write(4, u32::from(command | 2));
        if read(4) & 2 == 0 {
            return Err(Refusal::MemoryDecode);
        }
    }
    admit(read)
}

/// Clears PCI bus mastering with configuration accesses only, and reports
/// whether the command register then shows it clear. Every failed bring-up
/// ends here: the function can no longer reach memory whatever state its
/// registers were left in.
pub fn fence(mut read: impl FnMut(u8) -> u32, mut write: impl FnMut(u8, u32)) -> bool {
    let command = read(4) as u16;
    if command & 4 != 0 && !cfg!(absd_mutant_i219_failure_keeps_master) {
        // The upper half is the status register: write zeros to its RW1C bits.
        write(4, u32::from(command & !4));
    }
    read(4) & 4 == 0
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    /// The flash BAR is taken only as firmware assigned it.
    #[test]
    fn the_flash_bar_is_admitted_only_when_assigned_memory_and_page_aligned() {
        let bar = |value: u32| {
            flash_bar(|offset| {
                assert_eq!(offset, 0x14);
                value
            })
        };
        assert_eq!(bar(0xf712_0000), Some(0xf712_0000));
        assert_eq!(bar(0xf712_0008), Some(0xf712_0000)); // prefetchable flag
        for refused in [
            0,
            0xffff_ffff,
            0xffff_fff0,
            0x0000_e001, // I/O space
            0xf712_0004, // 64-bit type
            0xf712_0800, // not page aligned
        ] {
            assert_eq!(bar(refused), None, "{refused:08x}");
        }
    }

    /// Generation table: only Lynx Point uses the separate flash BAR; every
    /// later row reads the NVM through LAN memory.
    #[test]
    fn nvm_access_is_the_flash_bar_on_lynx_point_and_lan_memory_after_it() {
        for generation in GENERATIONS {
            assert_eq!(
                generation.nvm,
                if generation.name == "lpt" {
                    NvmAccess::FlashBar
                } else {
                    NvmAccess::LanMemory
                },
                "{}",
                generation.name
            );
            // The reference changes both at `e1000_pch_spt`.
            assert_eq!(
                generation.nvm == NvmAccess::LanMemory,
                generation.ring_flush_state
            );
        }
    }

    #[test]
    fn the_fence_clears_bus_mastering_and_reports_a_stuck_bit() {
        use core::cell::Cell;
        // Firmware left decode, bus mastering and SERR on; status has RW1C bits.
        let command = Cell::new(0x0290_0107u32);
        let writes = Cell::new(0);
        assert!(fence(
            |offset| {
                assert_eq!(offset, 4);
                command.get()
            },
            |offset, value| {
                assert_eq!((offset, value), (4, 0x0103));
                writes.set(writes.get() + 1);
                command.set(command.get() & 0xffff_0000 | value);
            }
        ));
        assert_eq!((writes.get(), command.get() & 4), (1, 0));
        // Already clear: no configuration write at all.
        assert!(fence(|_| 0x0010_0003, |_, _| panic!("write")));
        // A bit that will not clear is reported, not assumed.
        assert!(!fence(|_| 0x0010_0007, |_, _| {}));
    }

    fn config() -> [u32; 64] {
        let mut c = [0; 64];
        c[0] = 0x15b78086;
        c[1] = (1 << 20) | 2;
        c[2] = 0x02000031;
        c[4] = 0xf7000000;
        c[0x34 / 4] = 0xc8;
        c[0xc8 / 4] = 1;
        c
    }

    fn check(c: [u32; 64]) -> Result<u64, Refusal> {
        admit(|offset| c[usize::from(offset / 4)])
    }

    /// A function model for [`prepare`]: a configuration image, whether a
    /// D3hot to D0 transition resets it (No_Soft_Reset clear), and a log.
    struct Function {
        c: core::cell::RefCell<[u32; 64]>,
        soft_reset: bool,
        wakes: bool,
        log: core::cell::RefCell<std::vec::Vec<(char, u8, u32)>>,
    }

    impl Function {
        fn new(c: [u32; 64]) -> Self {
            Self {
                c: core::cell::RefCell::new(c),
                soft_reset: false,
                wakes: true,
                log: core::cell::RefCell::new(std::vec::Vec::new()),
            }
        }
        fn write(&self, offset: u8, value: u32) {
            self.log.borrow_mut().push(('w', offset, value));
            let mut c = self.c.borrow_mut();
            let index = usize::from(offset / 4);
            match offset {
                4 => c[1] = c[1] & 0xffff_0000 | value & 0xffff,
                0xcc => {
                    let leaving = c[index] & 3 != 0 && value & 3 == 0;
                    if self.wakes {
                        c[index] = value;
                    }
                    if leaving && self.wakes && self.soft_reset {
                        c[1] &= 0xffff_0000;
                        c[4] = 0;
                        c[5] = 0;
                    }
                }
                _ => c[index] = value,
            }
        }
        fn run(&self, done: &mut Prepared) -> Result<u64, Refusal> {
            self.run_armable(false, done)
        }
        fn run_armable(&self, armable: bool, done: &mut Prepared) -> Result<u64, Refusal> {
            prepare(
                |offset| self.c.borrow()[usize::from(offset / 4)],
                |offset, value| self.write(offset, value),
                |ms| {
                    self.log.borrow_mut().push(('d', 0, ms));
                    true
                },
                armable,
                done,
            )
        }
        fn log(&self) -> std::vec::Vec<(char, u8, u32)> {
            self.log.borrow().clone()
        }
    }

    fn fix_line(done: &Prepared) -> std::string::String {
        let mut text = std::string::String::new();
        done.write_line(&mut text).unwrap();
        text
    }

    #[test]
    fn a_function_as_the_driver_needs_it_gets_no_configuration_write() {
        let function = Function::new(config());
        let mut done = Prepared::default();
        assert_eq!(function.run(&mut done), Ok(0xf700_0000));
        assert!(function.log().is_empty());
        assert_eq!(fix_line(&done), "I219 DIAG pci fix none\n");
    }

    #[test]
    fn decode_off_is_corrected_in_one_command_write_and_bus_master_kept() {
        for (command, value) in [(0x0100u32, 0x0102), (0x0004, 0x0006)] {
            let mut c = config();
            c[1] = 0x0290_0000 | (1 << 20) | command;
            let function = Function::new(c);
            let mut done = Prepared::default();
            assert_eq!(function.run(&mut done), Ok(0xf700_0000));
            assert_eq!(function.log(), [('w', 4, value)]);
            assert_eq!(fix_line(&done), "I219 DIAG pci fix decode=on\n");
        }
        // Bus mastering as firmware left it is not this function's to change.
        let mut c = config();
        c[1] |= 4;
        let function = Function::new(c);
        assert_eq!(function.run(&mut Prepared::default()), Ok(0xf700_0000));
        assert!(function.log().is_empty());
        // A command register that does not take the write is refused.
        let mut c = config();
        c[1] &= !2;
        let mut done = Prepared::default();
        let stuck = prepare(
            |offset| c[usize::from(offset / 4)],
            |_, _| {},
            |_| true,
            false,
            &mut done,
        );
        assert_eq!(stuck, Err(Refusal::MemoryDecode));
    }

    #[test]
    fn a_sleeping_function_is_woken_waited_for_and_read_back() {
        for state in 1..=3u32 {
            let mut c = config();
            c[0xcc / 4] = 0x8108 | state; // PME status, PME enable, no-soft-reset
            let function = Function::new(c);
            let mut done = Prepared::default();
            assert_eq!(function.run(&mut done), Ok(0xf700_0000));
            // PME status is written as zero (not acknowledged); enable kept.
            assert_eq!(function.log(), [('w', 0xcc, 0x0108), ('d', 0, 10)]);
            assert_eq!(
                fix_line(&done),
                std::format!(
                    "I219 DIAG pci fix power=d{state}>d0 pmcsr=810{:x}\n",
                    8 | state
                )
            );
        }
    }

    /// Without No_Soft_Reset the transition resets the function: BAR0 and
    /// the command register read zero. The address read before the
    /// transition is written back and decoding turned on again, in order.
    #[test]
    fn a_function_reset_by_waking_gets_its_bar_back_before_decode() {
        let mut c = config();
        c[0xcc / 4] = 3;
        let mut function = Function::new(c);
        function.soft_reset = true;
        let mut done = Prepared::default();
        assert_eq!(function.run(&mut done), Ok(0xf700_0000));
        assert_eq!(
            function.log(),
            [
                ('w', 0xcc, 0),
                ('d', 0, 10),
                ('w', 0x10, 0xf700_0000),
                ('w', 4, 2),
            ]
        );
        assert_eq!(
            fix_line(&done),
            "I219 DIAG pci fix power=d3>d0 pmcsr=0003 bar0=restored decode=on\n"
        );
        assert!(fix_line(&done).len() <= 81);
    }

    /// Review finding 7: on Lynx Point the NVM is behind the flash-register
    /// BAR, first consulted after admission. A wake that resets the
    /// function gets that BAR back too, after BAR0 and before decode, and
    /// one that will not take it is refused. Other generations reach the
    /// NVM through BAR0 and their 0x14 is not touched.
    #[test]
    fn a_lynx_point_function_reset_by_waking_gets_its_flash_bar_back() {
        let mut c = config();
        c[0] = 0x153a_8086;
        c[5] = 0xf710_0000;
        c[0xcc / 4] = 3;
        let mut function = Function::new(c);
        function.soft_reset = true;
        let mut done = Prepared::default();
        assert_eq!(function.run(&mut done), Ok(0xf700_0000));
        assert_eq!(
            function.log(),
            [
                ('w', 0xcc, 0),
                ('d', 0, 10),
                ('w', 0x10, 0xf700_0000),
                ('w', 0x14, 0xf710_0000),
                ('w', 4, 2),
            ]
        );
        assert_eq!(function.c.borrow()[5], 0xf710_0000);
        assert_eq!(
            fix_line(&done),
            "I219 DIAG pci fix power=d3>d0 pmcsr=0003 bar0=restored flash=restored decode=on\n"
        );
        assert!(fix_line(&done).len() <= 81);
        // Kept by the transition (No_Soft_Reset): nothing written back.
        let mut c = config();
        c[0] = 0x153a_8086;
        c[5] = 0xf710_0000;
        c[0xcc / 4] = 0x0b;
        let function = Function::new(c);
        assert_eq!(function.run(&mut Prepared::default()), Ok(0xf700_0000));
        assert_eq!(function.log(), [('w', 0xcc, 0x08), ('d', 0, 10)]);
        // Sunrise Point: the NVM is behind BAR0; 0x14 is not restored.
        let mut c = config();
        c[5] = 0xf710_0000;
        c[0xcc / 4] = 3;
        let mut function = Function::new(c);
        function.soft_reset = true;
        assert_eq!(function.run(&mut Prepared::default()), Ok(0xf700_0000));
        assert!(!function.log().iter().any(|(_, offset, _)| *offset == 0x14));
        // A flash BAR that does not take the write back is refused.
        let mut c = config();
        c[0] = 0x153a_8086;
        c[5] = 0xf710_0000;
        c[0xcc / 4] = 3;
        let reset = core::cell::Cell::new(false);
        let image = core::cell::RefCell::new(c);
        let refused = prepare(
            |offset| image.borrow()[usize::from(offset / 4)],
            |offset, value| {
                let mut c = image.borrow_mut();
                match offset {
                    0xcc => {
                        c[0xcc / 4] = value;
                        c[4] = 0;
                        c[5] = 0;
                        reset.set(true);
                    }
                    0x14 => {}
                    _ => c[usize::from(offset / 4)] = value,
                }
            },
            |_| true,
            false,
            &mut Prepared::default(),
        );
        assert!(reset.get());
        assert_eq!(refused, Err(Refusal::Bar));
    }

    /// Review finding 6: a pending flush the kernel cannot arm for is
    /// refused before admission's first write, whatever that write would
    /// have been; armable, or on Lynx Point (no such state), or with
    /// nothing to correct, admission is as before.
    #[test]
    fn a_pending_flush_that_cannot_be_armed_gets_no_admission_write() {
        let pending = |c: &mut [u32; 64]| c[0xe4 / 4] = 0x100;
        for (case, correct) in [
            (
                "asleep",
                (|c: &mut [u32; 64]| c[0xcc / 4] = 3) as fn(&mut [u32; 64]),
            ),
            ("decode off", |c: &mut [u32; 64]| c[1] &= !2),
        ] {
            let mut c = config();
            correct(&mut c);
            pending(&mut c);
            let function = Function::new(c);
            let mut done = Prepared::default();
            assert_eq!(
                function.run(&mut done),
                Err(Refusal::FlushPending),
                "{case}"
            );
            assert!(function.log().is_empty(), "{case}");
            assert_eq!(done, Prepared::default(), "{case}");
            // Armable: corrected as before.
            let function = Function::new(c);
            assert_eq!(
                function.run_armable(true, &mut Prepared::default()),
                Ok(0xf700_0000),
                "{case}"
            );
            assert!(!function.log().is_empty(), "{case}");
            // Lynx Point has no pending state: corrected as before.
            c[0] = 0x153a_8086;
            let function = Function::new(c);
            assert_eq!(
                function.run(&mut Prepared::default()),
                Ok(0xf700_0000),
                "{case}"
            );
            assert!(!function.log().is_empty(), "{case}");
        }
        // Nothing to correct: no write either way; the bring-up decides.
        let mut c = config();
        pending(&mut c);
        let function = Function::new(c);
        assert_eq!(function.run(&mut Prepared::default()), Ok(0xf700_0000));
        assert!(function.log().is_empty());
    }

    #[test]
    fn a_function_that_will_not_wake_or_a_dead_clock_is_refused() {
        let mut c = config();
        c[0xcc / 4] = 3;
        let mut function = Function::new(c);
        function.wakes = false;
        let mut done = Prepared::default();
        assert_eq!(function.run(&mut done), Err(Refusal::PowerState));
        assert_eq!(function.log(), [('w', 0xcc, 0), ('d', 0, 10)]);
        assert_eq!(done.woke, Some((3, 3)));
        // No measured delay: refused after the one write, nothing further.
        let function = Function::new(c);
        let mut writes = 0;
        let refused = prepare(
            |offset| function.c.borrow()[usize::from(offset / 4)],
            |offset, value| {
                writes += 1;
                function.write(offset, value)
            },
            |_| false,
            false,
            &mut done,
        );
        assert_eq!((refused, writes), (Err(Refusal::PowerState), 1));
    }

    /// Everything `prepare` cannot correct is refused by reads alone, before
    /// its first write, even when a correctable state is also present.
    #[test]
    fn uncorrectable_states_are_refused_before_any_configuration_write() {
        type Break = fn(&mut [u32; 64]);
        let cases: [(Break, Refusal); 7] = [
            (|c| c[0] = 0x1502_8086, Refusal::Identity),
            (|c| c[2] = 0x0108_0000, Refusal::Class),
            (|c| c[3] = 1 << 16, Refusal::Header),
            (|c| c[4] = 0, Refusal::Bar),
            (|c| c[4] = u32::MAX, Refusal::Bar),
            (
                |c| {
                    c[0xc8 / 4] |= 0xd0 << 8;
                    c[0xd0 / 4] = 0x0001_0005;
                },
                Refusal::InterruptMode,
            ),
            (|c| c[0x34 / 4] = 0, Refusal::Capabilities),
        ];
        for (index, (broken, refusal)) in cases.into_iter().enumerate() {
            let mut c = config();
            c[1] &= !2;
            c[0xcc / 4] = 3;
            broken(&mut c);
            let function = Function::new(c);
            let mut done = Prepared::default();
            assert_eq!(function.run(&mut done), Err(refusal), "{index}");
            assert!(function.log().is_empty(), "{index}");
            assert_eq!(done, Prepared::default());
        }
    }

    #[test]
    fn exact_identity_and_resource_requirements() {
        assert_eq!(check(config()), Ok(0xf7000000));
        for bar in [0, u32::MAX, 0xf7000001, 0xf7000004, 0xf7000008, 0xf7001000] {
            let mut c = config();
            c[4] = bar;
            assert_eq!(check(c), Err(Refusal::Bar));
        }
        let mut c = config();
        c[2] = 0x01080000;
        assert_eq!(check(c), Err(Refusal::Class));
        let mut c = config();
        c[3] = 1 << 16;
        assert_eq!(check(c), Err(Refusal::Header));
        let mut c = config();
        c[1] &= !2;
        assert_eq!(check(c), Err(Refusal::MemoryDecode));
    }

    /// The reference's `e1000_set_mac_type` table at the pinned revision,
    /// written out independently of `DEVICES`.
    const REFERENCE: [(&str, &[u16]); 7] = [
        (
            "e1000_pch_lpt",
            &[
                0x153a, 0x153b, 0x155a, 0x1559, 0x15a0, 0x15a1, 0x15a2, 0x15a3,
            ],
        ),
        (
            "e1000_pch_spt",
            &[
                0x156f, 0x1570, 0x15b7, 0x15b8, 0x15b9, 0x15d7, 0x15d8, 0x15e3, 0x15d6, 0x0d53,
                0x0d55,
            ],
        ),
        (
            "e1000_pch_cnp",
            &[
                0x15bd, 0x15be, 0x15bb, 0x15bc, 0x15df, 0x15e0, 0x15e1, 0x15e2, 0x0d4e, 0x0d4f,
                0x0d4c, 0x0d4d,
            ],
        ),
        (
            "e1000_pch_tgp",
            &[0x15fb, 0x15fc, 0x15f9, 0x15fa, 0x15f4, 0x15f5],
        ),
        (
            "e1000_pch_adp",
            &[
                0x1a1e, 0x1a1f, 0x1a1c, 0x1a1d, 0x550c, 0x550d, 0x0dc7, 0x0dc8, 0x0dc5, 0x0dc6,
            ],
        ),
        (
            "e1000_pch_mtp",
            &[0x550a, 0x550b, 0x550e, 0x550f, 0x5510, 0x5511],
        ),
        (
            "e1000_pch_ptp",
            &[
                0x57a0, 0x57a1, 0x57b3, 0x57b4, 0x57b5, 0x57b6, 0x57b7, 0x57b8,
            ],
        ),
    ];

    #[test]
    fn every_listed_id_is_admitted_with_its_tier_and_reference_mac_type() {
        let mut listed = 0;
        for (mac_type, ids) in REFERENCE {
            for &id in ids {
                listed += 1;
                let mut c = config();
                c[0] = u32::from(id) << 16 | 0x8086;
                assert_eq!(check(c), Ok(0xf7000000), "{id:04x}");
                let row = device(0x8086, id).unwrap();
                assert_eq!(row.generation.mac_type, mac_type, "{id:04x}");
                let expected = if id == 0x15b7 {
                    Status::UnqualifiedTarget
                } else {
                    Status::UnqualifiedFamily
                };
                assert_eq!(status(0x8086, id), Some(expected), "{id:04x}");
                assert_eq!(status_of(c[0]), Some(expected));
                assert_eq!(device_of(c[0]), Some(row));
                // No tier claims physical evidence.
                assert!(row.status.name().starts_with("unqualified-"));
            }
        }
        // Nothing is admitted that the reference table does not name, and
        // no ID is listed twice.
        assert_eq!(listed, DEVICES.len());
        for (index, row) in DEVICES.iter().enumerate() {
            assert!(DEVICES[..index].iter().all(|other| other.id != row.id));
        }
    }

    /// Each generation differs from the common row only as the reference's
    /// conditions say, and the device-keyed differences sit on exactly the
    /// reference's IDs.
    #[test]
    fn the_generation_rows_are_the_reference_conditions() {
        for row in GENERATIONS {
            let spt_on = !core::ptr::eq(row, &LPT);
            let spt_only = core::ptr::eq(row, &SPT);
            assert_eq!(row.ring_flush_state, spt_on, "{}", row.name);
            assert_eq!(row.short_gap_at_full, spt_on, "{}", row.name);
            assert_eq!(row.pointer_gap, spt_on, "{}", row.name);
            assert_eq!(row.k1_off_mirror, spt_only, "{}", row.name);
            assert_eq!(row.tx_dma_errata, spt_only, "{}", row.name);
            assert_eq!(row.link_settle_ms, if spt_only { 50 } else { 0 });
            assert_eq!(
                row.ulp_exit_waits,
                if core::ptr::eq(row, &CNP) { 100 } else { 30 }
            );
            assert_eq!(
                row.dma_clock_ungate,
                ["tgp", "adp", "mtp", "ptp"].contains(&row.name),
                "{}",
                row.name
            );
            assert_eq!(row.mac_type, std::format!("e1000_pch_{}", row.name));
        }
        for row in &DEVICES {
            assert_eq!(
                row.ulp,
                ![0x153a, 0x153b, 0x15a0, 0x15a1].contains(&row.id),
                "{:04x}",
                row.id
            );
            assert_eq!(
                row.k1_lpt_lp,
                [0x155a, 0x1559, 0x15a2, 0x15a3].contains(&row.id),
                "{:04x}",
                row.id
            );
            assert!(
                GENERATIONS
                    .iter()
                    .any(|g| core::ptr::eq(*g, row.generation))
            );
        }
    }

    #[test]
    fn near_miss_ids_are_refused_before_any_other_read() {
        for id in [
            0xffffffffu32,
            0x100e8086, // 82540EM
            0x10d38086, // 82574L
            0x15028086, // 82579LM: e1000_pch2lan, an older family
            0x10ea8086, // 82577LM: e1000_pchlan
            0x15f28086, // I225-LM: another driver family
            0x156e8086,
            0x15718086,
            0x15b68086,
            0x15d98086,
            0x15b71234, // listed device word, foreign vendor
            0x15d717aa,
            0x808615d7, // words swapped
        ] {
            let mut c = config();
            c[0] = id;
            let mut reads = 0;
            let result = admit(|offset| {
                reads += 1;
                c[usize::from(offset / 4)]
            });
            assert_eq!(result, Err(Refusal::Identity), "{id:08x}");
            assert_eq!(reads, 1, "{id:08x}");
            assert_eq!(status_of(id), None, "{id:08x}");
        }
    }

    #[test]
    fn config_lines_are_fixed_format_and_name_the_tier() {
        extern crate std;
        use std::string::String;
        let mut c = config();
        c[0] = 0x15d78086;
        c[1] = 0x0010_0406;
        c[2] = 0x02000021;
        c[0x2c / 4] = 0xabcd17aa;
        let seen = Config::read(|offset| c[usize::from(offset / 4)]);
        let mut text = String::new();
        seen.write_lines(&mut text).unwrap();
        assert_eq!(
            text,
            "I219 device=15d7 status=unqualified-family gen=spt mac=e1000_pch_spt\n\
             I219 DIAG pci id=8086:15d7 sub=17aa:abcd rev=21 cmd=0406 sts=0010\n\
             I219 DIAG pci class=020000 bar0=f7000000\n"
        );
        assert!(text.lines().all(|line| line.len() <= 80));
        c[0] = 0x15b78086;
        let mut text = String::new();
        Config::read(|offset| c[usize::from(offset / 4)])
            .write_lines(&mut text)
            .unwrap();
        assert!(
            text.starts_with(
                "I219 device=15b7 status=unqualified-target gen=spt mac=e1000_pch_spt\n"
            )
        );
        // Every admitted ID names the generation selected for it, and an
        // unlisted one names none.
        for row in &DEVICES {
            c[0] = u32::from(row.id) << 16 | 0x8086;
            let mut text = String::new();
            Config::read(|offset| c[usize::from(offset / 4)])
                .write_lines(&mut text)
                .unwrap();
            let first = text.lines().next().unwrap();
            assert_eq!(
                first,
                std::format!(
                    "I219 device={:04x} status={} gen={} mac={}",
                    row.id,
                    row.status.name(),
                    row.generation.name,
                    row.generation.mac_type
                )
            );
            assert!(first.len() <= 80);
        }
        c[0] = 0x1502_8086;
        let mut text = String::new();
        Config::read(|offset| c[usize::from(offset / 4)])
            .write_lines(&mut text)
            .unwrap();
        assert!(text.starts_with("I219 device=1502 status=refused-id\n"));
    }

    #[test]
    fn firmware_power_interrupt_and_capability_refusals() {
        for state in 1..=3 {
            let mut c = config();
            c[0xcc / 4] = state;
            assert_eq!(check(c), Err(Refusal::PowerState));
        }
        for header in [0x00010005, 0x80000011] {
            let mut c = config();
            c[0xc8 / 4] |= 0xd0 << 8;
            c[0xd0 / 4] = header;
            assert_eq!(check(c), Err(Refusal::InterruptMode));
        }
        for pointer in [0, 0x3c, 0xc9, 0xff] {
            let mut c = config();
            c[0x34 / 4] = pointer;
            assert_eq!(check(c), Err(Refusal::Capabilities));
        }
        let mut c = config();
        c[0xc8 / 4] |= 0xc8 << 8;
        assert_eq!(check(c), Err(Refusal::Capabilities));
        let mut c = config();
        c[1] &= !(1 << 20);
        assert_eq!(check(c), Err(Refusal::Capabilities));
        let mut c = config();
        c[0xc8 / 4] = 0x0000d001;
        c[0xd0 / 4] = 1;
        assert_eq!(check(c), Err(Refusal::Capabilities));
    }
}
