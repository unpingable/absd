/******************************************************************************
  SPDX-License-Identifier: BSD-3-Clause

  Copyright (c) 2001-2020, Intel Corporation
  All rights reserved.

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions are met:

   1. Redistributions of source code must retain the above copyright notice,
      this list of conditions and the following disclaimer.

   2. Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.

   3. Neither the name of the Intel Corporation nor the names of its
      contributors may be used to endorse or promote products derived from
      this software without specific prior written permission.

  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
  POSSIBILITY OF SUCH DAMAGE.

******************************************************************************/

//! Bounded bring-up of Intel PCH-integrated Ethernet (I217, I218, I219),
//! written for the Sunrise Point-H I219-LM (8086:15b7) and extended to the
//! adjacent generations as one family. `i219_pci::DEVICES` lists the IDs
//! admitted and `i219_pci::Generation` every difference between them; none
//! has run on hardware.
//!
//! Register sequences adapted from Intel's BSD-licensed FreeBSD shared code,
//! revision 833d39bd2e38421a14ea489a956261a0fa993fbc: e1000_ich8lan.c,
//! e1000_phy.c, e1000_mac.c, e1000_manage.c and if_em.c. Running management
//! firmware does not refuse the device (the reference never declines one for
//! it). The low-power (ULP) state is undone and an SMBus-mode PHY reached as
//! e1000_init_phy_workarounds_pchlan does, which can power-cycle the PHY
//! through LANPHYPC. Where the platform leaves PHY configuration to
//! software, the NVM extended configuration is read (read cycles only:
//! nothing here can start a flash write or erase cycle, and no checksum is
//! ever updated) and loaded as e1000_sw_lcd_config_ich8lan does. A pending
//! descriptor-ring flush is performed as em_flush_desc_rings does, on rings
//! the caller owns and only once the kernel's DMA policy has armed the
//! function.
//! The caller owns PCI BAR validation, uncacheable MMIO mapping, DMA memory and
//! PCI bus mastering. All DMA allocations must remain pinned after activation;
//! this module does not establish a reset/reclamation or generation-transfer API.

use crate::i219_pci::{Device, Generation, NvmAccess};
use core::fmt;

pub const MMIO_BYTES: u64 = 0x20_000;
const CTRL: u32 = 0;
const STATUS: u32 = 8;
const STRAP: u32 = 0x0c;
const CTRL_EXT: u32 = 0x18;
const MDIC: u32 = 0x20;
const FEXTNVM: u32 = 0x28;
const EXTCNF_CTRL: u32 = 0xf00;
const EXTCNF_SIZE: u32 = 0xf08;
/// FEXTNVM: PHY configuration is software's to load (SW_CONFIG_ICH8M).
const SOFTWARE_CONFIG: u32 = 1 << 27;
const FWSM: u32 = 0x5b54;
/// FWSM.FW_VALID: the ME firmware is valid. Set on essentially every PCH
/// with a running ME, so alone it is not MAC ownership: FreeBSD
/// sys/dev/e1000/e1000_ich8lan.c (upstream 58f13a881f17)
/// `e1000_reset_hw_ich8lan`, 5078-5110, drains and resets regardless.
const FWSM_FW_VALID: u32 = 1 << 15;
/// FWSM mode field (bits 3:1), iAMT: the ME shares the MAC for
/// manageability traffic (e1000_ich8lan.h:65,69; e1000_manage.h:62-63).
const FWSM_IAMT_MODE: u32 = 0x2 << 1;

/// Whether the ME manages this MAC, by FreeBSD's test
/// (`e1000_check_mng_mode_pchlan`, e1000_ich8lan.c:2095-2104): FW_VALID
/// with the iAMT mode. The firmware-left stop (`device_stop::i219`) leaves
/// such a device by this test. The driver does not use it: it brings an
/// iAMT-managed MAC up through its management steps (`mng=amt`).
pub fn firmware_manages(fwsm: u32) -> bool {
    // Mutant: the iAMT mode is ignored (the stop writes to a MAC the ME
    // shares).
    fwsm & FWSM_FW_VALID != 0
        && fwsm & FWSM_IAMT_MODE != 0
        && !cfg!(absd_mutant_bind_i219_amt_ignored)
}
const RCTL: u32 = 0x100;
const TCTL: u32 = 0x400;
const TIPG: u32 = 0x410;
const RAL0: u32 = 0x5400;
const RAH0: u32 = 0x5404;
const MANC: u32 = 0x5820;
const MANC2H: u32 = 0x5860;
const FACTPS: u32 = 0x5b30;
const FW_VALID: u32 = 1 << 15;
/// CTRL_EXT: a host driver has the port (E1000_CTRL_EXT_DRV_LOAD).
const DRIVER_LOADED: u32 = 1 << 28;
/// Host-to-firmware requests (E1000_H2ME).
const H2ME: u32 = 0x5b50;
const H2ME_ULP: u32 = 1 << 11;
const H2ME_ENFORCE: u32 = 1 << 12;
const FEXTNVM3: u32 = 0x3c;
const FEXTNVM7: u32 = 0xe4;
/// EXTCNF_CTRL: hardware PHY configuration gated (GATE_PHY_CFG).
const GATE_PHY_CONFIG: u32 = 1 << 7;
/// CTRL_EXT: the MAC talks to the PHY over SMBus (FORCE_SMBUS).
const FORCE_SMBUS: u32 = 1 << 11;
/// CTRL: LANPHYPC pin override and value.
const LANPHYPC_OVERRIDE: u32 = 1 << 16;
const LANPHYPC_VALUE: u32 = 1 << 17;
const PENDING: u8 = 0xe4;
/// Configuration 0xe4 bit 8 (FLUSH_DESC_REQUIRED).
const FLUSH_REQUIRED: u32 = 0x100;
const LEDCTL: u32 = 0xe00;
const RXDCTL: u32 = 0x2828;
const RDBAL: u32 = 0x2800;
const TDBAL: u32 = 0x3800;
const TDLEN: u32 = 0x3808;
const FEXTNVM11: u32 = 0x5bbc;
/// The flash registers in LAN memory (E1000_FLASH_BASE_ADDR), Sunrise
/// Point and later.
const FLASH_AT: u32 = 0xe000;
/// Flash registers (ICH_FLASH_*): region, status, control, address, data.
const GFPREG: u32 = 0;
const HSFSTS: u32 = 4;
const HSFCTL: u32 = 6;
const FADDR: u32 = 8;
const FDATA0: u32 = 0x10;
const FLASH_DONE: u16 = 1;
const FLASH_ERROR: u16 = 1 << 1;
const FLASH_ACCESS_ERROR: u16 = 1 << 2;
const FLASH_IN_PROGRESS: u16 = 1 << 5;
const FLASH_DESCRIPTOR_VALID: u16 = 1 << 14;
const FLASH_GO: u16 = 1;
/// HSFCTL bits 2:1 select the cycle: 0 read, 2 write, 3 erase.
const FLASH_CYCLE: u16 = 3 << 1;
const FLASH_BYTE_COUNT: u16 = 3 << 8;
/// The reference waits 10 s (in 1 us steps) for a cycle to finish, or for
/// a cycle already in progress to end; this interface polls 1 ms apart.
const FLASH_POLLS: u32 = 10_000;
/// A cycle that ends with its error bit is tried again this many times.
const FLASH_REPEATS: u32 = 10;
/// Words of the image the reference will address (E1000_SHADOW_RAM_WORDS).
const NVM_WORDS: u32 = 2048;
/// A Lynx Point flash-BAR register in a failure record: `reg=1000x`.
const FLASH_BAR_TAG: u32 = 0x1_0000;
const IMC: u32 = 0xd8;
const SWFLAG: u32 = 0x20;
const PHY_RESET: u32 = 1 << 31;
const MAC_RESET: u32 = 1 << 26;
const PHY_ID: u32 = 0x0154_00a0;

/// Implementations must use ordered volatile MMIO and serialize this device.
/// A successful delay must measure actual time, not a guessed CPU loop count.
pub trait Io {
    fn read32(&mut self, offset: u32) -> u32;
    fn write32(&mut self, offset: u32, value: u32);
    fn read_config32(&mut self, offset: u8) -> u32;
    fn delay_ms(&mut self, milliseconds: u32) -> bool;
    /// Whether the Lynx Point flash-register BAR is mapped. Not a device
    /// access. The defaults describe a function without one.
    fn flash_mapped(&mut self) -> bool {
        false
    }
    fn flash_read16(&mut self, _offset: u32) -> u16 {
        u16::MAX
    }
    fn flash_read32(&mut self, _offset: u32) -> u32 {
        u32::MAX
    }
    fn flash_write16(&mut self, _offset: u32, _value: u16) {}
    fn flash_write32(&mut self, _offset: u32, _value: u32) {}
    /// Asks the kernel's DMA arming discipline to let this function reach
    /// memory for a descriptor-ring flush, and returns the rings to flush
    /// with; `None` when the policy in force does not arm it (the default:
    /// nothing arms). An implementation must go through the one arming
    /// choke point and, before it arms, own both rings for the rest of the
    /// boot and fill them so that any descriptor the device may fetch names
    /// memory the caller owns: every transmit descriptor a 512-byte frame
    /// (length 512, insert-FCS) in an owned buffer, every receive
    /// descriptor an owned receive buffer.
    fn arm_flush(&mut self) -> Option<FlushRings> {
        None
    }
    /// Where the kernel's DMA policy stands for a ring flush on this
    /// function. A query: it arms nothing and touches no device.
    fn flush_dma(&mut self) -> FlushDma {
        FlushDma::Unavailable
    }
}

/// The standing of a ring flush's DMA, as the kernel reports it before
/// anything is armed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FlushDma {
    /// A live IOMMU domain programmed by this kernel contains the function.
    Contained,
    /// No domain contains the function; the policy in force might still
    /// arm it (the recording profile does, for frame DMA).
    Uncontained,
    /// The caller offers no flush at all (initialization-only bring-up),
    /// or there is no arming path.
    #[default]
    Unavailable,
}

/// The one place that decides which DMA standing lets a bring-up arm the
/// function for a ring flush: containment only. The flush is a stage of
/// bring-up nobody selected, so it must not be new uncontained DMA (owner
/// decision 2026-12-03: uncontained DMA only under an explicit experimental
/// boot profile, for individually selected devices, with no automatic
/// fallback). No such profile exists yet; when one does, this function is
/// where it would be consulted to admit `Uncontained`.
pub fn flush_may_arm(dma: FlushDma) -> bool {
    dma == FlushDma::Contained || cfg!(absd_mutant_i219_flush_without_dma_policy)
}

/// Caller-owned, pinned, DMA-addressable rings for [`Io::arm_flush`], each
/// at a 128-byte aligned address and with its own length (TDLEN, RDLEN), a
/// nonzero multiple of 128: the transmit and receive rings need not be the
/// same size, and each length must cover only descriptors the caller wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlushRings {
    pub tx: u64,
    pub tx_bytes: u32,
    pub rx: u64,
    pub rx_bytes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedDevice,
    /// Firmware blocked PHY reset again after the driver's own PHY reset
    /// (the reference: "ME blocked access to PHY after reset").
    ResetBlocked,
    /// The PHY did not answer over MDIO as found or with the interconnect
    /// forced to SMBus, and the remaining step, a LANPHYPC power toggle, is
    /// one the reference will not take while firmware blocks PHY reset.
    PowerToggleBlocked,
    /// The PHY did not answer as found, over SMBus, after a LANPHYPC power
    /// toggle, or back in PCIe mode after it.
    PhyUnreachable,
    /// A descriptor-ring flush is pending with a transmit ring to flush,
    /// and the kernel's DMA policy does not arm this function; or arming
    /// it for the flush could let an engine firmware left enabled reach
    /// firmware's rings; or the pending state appeared only after the
    /// decision was taken.
    InheritedDescriptors,
    /// The DMA policy armed the function for a ring flush, and its PCI
    /// command register does not read back with bus mastering on: the
    /// flush could not reach memory. Refused before the first write.
    FlushNotArmed,
    /// The ring flush ran and configuration 0xe4 still reports a flush
    /// pending: the MAC reset is withheld (the reference warns that a
    /// reset with descriptors pending can hang the unit until a PCI
    /// reset) and the device is quiesced instead.
    FlushIncomplete,
    /// The PHY configuration must be loaded from the NVM and the Lynx
    /// Point flash-register BAR is unassigned or could not be mapped.
    FlashUnmapped,
    /// A flash read cycle ended with its error bit on every try, or the
    /// flash descriptor is not valid, or the region registers are not
    /// usable.
    NvmRead,
    /// A flash read cycle did not finish, or a cycle already in progress
    /// did not end, within the bounded wait.
    NvmTimeout,
    /// Neither NVM bank carries the valid signature.
    NvmNoValidBank,
    /// The image says its checksum was computed, and it does not sum.
    NvmChecksum,
    /// The extended configuration reaches outside the NVM image, or holds
    /// an entry for the PHY's wake-up page, which this driver does not
    /// write.
    ExtendedConfiguration,
    SemaphoreBusy,
    MdioTimeout,
    MdioError,
    MdioResponseMismatch,
    UnsupportedPhy,
    TimerUnavailable,
    /// Reset was issued but the mandatory no-MMIO interval was not established.
    /// Do not access MMIO or retry initialization following this result.
    ResetRecoveryRequired,
    ResetTimeout,
    InvalidMac,
    InvalidRing,
    InvalidPacketBuffer,
    InvalidLatencyConfiguration,
    LinkDown,
    UnsupportedLink,
    /// Receive initialization set the PHY's receive gate (769.20 bit 14)
    /// and could not confirm it withdrawn: the port may be unable to
    /// receive, for firmware as well, until the PHY is reset. Recovery
    /// required; the NIC is not published.
    ReceiveGateHeld,
}

/// Negotiated speed and duplex, as the MAC reports them once the PHY has
/// finished negotiating (e1000_get_speed_and_duplex_copper_generic).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// 10, 100 or 1000.
    pub mbps: u16,
    pub full: bool,
}

impl Link {
    /// `None` without carrier (STATUS bit 1).
    pub fn of(status: u32) -> Option<Self> {
        (status & 2 != 0).then_some(Self {
            mbps: if status & 0x80 != 0 {
                1000
            } else if status & 0x40 != 0 {
                100
            } else {
                10
            },
            full: status & 1 != 0,
        })
    }

    pub fn name(self) -> &'static str {
        match (self.mbps, self.full) {
            (1000, true) => "1000-full",
            (1000, false) => "1000-half",
            (100, true) => "100-full",
            (100, false) => "100-half",
            (_, true) => "10-full",
            (_, false) => "10-half",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Initialized {
    pub mac: [u8; 6],
    pub phy_id: u32,
    /// No cable or incomplete negotiation is not a controller failure.
    pub link_up: bool,
    /// What was negotiated, when the link came up within the bounded wait.
    pub link: Option<Link>,
}

impl Initialized {
    /// The `I219 INITIALIZED` result line. The station address identifies
    /// one machine and is kept out of boot records: only its first three
    /// bytes (the manufacturer prefix) are printed, with the valid flag.
    pub fn write_line(&self, device: u16, out: &mut impl fmt::Write) -> fmt::Result {
        writeln!(
            out,
            "I219 INITIALIZED device={device:04x} phy={:08x} oui={:02x}{:02x}{:02x} addr-valid=1 link={}",
            self.phy_id,
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.link.map_or("down", Link::name)
        )
    }
}

fn update(io: &mut impl Io, reg: u32, clear: u32, set: u32) {
    let value = io.read32(reg);
    io.write32(reg, (value & !clear) | set);
}

fn delay(io: &mut impl Io, ms: u32) -> Result<(), Error> {
    if io.delay_ms(ms) {
        Ok(())
    } else {
        Err(Error::TimerUnavailable)
    }
}

fn poll(
    io: &mut impl Io,
    reg: u32,
    mask: u32,
    expected: u32,
    attempts: u32,
    error: Error,
) -> Result<(), Error> {
    for _ in 0..attempts {
        if io.read32(reg) & mask == expected {
            return Ok(());
        }
        delay(io, 1)?;
    }
    Err(error)
}

fn acquire(io: &mut impl Io) -> Result<(), Error> {
    poll(io, EXTCNF_CTRL, SWFLAG, 0, 100, Error::SemaphoreBusy)?;
    update(io, EXTCNF_CTRL, 0, SWFLAG);
    match poll(io, EXTCNF_CTRL, SWFLAG, SWFLAG, 1000, Error::SemaphoreBusy) {
        Ok(()) => Ok(()),
        Err(e) => {
            update(io, EXTCNF_CTRL, SWFLAG, 0);
            Err(e)
        }
    }
}

fn release(io: &mut impl Io) {
    update(io, EXTCNF_CTRL, SWFLAG, 0);
}

fn mdic(io: &mut impl Io, address: u8, reg: u8, value: Option<u16>) -> Result<u16, Error> {
    let command = ((address as u32) << 21)
        | ((reg as u32) << 16)
        | if value.is_some() {
            0x0400_0000
        } else {
            0x0800_0000
        }
        | u32::from(value.unwrap_or(0));
    io.write32(MDIC, command);
    // Intel shared code permits 3 * 640 * 50us = 96ms.
    for _ in 0..96 {
        delay(io, 1)?;
        let result = io.read32(MDIC);
        if result & 0x1000_0000 == 0 {
            continue;
        }
        if result & 0x4000_0000 != 0 {
            return Err(Error::MdioError);
        }
        if result & 0x03ff_0000 != command & 0x03ff_0000 {
            return Err(Error::MdioResponseMismatch);
        }
        return Ok(result as u16);
    }
    Err(Error::MdioTimeout)
}

// HV PHY addressing: pages >=768 use MDIO address 1, basic page 0 address 2.
// Page selector itself always uses address 1. No debug/wakeup-page accesses.
fn phy(io: &mut impl Io, page: u16, reg: u8, value: Option<u16>) -> Result<u16, Error> {
    debug_assert!(page == 0 || (768..800).contains(&page));
    if reg > 15 {
        mdic(io, 1, 31, Some(if page == 768 { 0 } else { page << 5 }))?;
    }
    mdic(io, if page >= 768 { 1 } else { 2 }, reg, value)
}

fn phy_update(io: &mut impl Io, page: u16, reg: u8, clear: u16, set: u16) -> Result<(), Error> {
    let value = phy(io, page, reg, None)?;
    phy(io, page, reg, Some((value & !clear) | set))?;
    Ok(())
}

/// Named states of the as-found record, one bit each, lowest bit first in
/// the order the driver tests them. A state with an error refuses before any
/// write and its name is an `I219 DIAG why` token; a state without one is
/// handled by the bring-up and its name is an `I219 DIAG note` token.
pub const CONDITIONS: [(u16, &str, Option<Error>); 9] = [
    (1 << 0, "fw-valid", None),
    (1 << 1, "reset-blocked", None),
    (1 << 2, "ulp", None),
    (1 << 3, "smbus", None),
    (1 << 4, "sw-phy-cfg", None),
    (1 << 5, "pending", None),
    (1 << 6, "rx-on", None),
    (1 << 7, "tx-on", None),
    (1 << 8, "flush-unarmed", Some(Error::InheritedDescriptors)),
];

/// e1000_sw_lcd_config_ich8lan loads PHY register values from the NVM
/// extended configuration: the software-configuration strap is set and the
/// extended configuration is not empty.
fn software_phy_configuration(fextnvm: u32, extcnf_size: u32) -> bool {
    fextnvm & SOFTWARE_CONFIG != 0 && extcnf_size & 0x00ff_0000 != 0
}

/// The refusal for the first refusing condition that holds, in table order.
fn first_refusal(conditions: u16) -> Result<(), Error> {
    for (bit, _, refusal) in CONDITIONS {
        if let (true, Some(error)) = (conditions & bit != 0, refusal) {
            return Err(error);
        }
    }
    Ok(())
}

/// What the firmware registers say about management firmware, decided as
/// the reference decides it. "Firmware valid" is not ownership: it is set
/// whenever management firmware runs, which is nearly every Intel PC, and
/// the reference never declines a device for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Firmware {
    /// FWSM bit 15. e1000_disable_ulp_lpt_lp and
    /// e1000_phy_is_accessible_pchlan branch on this bit alone.
    pub valid: bool,
    /// e1000_check_mng_mode_pchlan: valid, and the iAMT bit of the mode field.
    pub amt: bool,
    /// e1000_enable_mng_pass_thru: firmware receives management frames on
    /// this port (MANC receive-TCO), its clock is not gated (FACTPS), and
    /// the FWSM mode field is exactly pass-through. Only then does the
    /// reference program the management filters (em_init_manageability).
    pub pass_through: bool,
}

impl Firmware {
    pub fn decide(fwsm: u32, manc: u32, factps: u32) -> Self {
        let valid = fwsm & FW_VALID != 0;
        let mode = (fwsm >> 1) & 7;
        Self {
            valid,
            amt: valid && mode & 2 != 0,
            pass_through: if cfg!(absd_mutant_i219_fw_mode_ignored) {
                valid
            } else {
                manc & (1 << 17) != 0 && factps & (1 << 29) == 0 && mode == 2
            },
        }
    }

    fn mode_name(self) -> &'static str {
        match (self.amt, self.pass_through) {
            (false, false) => "none",
            (true, false) => "amt",
            (false, true) => "pt",
            (true, true) => "amt+pt",
        }
    }
}

/// Device state as found: reads only, of registers without read side
/// effects, taken before this driver writes anything. The station address is
/// not held: `address_valid` is RAH0 bit 31 and nothing else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Preflight {
    pub taken: bool,
    /// The PCI device ID: selects the generation row every
    /// generation-specific decision is taken from.
    pub device: u16,
    pub fwsm: u32,
    pub ctrl: u32,
    pub ctrl_ext: u32,
    pub status: u32,
    pub fextnvm: u32,
    pub extcnf_ctrl: u32,
    /// Extended configuration size (bits 23:16: length in NVM words).
    pub extcnf_size: u32,
    pub rctl: u32,
    pub tctl: u32,
    /// Configuration register 0xe4 (bit 8: descriptor ring flush pending).
    pub pending: u32,
    pub address_valid: bool,
    pub manc: u32,
    pub factps: u32,
    /// Transmit descriptor ring length, queue 0. em_flush_desc_rings does
    /// nothing for a pending flush when this is zero.
    pub tdlen: u32,
    /// PCI command bit 2 as found.
    pub bus_master: bool,
    /// The Lynx Point flash-register BAR is mapped (not a device read).
    pub flash: bool,
}

/// PHY registers read during an attempt, once the PHY answers and before
/// its reset (after the software low-power exit where that ran, so not
/// strictly as found); `None` where the attempt did not reach, the read
/// failed, or the part has no such register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhyPreflight {
    pub id: Option<u32>,
    /// Page 0 register 0.
    pub control: Option<u16>,
    /// Page 769 register 23 (bit 0 forces SMBus).
    pub smbus: Option<u16>,
    /// Page 779 register 16 (ULP configuration).
    pub ulp: Option<u16>,
}

impl Preflight {
    fn read(io: &mut impl Io, device: u16) -> Self {
        Self {
            taken: true,
            device,
            fwsm: io.read32(FWSM),
            ctrl: io.read32(CTRL),
            ctrl_ext: io.read32(CTRL_EXT),
            status: io.read32(STATUS),
            fextnvm: io.read32(FEXTNVM),
            extcnf_ctrl: io.read32(EXTCNF_CTRL),
            extcnf_size: io.read32(EXTCNF_SIZE),
            rctl: io.read32(RCTL),
            tctl: io.read32(TCTL),
            pending: io.read_config32(PENDING),
            address_valid: io.read32(RAH0) & 0x8000_0000 != 0,
            manc: io.read32(MANC),
            factps: io.read32(FACTPS),
            tdlen: io.read32(TDLEN),
            bus_master: io.read_config32(4) & 4 != 0,
            flash: io.flash_mapped(),
        }
    }

    /// em_flush_desc_rings would flush: the generation has the pending
    /// state, it is set, and the transmit ring has a length.
    pub fn flush_needed(&self) -> bool {
        // An unknown device is given the stricter reading.
        self.row().is_none_or(|row| row.generation.ring_flush_state)
            && self.pending & FLUSH_REQUIRED != 0
            && self.tdlen != 0
    }

    /// Every [`CONDITIONS`] bit that holds in this record.
    pub fn conditions(&self) -> u16 {
        // The pending-flush bit exists from Sunrise Point on. An unknown
        // device is given the stricter reading.
        let flush_state = self.row().is_none_or(|row| row.generation.ring_flush_state);
        // The flush needs the function armed for DMA before this driver
        // has written anything. That is exposure-neutral when bus
        // mastering is already on, or when neither engine is enabled (the
        // device then requests nothing until the flush itself runs, on
        // this driver's rings). Otherwise arming would let an engine
        // firmware left enabled reach firmware's rings: refused.
        let engines = self.rctl & 2 != 0 || self.tctl & 2 != 0;
        let unarmed = self.flush_needed() && !self.bus_master && engines;
        u16::from(unarmed) << 8
            | u16::from(self.fwsm & FW_VALID != 0)
            | u16::from(self.fwsm & 0x40 == 0) << 1
            | u16::from(self.fwsm & 0x400 != 0) << 2
            | u16::from(self.ctrl_ext & FORCE_SMBUS != 0) << 3
            | u16::from(software_phy_configuration(self.fextnvm, self.extcnf_size)) << 4
            | u16::from(flush_state && self.pending & FLUSH_REQUIRED != 0) << 5
            | u16::from(self.rctl & 2 != 0) << 6
            | u16::from(self.tctl & 2 != 0) << 7
    }

    pub fn firmware(&self) -> Firmware {
        Firmware::decide(self.fwsm, self.manc, self.factps)
    }

    /// The table row of the device this record was taken from.
    pub fn row(&self) -> Option<&'static Device> {
        crate::i219_pci::device(crate::i219_pci::VENDOR, self.device)
    }

    /// The `I219 DIAG` lines printed before the first device write
    /// (docs/hardware/INTEL-PCH-ETHERNET.md). Fixed order, hex, at most 80 columns.
    pub fn write_lines(&self, out: &mut impl fmt::Write) -> fmt::Result {
        if !self.taken {
            return writeln!(out, "I219 DIAG mac not-read");
        }
        writeln!(
            out,
            "I219 DIAG mac fwsm={:08x} ctrl={:08x} ext={:08x} status={:08x}",
            self.fwsm, self.ctrl, self.ctrl_ext, self.status
        )?;
        writeln!(
            out,
            "I219 DIAG mac fextnvm={:08x} extcnf={:08x} rctl={:08x} tctl={:08x}",
            self.fextnvm, self.extcnf_ctrl, self.rctl, self.tctl
        )?;
        writeln!(
            out,
            "I219 DIAG mac cfg-e4={:08x} addr-valid={} manc={:08x} factps={:08x}",
            self.pending,
            u8::from(self.address_valid),
            self.manc,
            self.factps
        )?;
        writeln!(
            out,
            "I219 DIAG mac extsize={:08x} tdlen={:08x} flash={}",
            self.extcnf_size,
            self.tdlen,
            match self.row().map(|row| row.generation.nvm) {
                Some(NvmAccess::LanMemory) => "lan",
                Some(NvmAccess::FlashBar) if self.flash => "bar",
                _ => "none",
            }
        )?;
        let conditions = self.conditions();
        for (line, refusing) in [("why", true), ("note", false)] {
            write!(out, "I219 DIAG {line}")?;
            let mut any = false;
            for (bit, name, refusal) in CONDITIONS {
                if conditions & bit != 0 && refusal.is_some() == refusing {
                    write!(out, " {name}")?;
                    any = true;
                }
            }
            out.write_str(if any { "\n" } else { " none\n" })?;
        }
        let firmware = self.firmware();
        writeln!(
            out,
            "I219 DIAG plan gen={} fw={} mng={}",
            self.row().map_or("none", |row| row.generation.name),
            if firmware.valid { "present" } else { "absent" },
            firmware.mode_name()
        )
    }
}

/// One stage of a bring-up attempt, in the order they run. `name` is the
/// stage's `I219 DIAG try` token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    ResetGate,
    Gate,
    UlpFirmware,
    UlpSoftware,
    PhyId,
    ForceSmbus,
    Toggle,
    Unforce,
    PhyReset,
    /// The DMA policy's decision for a pending ring flush, before the
    /// first write.
    Arm,
    Load,
    /// em_flush_desc_rings, when a flush is pending with a ring to flush.
    Flush,
    Drain,
    Reset,
    Nvm,
    /// e1000_post_phy_reset_ich8lan, when its reset-block check allowed it.
    PhySetup,
    /// e1000_setup_copper_link_pch_lpt, when its reset-block check allowed it.
    Copper,
    /// e1000_sw_lcd_config_ich8lan, when there is a configuration to load.
    LcdConfig,
    MacSetup,
    Manage,
    Address,
    Link,
}

impl Step {
    pub const fn name(self) -> &'static str {
        match self {
            Step::ResetGate => "reset-gate",
            Step::Gate => "gate",
            Step::UlpFirmware => "ulp-fw",
            Step::UlpSoftware => "ulp-sw",
            Step::PhyId => "phy-id",
            Step::ForceSmbus => "smbus",
            Step::Toggle => "lanphypc",
            Step::Unforce => "pcie",
            Step::PhyReset => "phy-reset",
            Step::Arm => "dma-arm",
            Step::Load => "load",
            Step::Flush => "flush",
            Step::LcdConfig => "lcd",
            Step::Drain => "drain",
            Step::Reset => "reset",
            Step::Nvm => "nvm",
            Step::PhySetup => "phy",
            Step::Copper => "copper",
            Step::MacSetup => "mac",
            Step::Manage => "mng",
            Step::Address => "addr",
            Step::Link => "link",
        }
    }
}

/// Why an attempt stopped: the stage, the refusal, and the last device
/// register read before the decision with the value it returned (the value
/// that decided it). Receive-address registers are never carried: the low
/// word is recorded as zero and the high word as its valid bit only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub step: Step,
    pub error: Error,
    pub register: u32,
    pub value: u32,
}

/// How the image's checksum was judged (e1000_validate_nvm_checksum_ich8lan,
/// reads only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checksum {
    /// Word 3 bit 0 says the checksum was computed, and words 0 to 0x3f sum
    /// to 0xbaba.
    Valid,
    /// Word 3 bit 0 is clear: the image was prepared without computing the
    /// checksum. The reference sets the bit, rewrites the checksum and goes
    /// on; this driver writes nothing and goes on with the image as it is.
    Unset,
    /// The bit is set and the words do not sum: refused, as the reference
    /// fails its attach.
    Bad,
}

/// What the NVM stage did: word indexes and decisions, never contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmRecord {
    pub access: NvmAccess,
    /// First word of the extended configuration (EXTCNF_CTRL bits 27:16,
    /// in doublewords, times two) and its length in entries.
    pub pointer: u16,
    pub entries: u8,
    pub bank: Option<u8>,
    pub checksum: Option<Checksum>,
    /// PHY registers written from the extended configuration.
    pub loaded: u8,
    /// The entry the load stopped at (`ExtendedConfiguration`).
    pub entry: Option<u8>,
    /// STRAP names no SMBus frequency; as the reference, the PHY's
    /// frequency bits were left alone.
    pub no_smbus_frequency: bool,
}

/// What the ring-flush stage saw and did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushRecord {
    /// TDLEN at the decision.
    pub tdlen: u32,
    /// The function was armed for the flush.
    pub armed: bool,
    /// The DMA standing the decision was taken on.
    pub dma: FlushDma,
    pub tx: bool,
    pub rx: bool,
    /// Configuration 0xe4 bit 8 after the transmit half.
    pub pending_after_tx: bool,
    /// Configuration 0xe4 bit 8 after the whole flush: the reset was
    /// withheld (`FlushIncomplete`).
    pub pending_after: bool,
}

/// What a bring-up attempt did, for the lines printed after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attempt {
    steps: [Option<Step>; 24],
    pub phy: PhyPreflight,
    /// Firmware still blocked PHY reset when a bounded wait ended, at any
    /// of the places the reference asks: each such place then held back
    /// (no power toggle, no PHY reset, the MAC reset without the PHY, no
    /// PHY setup).
    pub phy_reset_blocked: bool,
    /// The answer of the attempt's first wait.
    first_reset_poll: Option<bool>,
    /// What the attempt took from firmware and has not given back.
    held: Held,
    /// Firmware did not report the low-power configuration undone within
    /// the bounded wait. As the reference, the attempt went on.
    pub ulp_exit_timed_out: bool,
    /// A PHY access of the software low-power exit failed; as the
    /// reference, the attempt went on to the PHY reset.
    pub ulp_exit_incomplete: bool,
    /// Outstanding DMA requests did not drain within the wait; as the
    /// reference, the reset went ahead.
    pub master_drain_timed_out: bool,
    /// The hardware configuration cycle after a PHY reset did not show.
    pub lan_init_wait_expired: bool,
    /// The driver's enforce-settings request to firmware is still asserted.
    enforcing: bool,
    pub nvm: Option<NvmRecord>,
    pub flush: Option<FlushRecord>,
    /// A flush was pending with a zero-length transmit ring: as the
    /// reference, nothing was flushed.
    pub flush_ring_empty: bool,
    pub failed: Option<Failure>,
    /// The MAC reset was confirmed complete (CTRL.RST read clear): the
    /// reset ended all DMA, so the function is idle as this driver owns it.
    reset_confirmed: bool,
}

impl Attempt {
    /// Whether this attempt established the function idle: only a MAC
    /// reset confirmed complete does. A drain that timed out, a refused or
    /// incomplete flush, or any refusal before the reset establish nothing.
    pub fn idle_established(&self) -> bool {
        self.reset_confirmed
    }

    fn step(&mut self, step: Step) {
        if let Some(slot) = self.steps.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(step);
        }
    }

    /// What a successful bring-up still holds from firmware; empty after a
    /// failed one, whose quiesce has already given it back.
    pub fn held(&self) -> Held {
        self.held
    }

    pub fn steps(&self) -> impl Iterator<Item = Step> + '_ {
        self.steps.iter().flatten().copied()
    }

    fn reached(&self, step: Step) -> bool {
        self.steps().any(|taken| taken == step)
    }

    /// The `I219 DIAG` lines printed after the attempt: the stages tried in
    /// order, the PHY registers it read (`-` where it did not reach), and
    /// the stage that failed with the deciding register, or `done`.
    pub fn write_lines(&self, out: &mut impl fmt::Write) -> fmt::Result {
        let mut column = 0;
        for step in self.steps() {
            let name = step.name();
            if column == 0 || column + 1 + name.len() > 80 {
                if column != 0 {
                    out.write_str("\n")?;
                }
                out.write_str("I219 DIAG try")?;
                column = 13;
            }
            write!(out, " {name}")?;
            column += 1 + name.len();
        }
        out.write_str(if column == 0 {
            "I219 DIAG try none\n"
        } else {
            "\n"
        })?;
        if self.phy_reset_blocked {
            out.write_str("I219 DIAG note phy-reset-blocked mac-only-reset phy-as-found\n")?;
        }
        if self.ulp_exit_timed_out {
            out.write_str("I219 DIAG note ulp-exit-timeout\n")?;
        }
        if self.ulp_exit_incomplete {
            out.write_str("I219 DIAG note ulp-exit-incomplete\n")?;
        }
        if self.master_drain_timed_out {
            out.write_str("I219 DIAG note master-drain-timeout\n")?;
        }
        if self.lan_init_wait_expired {
            out.write_str("I219 DIAG note lan-init-wait-expired\n")?;
        }
        if self.flush_ring_empty {
            out.write_str("I219 DIAG note flush-pending-ring-empty\n")?;
        }
        if let Some(flush) = self.flush {
            writeln!(
                out,
                "I219 DIAG flush tdlen={:08x} dma={} tx={} rx={} pending-after-tx={}{}",
                flush.tdlen,
                match (flush.armed, flush.dma) {
                    (true, _) => "armed",
                    (false, FlushDma::Contained) => "refused",
                    (false, FlushDma::Uncontained) => "uncontained",
                    (false, FlushDma::Unavailable) => "unavailable",
                },
                u8::from(flush.tx),
                u8::from(flush.rx),
                u8::from(flush.pending_after_tx),
                if flush.pending_after {
                    " pending-after=1"
                } else {
                    ""
                }
            )?;
        }
        if let Some(nvm) = self.nvm {
            write!(
                out,
                "I219 DIAG nvm via={} ptr={:04x} len={:02x} bank=",
                nvm.access.name(),
                nvm.pointer,
                nvm.entries
            )?;
            match nvm.bank {
                Some(bank) => write!(out, "{bank}")?,
                None => out.write_str("-")?,
            }
            write!(
                out,
                " csum={} wrote={:02x}",
                match nvm.checksum {
                    Some(Checksum::Valid) => "ok",
                    Some(Checksum::Unset) => "unset",
                    Some(Checksum::Bad) => "bad",
                    None => "-",
                },
                nvm.loaded
            )?;
            if let Some(entry) = nvm.entry {
                write!(out, " entry={entry:02x}")?;
            }
            out.write_str("\n")?;
            if nvm.no_smbus_frequency {
                out.write_str("I219 DIAG note nvm-no-smbus-frequency\n")?;
            }
        }
        out.write_str("I219 DIAG phy id=")?;
        match self.phy.id {
            Some(id) => write!(out, "{id:08x}")?,
            None => out.write_str("--------")?,
        }
        for (name, value) in [
            ("r0", self.phy.control),
            ("smb", self.phy.smbus),
            ("ulp", self.phy.ulp),
        ] {
            match value {
                Some(value) => write!(out, " {name}={value:04x}")?,
                None => write!(out, " {name}=----")?,
            }
        }
        match self.failed {
            Some(failure) => writeln!(
                out,
                "\nI219 DIAG fail step={} err={:?} reg={:04x} val={:08x}",
                failure.step.name(),
                failure.error,
                failure.register,
                failure.value
            ),
            None if self.steps[0].is_none() => out.write_str("\n"),
            None => out.write_str("\nI219 DIAG done\n"),
        }
    }
}

/// Remembers the last MMIO read, so a failure can name the register value
/// that decided it without another device access.
struct Traced<'a, I: Io> {
    io: &'a mut I,
    last: (u32, u32),
}

impl<I: Io> Traced<'_, I> {
    /// Releases the PHY semaphore without disturbing the remembered read:
    /// the release is bookkeeping, never what decided a failure.
    fn release(&mut self) {
        let last = self.last;
        release(self);
        self.last = last;
    }
}

impl<I: Io> Io for Traced<'_, I> {
    fn read32(&mut self, offset: u32) -> u32 {
        let value = self.io.read32(offset);
        self.last = (
            offset,
            match offset {
                RAL0 => 0,
                RAH0 => value & 0x8000_0000,
                // The flash data register holds NVM contents: never carried.
                offset if offset == FLASH_AT + FDATA0 => 0,
                _ => value,
            },
        );
        value
    }
    fn write32(&mut self, offset: u32, value: u32) {
        self.io.write32(offset, value)
    }
    fn read_config32(&mut self, offset: u8) -> u32 {
        self.io.read_config32(offset)
    }
    fn delay_ms(&mut self, milliseconds: u32) -> bool {
        self.io.delay_ms(milliseconds)
    }
    fn flash_mapped(&mut self) -> bool {
        self.io.flash_mapped()
    }
    fn flash_read16(&mut self, offset: u32) -> u16 {
        let value = self.io.flash_read16(offset);
        self.last = (FLASH_BAR_TAG | offset, u32::from(value));
        value
    }
    fn flash_read32(&mut self, offset: u32) -> u32 {
        let value = self.io.flash_read32(offset);
        // The data register holds NVM contents: never carried.
        self.last = (
            FLASH_BAR_TAG | offset,
            if offset == FDATA0 { 0 } else { value },
        );
        value
    }
    fn flash_write16(&mut self, offset: u32, value: u16) {
        self.io.flash_write16(offset, value)
    }
    fn flash_write32(&mut self, offset: u32, value: u32) {
        self.io.flash_write32(offset, value)
    }
    fn arm_flush(&mut self) -> Option<FlushRings> {
        self.io.arm_flush()
    }
    fn flush_dma(&mut self) -> FlushDma {
        self.io.flush_dma()
    }
}

/// The R4 stop of an armed port, under the one stop authority's token
/// (src/i219_device.rs): interrupts masked, both engines off, then the
/// PCIe master drain the reference uses before a reset
/// (`e1000_disable_pcie_master_generic`: CTRL.GIO_MASTER_DISABLE, then
/// STATUS.GIO_MASTER_ENABLE polled clear, bounded). Returns whether the
/// drain was observed: the only report on this part that no master request
/// is outstanding, and so the only one that permits clearing Bus Master
/// Enable under enforcement. Neither engine bit nor the read-back of the
/// stop writes says that.
pub fn stop_engines(io: &mut impl Io) -> bool {
    // Audit #7: a port that reads all ones is not answering (ME reset the
    // MAC, the function went away); nothing is written to it, and its stop
    // is unconfirmed. Read-modify-writes of all ones would set every bit.
    if !answering(io) {
        return false;
    }
    io.write32(IMC, u32::MAX);
    io.write32(RCTL, 0);
    io.write32(TCTL, 8);
    io.read32(STATUS);
    let control = io.read32(CTRL);
    io.write32(CTRL, control | GIO_MASTER_DISABLE);
    for _ in 0..100 {
        if io.read32(STATUS) & GIO_MASTER_ENABLE == 0 {
            return true;
        }
        if !io.delay_ms(1) {
            break;
        }
    }
    // Mutant: the drain is taken as observed without its status.
    cfg!(absd_mutant_i219_stop_without_drain)
}

/// Whether the port answers MMIO: STATUS reads other than all ones. The one
/// judgement before any write to a port whose state is unknown.
pub fn answering(io: &mut impl Io) -> bool {
    // Mutant: an all-ones port is written to (the state at 6cb1e9d0).
    io.read32(STATUS) != u32::MAX || cfg!(absd_mutant_i219_writes_unanswering)
}

/// CTRL.GIO_MASTER_DISABLE and STATUS.GIO_MASTER_ENABLE
/// (e1000_defines.h).
const GIO_MASTER_DISABLE: u32 = 1 << 2;
const GIO_MASTER_ENABLE: u32 = 1 << 19;

/// The flash region that holds the NVM image, reached the way the
/// generation's table row says (e1000_init_nvm_params_ich8lan). Every
/// method reads; the one function that writes the flash control register,
/// [`Flash::set_control`], forces the cycle field to "read", and nothing
/// writes the data register, so no write or erase cycle can be started
/// from here.
#[derive(Clone, Copy, Debug)]
struct Flash {
    access: NvmAccess,
    /// Byte address of the region inside the flash device.
    base: u32,
    /// Words in one of the region's two banks.
    bank_words: u32,
}

impl Flash {
    fn open(io: &mut impl Io, access: NvmAccess) -> Result<Self, Error> {
        match access {
            NvmAccess::FlashBar => {
                if !io.flash_mapped() {
                    // "Flash registers not mapped".
                    return Err(Error::FlashUnmapped);
                }
                // Region base and limit, in 4 KiB sectors.
                let region = io.flash_read32(GFPREG);
                let first = region & 0x1fff;
                let end = ((region >> 16) & 0x1fff) + 1;
                if end <= first {
                    return Err(Error::NvmRead);
                }
                Ok(Self {
                    access,
                    base: first << 12,
                    bank_words: ((end - first) << 12) / 2 / 2,
                })
            }
            NvmAccess::LanMemory => {
                // The region registers do not exist; the size is strapped.
                let size = (((io.read32(STRAP) >> 1) & 0x1f) + 1) * 4096;
                Ok(Self {
                    access,
                    base: 0,
                    bank_words: size / 2 / 2,
                })
            }
        }
    }

    fn status(&self, io: &mut impl Io) -> u16 {
        match self.access {
            NvmAccess::FlashBar => io.flash_read16(HSFSTS),
            // 32-bit access only: status is the low half.
            NvmAccess::LanMemory => io.read32(FLASH_AT + HSFSTS) as u16,
        }
    }

    /// Status bits are cleared by writing them as ones. In LAN memory the
    /// write carries a zero control half, as the reference's does.
    fn set_status(&self, io: &mut impl Io, value: u16) {
        match self.access {
            NvmAccess::FlashBar => io.flash_write16(HSFSTS, value),
            NvmAccess::LanMemory => io.write32(FLASH_AT + HSFSTS, u32::from(value)),
        }
    }

    fn control(&self, io: &mut impl Io) -> u16 {
        match self.access {
            NvmAccess::FlashBar => io.flash_read16(HSFCTL),
            NvmAccess::LanMemory => (io.read32(FLASH_AT + HSFSTS) >> 16) as u16,
        }
    }

    /// The only writer of the flash control register. The cycle field is
    /// forced to 0, "read" (ICH_CYCLE_READ): whatever the caller passes, a
    /// write (2) or erase (3) cycle cannot be selected.
    fn set_control(&self, io: &mut impl Io, value: u16) {
        let cycle = if cfg!(absd_mutant_i219_flash_write_cycle) {
            2 << 1
        } else {
            0
        };
        let value = (value & !FLASH_CYCLE) | cycle;
        match self.access {
            NvmAccess::FlashBar => io.flash_write16(HSFCTL, value),
            NvmAccess::LanMemory => io.write32(FLASH_AT + HSFSTS, u32::from(value) << 16),
        }
    }

    /// e1000_flash_cycle_init_ich8lan: the descriptor must be valid; clear
    /// the error bits; wait (bounded) for a cycle in progress; clear done.
    fn cycle_init(&self, io: &mut impl Io) -> Result<(), Error> {
        let mut status = self.status(io);
        if status & FLASH_DESCRIPTOR_VALID == 0 {
            return Err(Error::NvmRead);
        }
        status |= FLASH_ERROR | FLASH_ACCESS_ERROR;
        self.set_status(io, status);
        if status & FLASH_IN_PROGRESS != 0 {
            let mut ended = false;
            for _ in 0..FLASH_POLLS {
                status = self.status(io);
                if status & FLASH_IN_PROGRESS == 0 {
                    ended = true;
                    break;
                }
                delay(io, 1)?;
            }
            if !ended {
                // "Flash controller busy, cannot get access".
                return Err(Error::NvmTimeout);
            }
        }
        self.set_status(io, status | FLASH_DONE);
        Ok(())
    }

    /// e1000_read_flash_data_ich8lan and e1000_read_flash_data32_ich8lan:
    /// one read cycle of `bytes` (1, 2 or 4) at byte `offset` of the
    /// region, repeated while it ends with its error bit.
    fn read(&self, io: &mut impl Io, offset: u32, bytes: u16) -> Result<u32, Error> {
        if offset > 0x00ff_ffff {
            return Err(Error::NvmRead);
        }
        let address = offset + self.base;
        for _ in 0..=FLASH_REPEATS {
            delay(io, 1)?;
            self.cycle_init(io)?;
            let control = self.control(io);
            self.set_control(io, (control & !FLASH_BYTE_COUNT) | ((bytes - 1) << 8));
            match self.access {
                NvmAccess::FlashBar => io.flash_write32(FADDR, address),
                NvmAccess::LanMemory => io.write32(FLASH_AT + FADDR, address),
            }
            // e1000_flash_cycle_ich8lan: go, then wait for done.
            let control = self.control(io);
            self.set_control(io, control | FLASH_GO);
            let mut status = 0;
            for poll in 0..=FLASH_POLLS {
                status = self.status(io);
                if status & FLASH_DONE != 0 {
                    break;
                }
                if poll != FLASH_POLLS {
                    delay(io, 1)?;
                }
            }
            if status & (FLASH_DONE | FLASH_ERROR) == FLASH_DONE {
                return Ok(match self.access {
                    NvmAccess::FlashBar => {
                        io.flash_read32(FDATA0) & if bytes == 1 { 0xff } else { 0xffff }
                    }
                    NvmAccess::LanMemory => io.read32(FLASH_AT + FDATA0),
                });
            }
            let status = self.status(io);
            if status & FLASH_ERROR == 0 && status & FLASH_DONE == 0 {
                // "Timeout error - flash cycle did not complete."
                return Err(Error::NvmTimeout);
            }
        }
        Err(Error::NvmRead)
    }

    /// e1000_valid_nvm_bank_detect_ich8lan: the bank whose word 0x13 has
    /// bits 15:14 = 10. The reference goes on with bank 0 when neither
    /// has, and then repairs the image; this driver cannot repair and
    /// refuses.
    fn bank(&self, io: &mut impl Io) -> Result<u32, Error> {
        for bank in 0..2 {
            let signature = match self.access {
                NvmAccess::FlashBar => {
                    self.read(io, 0x13 * 2 + 1 + bank * self.bank_words * 2, 1)?
                }
                NvmAccess::LanMemory => self.read(io, (0x13 + bank * self.bank_words) * 2, 4)? >> 8,
            };
            if signature & 0xc0 == 0x80 {
                return Ok(bank);
            }
        }
        Err(Error::NvmNoValidBank)
    }

    /// e1000_read_nvm_ich8lan and e1000_read_nvm_spt for one word: bounded
    /// to the image, one word cycle, or the doubleword that holds it.
    fn word(&self, io: &mut impl Io, bank: u32, word: u32) -> Result<u16, Error> {
        if word >= NVM_WORDS.min(self.bank_words) {
            return Err(Error::ExtendedConfiguration);
        }
        let at = bank * self.bank_words + word;
        match self.access {
            NvmAccess::FlashBar => Ok(self.read(io, at * 2, 2)? as u16),
            NvmAccess::LanMemory => {
                let pair = self.read(io, (at & !1) * 2, 4)?;
                Ok(if at & 1 == 0 { pair } else { pair >> 16 } as u16)
            }
        }
    }

    /// e1000_validate_nvm_checksum_ich8lan without its repair. Never
    /// writes: see [`Checksum`].
    fn checksum(&self, io: &mut impl Io, bank: u32) -> Result<Checksum, Error> {
        // NVM_COMPAT bit 0 (NVM_COMPAT_VALID_CSUM), `pch_lpt` and later.
        if self.word(io, bank, 3)? & 1 == 0 {
            return Ok(Checksum::Unset);
        }
        let mut sum = 0u16;
        for word in 0..=0x3f {
            sum = sum.wrapping_add(self.word(io, bank, word)?);
        }
        Ok(if sum == 0xbaba {
            Checksum::Valid
        } else {
            Checksum::Bad
        })
    }
}

/// One extended-configuration entry's PHY write, as
/// e1000_write_phy_reg_hv_locked performs it for `offset` (page << 5 |
/// register): pages 1 to 767 go through the address and data ports at MDIO
/// address 2, page 0 at address 2, pages from 768 at address 1 with 768
/// itself selected as page 0. Page 800 is refused before any write.
fn write_configuration_entry(io: &mut impl Io, offset: u16, value: u16) -> Result<(), Error> {
    let (page, reg) = (offset >> 5, (offset & 0x1f) as u8);
    if page > 0 && page < 768 {
        // e1000_access_phy_debug_regs_hv.
        mdic(io, 2, 16, Some(offset & 0x3f))?;
        mdic(io, 2, 17, Some(value))?;
        return Ok(());
    }
    if reg > 15 {
        mdic(io, 1, 31, Some(if page == 768 { 0 } else { page << 5 }))?;
    }
    mdic(io, if page >= 768 { 1 } else { 2 }, reg, Some(value))?;
    Ok(())
}

/// The PHY's wake-up page, reached by its own enable, address and data
/// sequence in the reference (e1000_access_phy_wakeup_reg_bm).
const WAKEUP_PAGE: u16 = 800;

/// e1000_sw_lcd_config_ich8lan, under the PHY semaphore, after the last
/// PHY reset: when the platform straps PHY configuration to software and
/// the extended configuration is not empty, write the SMBus address and
/// LED configuration (always software's on these MAC types), then each
/// PHY register the extended configuration names. The image is read and
/// judged first (valid bank, checksum, every entry in range and writable),
/// so an NVM refusal precedes the first PHY write it would have decided.
fn load_lcd_configuration(
    io: &mut impl Io,
    generation: &Generation,
    log: &mut Attempt,
) -> Result<(), Error> {
    if io.read32(FEXTNVM) & SOFTWARE_CONFIG == 0 {
        return Ok(());
    }
    let control = io.read32(EXTCNF_CTRL);
    let entries = (io.read32(EXTCNF_SIZE) & 0x00ff_0000) >> 16;
    if entries == 0 {
        return Ok(());
    }
    // The pointer is in doublewords.
    let pointer = ((control & 0x0fff_0000) >> 16) << 1;
    log.step(Step::LcdConfig);
    let mut record = NvmRecord {
        access: generation.nvm,
        pointer: pointer as u16,
        entries: entries as u8,
        bank: None,
        checksum: None,
        loaded: 0,
        entry: None,
        no_smbus_frequency: false,
    };
    log.nvm = Some(record);
    let flash = Flash::open(io, generation.nvm)?;
    let bank = flash.bank(io)?;
    record.bank = Some(bank as u8);
    log.nvm = Some(record);
    let checksum = flash.checksum(io, bank)?;
    record.checksum = Some(checksum);
    log.nvm = Some(record);
    if checksum == Checksum::Bad {
        return Err(Error::NvmChecksum);
    }
    // (value, register) pairs; register 31 carries the page for those
    // that follow.
    let mut table = [(0u16, 0u16); 255];
    let mut page = 0u16;
    for index in 0..entries {
        record.entry = Some(index as u8);
        log.nvm = Some(record);
        let value = flash.word(io, bank, pointer + index * 2)?;
        let address = flash.word(io, bank, pointer + index * 2 + 1)?;
        if address == 31 {
            page = value;
        } else if (address & 0x1f | page) >> 5 == WAKEUP_PAGE {
            return Err(Error::ExtendedConfiguration);
        }
        table[index as usize] = (value, address);
    }
    record.entry = None;
    // e1000_write_smbus_addr: the strapped address, valid, with PEC, and
    // the strapped frequency (these PHYs are all the reference's i217 type).
    let strap = io.read32(STRAP);
    let mut smbus = phy(io, 768, 26, None)? & !0x7f;
    smbus |= ((strap & 0x00fe_0000) >> 17) as u16 | 0x200 | 0x80;
    match (strap & 0x3000) >> 12 {
        0 => record.no_smbus_frequency = true,
        strapped => {
            let frequency = (strapped - 1) as u16;
            smbus = (smbus & !0x1100) | (frequency & 1) << 8 | (frequency & 2) << 11;
        }
    }
    log.nvm = Some(record);
    phy(io, 768, 26, Some(smbus))?;
    let led = io.read32(LEDCTL);
    phy(io, 768, 30, Some(led as u16))?;
    let mut page = 0u16;
    for &(value, address) in &table[..entries as usize] {
        if address == 31 {
            page = value;
            continue;
        }
        write_configuration_entry(io, address & 0x1f | page, value)?;
        record.loaded += 1;
        log.nvm = Some(record);
    }
    Ok(())
}

/// em_flush_desc_rings, where the reference runs it: after the
/// driver-loaded indication and before the reset. The MULR fix is disabled
/// first, always. Then nothing more unless configuration 0xe4 reports a
/// flush pending and the transmit ring has a length.
///
/// The reference flushes rings its own driver installed earlier. Here the
/// rings in the registers are firmware's, so the caller's rings are
/// installed first, with the engine off and in the order the reference
/// installs rings (em_initialize_transmit_unit, em_initialize_receive_unit):
/// from then on the transmit half is em_flush_tx_ring and the receive half
/// em_flush_rx_ring. `rings` is `Some` only when the kernel's DMA policy
/// armed the function for this.
fn flush_rings(
    io: &mut impl Io,
    rings: Option<FlushRings>,
    log: &mut Attempt,
) -> Result<(), Error> {
    update(io, FEXTNVM11, 0, 0x2000);
    let tdlen = io.read32(TDLEN);
    if io.read_config32(PENDING) & FLUSH_REQUIRED == 0 {
        return Ok(());
    }
    if tdlen == 0 {
        log.flush_ring_empty = true;
        return Ok(());
    }
    log.step(Step::Flush);
    let Some(rings) = rings else {
        // Not pending when the DMA decision was taken: never armed.
        log.flush = Some(FlushRecord {
            tdlen,
            ..FlushRecord::default()
        });
        return Err(Error::InheritedDescriptors);
    };
    let mut record = FlushRecord {
        tdlen,
        armed: true,
        dma: FlushDma::Contained,
        tx: true,
        ..FlushRecord::default()
    };
    log.flush = Some(record);
    let tctl = io.read32(TCTL);
    if tctl & 2 != 0 {
        io.write32(TCTL, tctl & !2);
        io.read32(STATUS);
    }
    install_ring(io, TDBAL, rings.tx, rings.tx_bytes);
    // em_flush_tx_ring: enable, one descriptor (the caller wrote it and
    // every other), the tail moved, 250 us (1 ms here). The reference
    // writes its own clean index to the tail of a ring whose head the
    // hardware already advanced; on this freshly installed ring (head 0)
    // the tail that hands over exactly one descriptor is 1.
    io.write32(TCTL, tctl | 2);
    io.write32(TDBAL + 0x18, 1);
    delay(io, 1)?;
    // "recheck, maybe the fault is caused by the rx ring".
    if io.read_config32(PENDING) & FLUSH_REQUIRED != 0 {
        record.pending_after_tx = true;
        record.rx = true;
        log.flush = Some(record);
        // em_flush_rx_ring.
        let rctl = io.read32(RCTL);
        io.write32(RCTL, rctl & !2);
        io.read32(STATUS);
        delay(io, 1)?;
        install_ring(io, RDBAL, rings.rx, rings.rx_bytes);
        // Prefetch threshold 31, host threshold 1, in descriptors.
        let thresholds = io.read32(RXDCTL) & 0xffff_c000;
        io.write32(RXDCTL, thresholds | 0x1f | (1 << 8) | (1 << 24));
        // "momentarily enable the RX ring for the changes to take effect".
        io.write32(RCTL, rctl | 2);
        io.read32(STATUS);
        delay(io, 1)?;
        io.write32(RCTL, rctl & !2);
    }
    // Stricter than the reference, which resets whatever the indication
    // then says: the flush is judged by its effect. Still pending, the
    // reset is withheld.
    if io.read_config32(PENDING) & FLUSH_REQUIRED != 0 && !cfg!(absd_mutant_i219_flush_unverified) {
        record.pending_after = true;
        log.flush = Some(record);
        return Err(Error::FlushIncomplete);
    }
    Ok(())
}

/// Length, base high, base low, tail 0, head 0: an empty ring at `base`.
fn install_ring(io: &mut impl Io, registers: u32, base: u64, bytes: u32) {
    io.write32(registers + 8, bytes);
    io.write32(registers + 4, (base >> 32) as u32);
    io.write32(registers, base as u32);
    io.write32(registers + 0x18, 0);
    io.write32(registers + 0x10, 0);
}

/// e1000_get_cfg_done_ich8lan after a PHY reset: 10 ms, then wait for the
/// hardware's configuration cycle (LAN_INIT_DONE) and clear it with the
/// PHY-reset-asserted bit. As the reference, a cycle that does not show
/// within the wait is noted and not fatal. The reference also fails here
/// when the NVM holds no valid image; this driver reads the NVM only when
/// it has a PHY configuration to load from it, and otherwise refuses an
/// unusable station address instead.
fn configuration_done(io: &mut impl Io, log: &mut Attempt) -> Result<(), Error> {
    delay(io, 10)?;
    let mut seen = false;
    for _ in 0..150 {
        if io.read32(STATUS) & 0x200 != 0 {
            seen = true;
            break;
        }
        delay(io, 1)?;
    }
    log.lan_init_wait_expired |= !seen;
    update(io, STATUS, 0x600, 0);
    Ok(())
}

/// e1000_phy_is_accessible_pchlan, under the PHY semaphore: the PHY answers
/// if both identifier registers read without error and neither is all ones
/// (two tries). Without firmware the reference then takes the PHY and the
/// MAC out of forced-SMBus mode; with firmware that is firmware's to do.
fn phy_answers(io: &mut impl Io, seen: &mut PhyPreflight) -> Result<bool, Error> {
    let mut id = None;
    for _ in 0..2 {
        let read = (|| {
            let high = phy(io, 0, 2, None)?;
            let low = phy(io, 0, 3, None)?;
            Ok((high, low))
        })();
        match read {
            Ok((high, low)) if high != 0xffff && low != 0xffff => {
                id = Some(u32::from(high) << 16 | u32::from(low));
                break;
            }
            Err(Error::TimerUnavailable) => return Err(Error::TimerUnavailable),
            _ => {}
        }
    }
    let Some(id) = id else {
        return Ok(false);
    };
    seen.id = Some(id);
    // "Only unforce SMBus if ME is not active": read now, as the reference.
    if io.read32(FWSM) & FW_VALID == 0 {
        // The reference ignores a failure of this read and write.
        match phy_update(io, 769, 23, 1, 0) {
            Err(Error::TimerUnavailable) => return Err(Error::TimerUnavailable),
            _ => update(io, CTRL_EXT, FORCE_SMBUS, 0),
        }
    }
    Ok(true)
}

/// e1000_toggle_lanphypc_pch_lpt: power-cycle the PHY through the LANPHYPC
/// pin. Bounded: 1 ms low, then at most 20 polls 5 ms apart for the
/// power-good indication (CTRL_EXT bit 2), then 30 ms. As the reference, a
/// missing indication is not an error here: the next PHY access decides.
fn toggle_lanphypc(io: &mut impl Io) -> Result<(), Error> {
    // PHY configuration counter to 50 ms.
    update(io, FEXTNVM3, 0x0c00_0000, 0x0800_0000);
    let ctrl = (io.read32(CTRL) | LANPHYPC_OVERRIDE) & !LANPHYPC_VALUE;
    io.write32(CTRL, ctrl);
    io.read32(STATUS);
    // The override is taken back whatever the clock did: left asserted
    // with the value low it would keep the PHY without power, for
    // firmware as well, until the platform is reset.
    let held = if cfg!(absd_mutant_i219_toggle_left_low) {
        delay(io, 1)?;
        Ok(())
    } else {
        delay(io, 1)
    };
    io.write32(CTRL, ctrl & !LANPHYPC_OVERRIDE);
    io.read32(STATUS);
    held?;
    for _ in 0..=20 {
        delay(io, 5)?;
        if io.read32(CTRL_EXT) & 4 != 0 {
            break;
        }
    }
    delay(io, 30)
}

/// e1000_phy_hw_reset_generic and the configuration wait that follows it
/// (e1000_get_cfg_done_ich8lan). The reference holds the reset 100 us and
/// waits 150 us after it; this interface waits 1 ms for each. The PHY
/// settings a reset discards are written once, after the last reset.
fn reset_phy(io: &mut impl Io, log: &mut Attempt) -> Result<(), Error> {
    // e1000_phy_hw_reset_generic asks first and does nothing under a block.
    if !reset_allowed(io, log)? {
        return Ok(());
    }
    acquire(io)?;
    let ctrl = io.read32(CTRL);
    io.write32(CTRL, ctrl | PHY_RESET);
    io.read32(STATUS);
    let held = delay(io, 1);
    io.write32(CTRL, ctrl);
    io.read32(STATUS);
    let waited = delay(io, 1);
    release(io);
    held.and(waited)?;
    configuration_done(io, log)
}

/// e1000_disable_ulp_lpt_lp(force): the low-power state cannot be known, so
/// it is undone unconditionally. With firmware, by request: clear the ULP
/// request and assert enforce-settings in one write, wait until firmware
/// reports the configuration undone (`waits` waits of 10 ms, one read more),
/// and only then withdraw enforce-settings. A wait that expires leaves the request
/// asserted and goes on, as the reference; a later failure withdraws it.
fn exit_ulp_by_firmware(io: &mut impl Io, waits: u32, log: &mut Attempt) -> Result<(), Error> {
    log.step(Step::UlpFirmware);
    update(io, H2ME, H2ME_ULP, H2ME_ENFORCE);
    log.enforcing = true;
    if cfg!(absd_mutant_i219_ulp_withdraw_before_done) {
        update(io, H2ME, H2ME_ENFORCE, 0);
    }
    for poll in 0..=waits {
        if io.read32(FWSM) & 0x400 == 0 {
            update(io, H2ME, H2ME_ENFORCE, 0);
            log.enforcing = false;
            return Ok(());
        }
        if poll != waits {
            delay(io, 10)?;
        }
    }
    log.ulp_exit_timed_out = true;
    Ok(())
}

/// The same without firmware: power-cycle the PHY, take PHY and MAC out of
/// forced-SMBus mode, re-enable K1, clear the ULP configuration and commit
/// it, release SMBus on PERST#, then reset the PHY and wait 50 ms.
fn exit_ulp_by_software(io: &mut impl Io, log: &mut Attempt) -> Result<(), Error> {
    log.step(Step::UlpSoftware);
    acquire(io)?;
    let done: Result<(), Error> = (|| {
        toggle_lanphypc(io)?;
        let smbus = match phy(io, 769, 23, None) {
            Ok(value) => value,
            Err(Error::TimerUnavailable) => return Err(Error::TimerUnavailable),
            Err(_) => {
                // The MAC may be in PCIe mode while the PHY is not.
                update(io, CTRL_EXT, 0, FORCE_SMBUS);
                delay(io, 50)?;
                phy(io, 769, 23, None)?
            }
        };
        phy(io, 769, 23, Some(smbus & !1))?;
        update(io, CTRL_EXT, FORCE_SMBUS, 0);
        // Hardware disabled K1 on entering ULP.
        phy_update(io, 770, 17, 0, 0x4000)?;
        let config = phy(io, 779, 16, None)? & !0x1d74;
        phy(io, 779, 16, Some(config))?;
        phy(io, 779, 16, Some(config | 1))?; // start: commit
        update(io, FEXTNVM7, 0x20, 0);
        Ok(())
    })();
    release(io);
    match done {
        Ok(()) => {}
        Err(Error::TimerUnavailable) => return Err(Error::TimerUnavailable),
        Err(_) => log.ulp_exit_incomplete = true,
    }
    reset_phy(io, log)?;
    delay(io, 50)
}

/// e1000_init_phy_workarounds_pchlan after the low-power exit: establish
/// that the PHY answers, escalating exactly as the reference does, then
/// record its as-found state. Under the PHY semaphore.
fn reach_phy<I: Io>(io: &mut Traced<'_, I>, ulp: bool, log: &mut Attempt) -> Result<(), Error> {
    log.step(Step::PhyId);
    if !phy_answers(io, &mut log.phy)? {
        log.step(Step::ForceSmbus);
        update(io, CTRL_EXT, 0, FORCE_SMBUS);
        delay(io, 50)?;
        if !phy_answers(io, &mut log.phy)? {
            if !reset_allowed(io, log)? && !cfg!(absd_mutant_i219_toggle_despite_block) {
                // "Required LANPHYPC toggle blocked by ME".
                return Err(Error::PowerToggleBlocked);
            }
            log.step(Step::Toggle);
            toggle_lanphypc(io)?;
            if !phy_answers(io, &mut log.phy)? {
                log.step(Step::Unforce);
                update(io, CTRL_EXT, FORCE_SMBUS, 0);
                if !phy_answers(io, &mut log.phy)? {
                    return Err(Error::PhyUnreachable);
                }
            }
        }
    }
    // Diagnosis only, so a read that fails costs its value and nothing
    // else. The reference reads none of these before its PHY reset; the
    // ULP configuration register does not exist on the parts without ULP
    // and is not touched there.
    log.phy.control = diagnostic(io, 0, 0)?;
    log.phy.smbus = diagnostic(io, 769, 23)?;
    if ulp {
        log.phy.ulp = diagnostic(io, 779, 16)?;
    }
    Ok(())
}

fn diagnostic(io: &mut impl Io, page: u16, reg: u8) -> Result<Option<u16>, Error> {
    match phy(io, page, reg, None) {
        Ok(value) => Ok(Some(value)),
        Err(Error::TimerUnavailable) if !cfg!(absd_mutant_i219_diagnostic_read_fatal) => {
            Err(Error::TimerUnavailable)
        }
        Err(error) if cfg!(absd_mutant_i219_diagnostic_read_fatal) => Err(error),
        Err(_) => Ok(None),
    }
}

/// The table row of the function behind `io`, from configuration register 0.
fn row(io: &mut impl Io) -> Result<&'static Device, Error> {
    crate::i219_pci::device_of(io.read_config32(0)).ok_or(Error::UnsupportedDevice)
}

/// The state as found, by reads only. An unlisted device is not read at all.
pub fn observe(io: &mut impl Io) -> Result<Preflight, Error> {
    let row = row(io)?;
    Ok(Preflight::read(io, row.id))
}

/// Reset and initialize the device whose as-found record is `seen`. A
/// refusal decided from the record writes nothing. Neither RX/TX DMA engine
/// is enabled here. On error the caller must not publish the NIC and clears
/// PCI bus mastering (`i219_pci::fence`); unless the reset outcome is unknown
/// the device is left with interrupts masked, both engines disabled, DMA
/// requests blocked and the driver-loaded indication as found.
pub fn bring_up(
    io: &mut impl Io,
    seen: &Preflight,
    log: &mut Attempt,
) -> Result<Initialized, Error> {
    *log = Attempt::default();
    first_refusal(seen.conditions())?;
    let row = seen.row().ok_or(Error::UnsupportedDevice)?;
    let mut io = Traced { io, last: (0, 0) };
    let result = match arm_for_flush(&mut io, seen, log) {
        Ok(rings) => attempt(&mut io, seen, row, rings, log),
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        log.failed = Some(Failure {
            step: log.steps().last().unwrap_or(Step::PhyId),
            error,
            register: io.last.0,
            value: io.last.1,
        });
        // An indeterminate reset forbids further MMIO. Before the first
        // state-changing write there is nothing to undo.
        let uncertain = matches!(error, Error::ResetRecoveryRequired | Error::ResetTimeout);
        if log.reached(Step::Gate) && !uncertain {
            quiesce(&mut io, seen, log);
        }
    }
    result
}

/// The probe's order, kept here so that it can be tested: the as-found
/// record is read and on the operator's screen before the first MMIO write;
/// a failed attempt is fenced (`fence`: PCI configuration accesses only,
/// reporting whether bus mastering reads back clear) before anything more
/// is printed; what the attempt did is printed whatever the outcome.
/// Owner ruling 2026-12-04 (P5): "I219 refusal: clear inherited BME only
/// when ownership and the idle state are established. A failed flush must
/// not become permission to bypass DMA policy." The caller holds the claim
/// (ownership); `idle` is [`Attempt::idle_established`]. Before that, the
/// bus master bit firmware left is left as found and reported, whatever
/// the refusal (a pending flush the policy would not arm included).
pub fn may_clear_inherited_bus_master(idle: bool) -> bool {
    // Mutant: the failure fence clears it before the device is shown idle.
    idle || cfg!(absd_mutant_i219_fence_before_idle)
}

/// The line for a failure whose inherited bus mastering is left on.
pub const BUS_MASTER_LEFT: &str = "I219 DIAG pci bus-master=left reason=not-idle\n";

/// The failure fence, under [`may_clear_inherited_bus_master`].
fn fence_if_idle(idle: bool, out: &mut impl fmt::Write, fence: impl FnOnce() -> bool) {
    if !may_clear_inherited_bus_master(idle) {
        let _ = out.write_str(BUS_MASTER_LEFT);
    } else if !fence() {
        let _ = out.write_str("I219 DIAG pci bus-master=stuck\n");
    }
}

pub fn observed_bring_up(
    io: &mut impl Io,
    out: &mut impl fmt::Write,
    fence: impl FnOnce() -> bool,
) -> Result<(Initialized, Held), Error> {
    let late = cfg!(absd_mutant_i219_record_printed_late);
    let seen = match observe(io) {
        Ok(seen) => seen,
        Err(error) => {
            let _ = Preflight::default().write_lines(out);
            fence_if_idle(false, out, fence);
            return Err(error);
        }
    };
    if !late {
        let _ = seen.write_lines(out);
    }
    let mut log = Attempt::default();
    let result = bring_up(io, &seen, &mut log);
    if late {
        let _ = seen.write_lines(out);
    }
    // After an indeterminate reset MMIO is forbidden, and the fence is not
    // proof that old DMA completed. No retry or memory reclamation follows.
    // The fence clears inherited bus mastering only once the reset has
    // established the function idle (P5).
    if result.is_err() {
        fence_if_idle(log.idle_established(), out, fence);
    }
    let _ = log.write_lines(out);
    result.map(|ready| (ready, log.held()))
}

/// The DMA decision for a pending ring flush, taken from the as-found
/// record before the first write, so that a refusal leaves the device
/// exactly as found. Nothing is asked when the reference would not flush.
/// Arming is requested only where [`flush_may_arm`] allows it: without
/// containment the function is never made a bus master for this.
fn arm_for_flush<I: Io>(
    io: &mut Traced<'_, I>,
    seen: &Preflight,
    log: &mut Attempt,
) -> Result<Option<FlushRings>, Error> {
    if !seen.flush_needed() {
        return Ok(None);
    }
    log.step(Step::Arm);
    // The values that decide it: the ring length here, cfg-e4 in the
    // as-found lines.
    io.last = (TDLEN, seen.tdlen);
    let dma = io.flush_dma();
    let armed = if flush_may_arm(dma) {
        io.arm_flush()
    } else {
        None
    };
    let rings = match armed {
        Some(rings) => rings,
        None if cfg!(absd_mutant_i219_flush_without_dma_policy) => FlushRings {
            tx: 0x10_0000,
            tx_bytes: 4096,
            rx: 0x20_0000,
            rx_bytes: 4096,
        },
        None => {
            log.flush = Some(FlushRecord {
                tdlen: seen.tdlen,
                dma,
                ..FlushRecord::default()
            });
            return Err(Error::InheritedDescriptors);
        }
    };
    for (base, bytes) in [(rings.tx, rings.tx_bytes), (rings.rx, rings.rx_bytes)] {
        if base == 0 || base & 127 != 0 || bytes == 0 || bytes & 127 != 0 {
            return Err(Error::InvalidRing);
        }
    }
    // The policy's answer says the command write was made, not that it
    // took: the flush goes ahead only on a function whose command
    // register reads back with bus mastering on.
    if io.read_config32(4) & 4 == 0 && !cfg!(absd_mutant_i219_flush_arm_unread) {
        // Armed by the policy (`dma=armed`), not established.
        log.flush = Some(FlushRecord {
            tdlen: seen.tdlen,
            armed: true,
            dma,
            ..FlushRecord::default()
        });
        return Err(Error::FlushNotArmed);
    }
    Ok(Some(rings))
}

/// [`observe`] then [`bring_up`].
pub fn initialize(io: &mut impl Io) -> Result<Initialized, Error> {
    initialize_logged(io, &mut Preflight::default(), &mut Attempt::default())
}

/// [`initialize`], leaving the as-found record in `seen` whatever the result.
pub fn initialize_observed(io: &mut impl Io, seen: &mut Preflight) -> Result<Initialized, Error> {
    initialize_logged(io, seen, &mut Attempt::default())
}

/// [`initialize_observed`], also leaving what the attempt did in `log`.
pub fn initialize_logged(
    io: &mut impl Io,
    seen: &mut Preflight,
    log: &mut Attempt,
) -> Result<Initialized, Error> {
    *seen = observe(io)?;
    bring_up(io, seen, log)
}

/// No DMA ring has been installed or enabled by this module yet. Leaves
/// interrupts masked, both engines off and DMA requests blocked, and takes
/// back what this attempt asserted towards firmware: the driver-loaded
/// indication, a forced-SMBus setting it made, an enforce-settings request
/// still outstanding, and the PHY configuration gate.
/// What a bring-up took from management firmware: the pass-through
/// filters as they were before em_init_manageability's writes, and the
/// driver-loaded indication where the attempt was the one to set it.
/// Whoever holds this owes firmware [`release_management`] once the port is no longer
/// served.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    filters: Option<(u32, u32)>,
    driver_loaded: bool,
}

/// MANC bits the bring-up changes: firmware ARP (13), management frames to
/// the host (21); and MANC2H: ports 623 and 664 to the host.
const MANC_CHANGED: u32 = (1 << 13) | (1 << 21);
const MANC2H_CHANGED: u32 = (1 << 5) | (1 << 6);

/// em_release_manageability and em_release_hw_control: give the port back
/// to management firmware. The reference sets firmware ARP and clears
/// management-to-host outright and leaves the two ports; this puts all four
/// bits back as they were found, which is the same wherever firmware ARP
/// was on, and takes the driver-loaded indication back only where the
/// bring-up set it. MMIO writes only; idempotent.
pub fn release_management(io: &mut impl Io, held: &mut Held) {
    restore_filters(io, held);
    if core::mem::take(&mut held.driver_loaded) {
        update(io, CTRL_EXT, DRIVER_LOADED, 0);
    }
}

fn restore_filters(io: &mut impl Io, held: &mut Held) {
    if cfg!(absd_mutant_i219_management_kept) {
        return;
    }
    if let Some((manc, to_host)) = held.filters.take() {
        let now = io.read32(MANC);
        io.write32(MANC, (now & !MANC_CHANGED) | (manc & MANC_CHANGED));
        let now = io.read32(MANC2H);
        io.write32(MANC2H, (now & !MANC2H_CHANGED) | (to_host & MANC2H_CHANGED));
    }
}

fn quiesce(io: &mut impl Io, seen: &Preflight, log: &mut Attempt) {
    // The one engine stop and drain (audit #4), shared with the runtime
    // disable and the operator's end.
    log.master_drain_timed_out |= !stop_engines(io);
    restore_filters(io, &mut log.held);
    log.held.driver_loaded = false;
    update(
        io,
        CTRL_EXT,
        (DRIVER_LOADED | FORCE_SMBUS) & !seen.ctrl_ext,
        0,
    );
    if log.enforcing {
        update(io, H2ME, H2ME_ENFORCE, 0);
        log.enforcing = false;
    }
    update(io, EXTCNF_CTRL, GATE_PHY_CONFIG & !seen.extcnf_ctrl, 0);
    io.read32(STATUS);
}

fn attempt<I: Io>(
    io: &mut Traced<'_, I>,
    seen: &Preflight,
    row: &Device,
    rings: Option<FlushRings>,
    log: &mut Attempt,
) -> Result<Initialized, Error> {
    delay(io, 1)?;
    log.step(Step::ResetGate);
    reset_allowed(io, log)?;
    // e1000_init_phy_workarounds_pchlan. First write of the attempt: keep
    // hardware from reconfiguring the PHY underneath the steps below.
    log.step(Step::Gate);
    update(io, EXTCNF_CTRL, 0, GATE_PHY_CONFIG);
    if !row.ulp {
        // The part has no ULP state to undo.
    } else if io.read32(FWSM) & FW_VALID != 0 {
        // e1000_disable_ulp_lpt_lp reads firmware-valid here, not earlier.
        exit_ulp_by_firmware(io, row.generation.ulp_exit_waits, log)?;
    } else {
        exit_ulp_by_software(io, log)?;
    }
    acquire(io)?;
    let reached = reach_phy(io, row.ulp, log);
    io.release();
    reached?;
    if log.phy.id.is_some_and(|id| id & !0xf != PHY_ID) {
        return Err(Error::UnsupportedPhy);
    }
    // "Check to see if able to reset PHY": asked again here, not taken
    // from the first wait.
    if reset_allowed(io, log)? {
        log.step(Step::PhyReset);
        reset_phy(io, log)?;
        if !reset_allowed(io, log)? {
            return Err(Error::ResetBlocked);
        }
    }

    // em_reset begins with em_get_hw_control: tell firmware a host driver
    // has the port, whether or not manageability is in use.
    log.step(Step::Load);
    log.held.driver_loaded = seen.ctrl_ext & DRIVER_LOADED == 0;
    update(io, CTRL_EXT, 0, DRIVER_LOADED);
    if row.generation.ring_flush_state {
        flush_rings(io, rings, log)?;
    }
    // Block new DMA, drain existing requests before changing hardware state.
    log.step(Step::Drain);
    update(io, CTRL, 0, 4);
    // e1000_disable_pcie_master_generic: the reference reports a drain that
    // does not finish and resets regardless; the reset ends all DMA.
    let mut drained = false;
    for _ in 0..100 {
        if io.read32(STATUS) & 0x80000 == 0 {
            drained = true;
            break;
        }
        delay(io, 1)?;
    }
    log.master_drain_timed_out = !drained;
    io.write32(IMC, u32::MAX);
    io.write32(RCTL, 0);
    io.write32(TCTL, 8);
    io.read32(STATUS);
    delay(io, 10)?;
    log.step(Step::Reset);
    // e1000_reset_hw_ich8lan: the PHY is reset with the MAC only when
    // firmware does not block it, asked now (before the semaphore, as the
    // reference).
    let with_phy = if reset_allowed(io, log)? {
        PHY_RESET
    } else {
        0
    };
    acquire(io)?;
    let ctrl = io.read32(CTRL);
    let vendor = io.read_config32(0) & 0xffff;
    io.write32(STRAP, vendor);
    io.write32(CTRL, ctrl | with_phy | MAC_RESET);
    // Intel expressly forbids an MMIO flush here: it can hang the device.
    if !io.delay_ms(20) {
        return Err(Error::ResetRecoveryRequired);
    }
    let vendor = io.read_config32(0) & 0xffff;
    io.write32(STRAP, vendor);
    if let Err(error) = poll(io, CTRL, MAC_RESET, 0, 100, Error::ResetTimeout) {
        // No MMIO cleanup until reset completion is known, including when
        // the poll's clock failed after the mandatory no-MMIO interval.
        return Err(if error == Error::TimerUnavailable {
            Error::ResetRecoveryRequired
        } else {
            error
        });
    }
    log.reset_confirmed = true;
    update(io, CTRL, 0, 4); // reset may clear GIO_MASTER_DISABLE
    // Reset clears SWFLAG; release after confirmed completion. An uncertain
    // reset returns above without accessing the shared semaphore again.
    io.release();
    finish_initialization(io, row.generation, seen.firmware(), with_phy != 0, log)
}

/// e1000_check_reset_block_ich8lan at one of the places the reference
/// calls it. Every place waits and decides for itself: firmware may take
/// the PHY, or give it back, at any point of the bring-up.
fn reset_allowed(io: &mut impl Io, log: &mut Attempt) -> Result<bool, Error> {
    let allowed = match log.first_reset_poll {
        Some(first) if cfg!(absd_mutant_i219_reset_block_cached) => first,
        _ => phy_reset_allowed(io)?,
    };
    log.first_reset_poll.get_or_insert(allowed);
    log.phy_reset_blocked |= !allowed;
    Ok(allowed)
}

/// e1000_check_reset_block_ich8lan: firmware allows PHY reset when FWSM bit
/// 6 is set, and may hold it clear briefly while it uses the PHY. Reads and
/// bounded waits only. As the reference's loop (`do { read; if blocked
/// wait 10 ms } while (blocked && i++ < 30)`): at most 31 reads, each
/// blocked one followed by its 10 ms, 310 ms in all.
fn phy_reset_allowed(io: &mut impl Io) -> Result<bool, Error> {
    for _ in 0..=30 {
        if io.read32(FWSM) & 0x40 != 0 {
            return Ok(true);
        }
        if cfg!(absd_mutant_i219_reset_block_read_once) {
            break;
        }
        delay(io, 10)?;
    }
    Ok(false)
}

fn finish_initialization<I: Io>(
    io: &mut Traced<'_, I>,
    generation: &Generation,
    firmware: Firmware,
    phy_was_reset: bool,
    log: &mut Attempt,
) -> Result<Initialized, Error> {
    let phy_id = log.phy.id.ok_or(Error::UnsupportedPhy)?;
    if phy_was_reset {
        // e1000_get_cfg_done_ich8lan, only when the PHY bit was written.
        log.step(Step::Nvm);
        configuration_done(io, log)?;
        delay(io, 10)?;
    }
    // Three separate reference decisions, each asked afresh, because
    // firmware may take the PHY between any two of them (the NVM reads
    // alone can take tens of milliseconds): e1000_post_phy_reset_ich8lan
    // asks before the post-reset work, e1000_oem_bits_config_ich8lan before
    // it sets the OEM restart bit, e1000_setup_link_ich8lan before the
    // copper-link setup. The work a PHY reset makes necessary is done only
    // after one.
    let post_reset = phy_was_reset && reset_allowed(io, log)?;
    if post_reset {
        log.step(Step::PhySetup);
        acquire(io)?;
        let configured = post_phy_reset(io, generation, log);
        io.release();
        configured?;
    }
    if reset_allowed(io, log)? || cfg!(absd_mutant_i219_copper_despite_block) {
        log.step(Step::Copper);
        acquire(io)?;
        let configured = (|| {
            if !post_reset {
                phy_update(io, 769, 16, 0, 0x400)?; // slow MDIO access
            }
            copper_link_setup(io)
        })();
        io.release();
        configured?;
    }
    log.step(Step::MacSetup);
    initialize_mac_bits(io, generation);
    if firmware.pass_through {
        // em_init_manageability: with pass-through manageability the
        // hardware answers ARP itself unless told not to, and the host never
        // sees those requests; management frames go to the host as well.
        // Then em_get_hw_control again, as em_if_init ends.
        log.step(Step::Manage);
        let to_host = io.read32(MANC2H);
        let manc = io.read32(MANC);
        log.held.filters = Some((manc, to_host));
        io.write32(MANC2H, to_host | (1 << 5) | (1 << 6)); // ports 623, 664
        io.write32(MANC, (manc & !(1 << 13)) | (1 << 21));
        update(io, CTRL_EXT, 0, DRIVER_LOADED);
    }

    log.step(Step::Address);
    let lo = io.read32(RAL0);
    let hi = io.read32(RAH0);
    let mac = [
        lo as u8,
        (lo >> 8) as u8,
        (lo >> 16) as u8,
        (lo >> 24) as u8,
        hi as u8,
        (hi >> 8) as u8,
    ];
    if hi & 0x8000_0000 == 0 || mac[0] & 1 != 0 || mac == [0; 6] {
        return Err(Error::InvalidMac);
    }
    // RAR0 is the host address. Other shared PCH RARs belong to firmware and
    // are not generalized from the emulated 82540's address-table geometry.
    for index in 0..32 {
        io.write32(0x5200 + index * 4, 0);
    }
    // Autonegotiation is bounded; unplugged cable is a successful idle device.
    log.step(Step::Link);
    let mut link = None;
    for _ in 0..50 {
        link = resolve_link(io)?;
        if link.is_some() {
            break;
        }
        delay(io, 100)?;
    }
    Ok(Initialized {
        mac,
        phy_id,
        link_up: link.is_some(),
        link,
    })
}

/// e1000_post_phy_reset_ich8lan, once its own reset-block check allowed it,
/// under the PHY semaphore: host wakeup cleared, slow MDIO access, the
/// extended configuration from the NVM, then the OEM bits.
fn post_phy_reset(
    io: &mut impl Io,
    generation: &Generation,
    log: &mut Attempt,
) -> Result<(), Error> {
    phy_update(io, 769, 17, 0x10, 0)?; // host wakeup after LCD reset
    phy_update(io, 769, 16, 0, 0x400)?; // slow MDIO access
    load_lcd_configuration(io, generation, log)?;
    // e1000_oem_bits_config_ich8lan(d0): with the software-configuration
    // strap, carry the platform's gigabit-disable and low-power-link-up
    // choices into the PHY, and restart negotiation only if firmware still
    // allows PHY reset now (asked here, under the semaphore, as the
    // reference): a block that arrived during the NVM reads gets the bits
    // without the restart.
    if io.read32(FEXTNVM) & SOFTWARE_CONFIG != 0 {
        let platform = io.read32(0xf10);
        let oem = phy(io, 768, 25, None)? & !0x44;
        let choices = u16::from(platform & 0x40 != 0) << 6 | u16::from(platform & 2 != 0) << 2;
        let restart = if cfg!(absd_mutant_i219_oem_restart_despite_block) {
            true
        } else {
            reset_allowed(io, log)?
        };
        phy(
            io,
            768,
            25,
            Some(oem | choices | if restart { 0x400 } else { 0 }),
        )?;
    }
    Ok(())
}

/// e1000_setup_copper_link_pch_lpt, once e1000_setup_link_ich8lan's own
/// reset-block check allowed it, under the PHY semaphore.
fn copper_link_setup(io: &mut impl Io) -> Result<(), Error> {
    // e1000_copper_link_setup_82577: CRS on transmit, downshift enabled.
    phy_update(io, 0, 22, 0, 0x8000 | (3 << 10))?;
    phy_update(io, 0, 18, 0x600, 0x400)?; // automatic MDI/MDIX
    phy_update(io, 772, 20, 0x6000, 0)?; // EEE disabled
    // IEEE advertisement selector; 10 and 100 Mb/s at both duplexes, as the
    // reference's default (e1000_phy_setup_autoneg); no pause advertisement.
    phy(io, 0, 4, Some(0x01e1))?;
    // Preserve unrelated test bits; choose automatic master/slave, 1000/full
    // (the reference never advertises 1000 half).
    phy_update(io, 0, 9, 0x1300, 0x0200)?;
    phy_update(io, 0, 0, 0x7c00, 0x1200)?; // auto-negotiation + restart
    update(
        io,
        CTRL,
        (1 << 11) | (1 << 12) | (1 << 27) | (1 << 28),
        1 << 6,
    );
    Ok(())
}

fn initialize_mac_bits(io: &mut impl Io, generation: &Generation) {
    // em_reset: 26 KB of the packet buffer to receive (the latency
    // arithmetic reads it back), and no wake-up filter left armed.
    io.write32(0x1000, 26);
    io.write32(0x5808, 0);
    update(io, 0x3004, 0, 0x50000); // analog bias after reset
    io.write32(IMC, u32::MAX);
    io.read32(0xc0);
    update(io, CTRL_EXT, 0, (1 << 22) | (1 << 20) | (1 << 17));
    for reg in [0x3828, 0x3928] {
        update(io, reg, 0x003f_003f, (1 << 22) | 0x0101_001f);
    }
    update(io, 0x3840, 0, (1 << 23) | (1 << 24) | (1 << 26) | (1 << 27));
    update(io, 0x3940, 0, (1 << 28) | (1 << 24) | (1 << 26) | (1 << 30));
    update(io, 0x5008, 0, 0xc0); // disable NFS filters
    update(io, 0x100c, 0, 0x10000); // packet-buffer ECC
    update(io, CTRL, 0, 0x80000); // memory error handling
    update(io, 0x5b00, 0x3f, 0); // DMA snooping enabled
    update(io, 0x24, 7, 7); // 8us beacon duration
    if generation.tx_dma_errata {
        // TX DMA corruption errata, Intel specification update 1.5.4.5.
        update(io, 0xf28, 0, 0x10000);
        update(io, 0x3840, 0x3000_0000, 0x2000_0000);
    }
    if generation.ring_flush_state {
        update(io, 0x5bbc, 0, 0x2000); // disable MULR fix
    }
    if generation.dma_clock_ungate {
        update(io, 0x5f04, 0, 1 << 12); // FFLT_DBG: avoid packet loss
    }
    io.write32(0x410, 0x0060_2008); // TIPG 8/8/6, gigabit full duplex
    // Flow control remains disabled, consistent with PHY advertisement.
    io.write32(0x2160, 0);
    io.write32(0x2168, 0);
}

/// The speed-dependent settings of e1000_check_for_copper_link_ich8lan for a
/// resolved link.
fn configure_link(io: &mut impl Io, row: &Device, link: Link) -> Result<(), Error> {
    let generation = row.generation;
    let link = if cfg!(absd_mutant_i219_gigabit_values_at_any_speed) {
        Link {
            mbps: 1000,
            full: true,
        }
    } else {
        link
    };
    let gigabit = link.mbps == 1000;
    let slow_half = link.mbps == 10 && !link.full;
    // Inter-packet gap: 10 half needs the long gap (and the PHY's receive
    // configuration cleared); 10/100 full uses 12 from Sunrise Point on;
    // else 8.
    let gap = if slow_half {
        0xff
    } else if generation.short_gap_at_full && link.full && !gigabit {
        0xc
    } else {
        8
    };
    update(io, TIPG, 0x3ff, gap);
    acquire(io)?;
    let result = (|| {
        phy(io, 0, 16, Some(0xb20c))?; // EMI RX configuration address
        phy(io, 0, 17, Some(u16::from(!slow_half)))?;
        // PLL clock gate: 0x3e8 at 10/100, 0xfa at 1000.
        phy_update(io, 772, 28, 0x7ff, if gigabit { 0xfa } else { 0x3e8 })?;
        if gigabit {
            phy_update(io, 770, 17, 0, 0x200)?; // K1 clock request
        }
        if !generation.pointer_gap {
        } else if gigabit {
            let gap = phy(io, 776, 20, None)?;
            if (gap >> 2) & 0x3ff < 0x18 {
                phy(io, 776, 20, Some((gap & !0xffc) | (0x18 << 2)))?;
            }
        } else {
            phy(io, 776, 20, Some(0xc023))?;
        }
        phy_update(io, 772, 20, 0x6000, 0)?;
        // Kumeran K0s minimum residency.
        let k0s = kumeran_read(io, 0x1e)?;
        kumeran_write(io, 0x1e, (k0s & !0x70) | 0x10)
    })();
    release(io);
    result?;
    if row.k1_lpt_lp {
        k1_workaround_lpt_lp(io, Some(link))?;
    }
    if generation.k1_off_mirror {
        // Mirror analog K1-off configuration, rather than assuming the
        // old 82540 has the same MAC/PHY clocking behavior. The other
        // generations write this register back unchanged in the reference;
        // that write is not made.
        let k1 = io.read32(0xf18) & 0x8000_0000;
        update(io, 0x10, 0x8000_0000, k1);
    }
    configure_platform_latency(io, link.mbps)
}

/// Kumeran (MAC-PHY interconnect) register access through KMRNCTRLSTA. The
/// reference requires 2 us after each transaction; this interface
/// conservatively waits 1 ms.
fn kumeran_read(io: &mut impl Io, offset: u32) -> Result<u16, Error> {
    io.write32(0x34, (offset << 16) | 0x20_0000);
    io.read32(STATUS);
    delay(io, 1)?;
    Ok(io.read32(0x34) as u16)
}

fn kumeran_write(io: &mut impl Io, offset: u32, value: u16) -> Result<(), Error> {
    io.write32(0x34, (offset << 16) | u32::from(value));
    io.read32(STATUS);
    delay(io, 1)
}

/// e1000_k1_workaround_lpt_lp, for the I218 parts the device table marks.
/// At 1000 Mb/s the PLL clock request is asserted with K1 briefly disabled.
/// Otherwise it is released, and a PHY of revision 5 or older on a link
/// other than 100 full gets the in-band link-status timeout for its speed
/// and the matching K1 entry condition.
fn k1_workaround_lpt_lp(io: &mut impl Io, link: Option<Link>) -> Result<(), Error> {
    const FEXTNVM6: u32 = 0x10;
    const REQUEST_PLL_CLOCK: u32 = 0x100;
    const K1_ENTRY_CONDITION: u32 = 0x200;
    let mut fextnvm6 = io.read32(FEXTNVM6);
    if link.is_some_and(|link| link.mbps == 1000) {
        acquire(io)?;
        let result = (|| {
            let k1 = kumeran_read(io, 7)?;
            kumeran_write(io, 7, k1 & !2)?;
            io.write32(FEXTNVM6, fextnvm6 | REQUEST_PLL_CLOCK);
            kumeran_write(io, 7, k1)
        })();
        release(io);
        return result;
    }
    fextnvm6 &= !REQUEST_PLL_CLOCK;
    if let Some(link) = link
        && !(link.mbps == 100 && link.full)
    {
        acquire(io)?;
        let result = (|| {
            if phy(io, 0, 3, None)? & 0xf > 5 {
                return Ok(());
            }
            let timeout = if link.mbps == 100 {
                fextnvm6 &= !K1_ENTRY_CONDITION;
                5
            } else {
                fextnvm6 |= K1_ENTRY_CONDITION;
                50
            };
            phy_update(io, 770, 18, 0x3f00, timeout << 8)
        })();
        release(io);
        result?;
    }
    io.write32(FEXTNVM6, fextnvm6);
    Ok(())
}

fn configure_platform_latency(io: &mut impl Io, mbps: u16) -> Result<(), Error> {
    // FreeBSD e1000_platform_pm_pch_lpt for a 1522-byte maximum wire frame:
    // the time to fill the receive buffer less two frames at the link speed.
    let speed = u64::from(mbps);
    let rxa = io.read32(0x1000) & 0xffff;
    if !(4..=32).contains(&rxa) {
        return Err(Error::InvalidPacketBuffer);
    }
    let mut latency_ns = u64::from(rxa * 1024 - 2 * 1522) * 8 * 1000 / speed;
    let mut value = latency_ns;
    let mut scale = 0;
    while value > 1023 {
        scale += 1;
        value = value.div_ceil(32);
    }
    if scale > 5 {
        return Err(Error::InvalidLatencyConfiguration);
    }
    let mut encoded = (scale << 10) | value as u32;
    let cap = io.read_config32(0xa8);
    let platform = (cap & 0xffff).max(cap >> 16);
    if platform & !0x1fff != 0 || ((platform >> 10) & 7) > 5 {
        return Err(Error::InvalidLatencyConfiguration);
    }
    if encoded > platform {
        encoded = platform;
        latency_ns = u64::from(platform & 1023) << (((platform >> 10) & 7) * 5);
    }
    let high_water = if latency_ns == 0 {
        0
    } else {
        i64::from(rxa) - (latency_ns * speed * 1000 / 8 / 1_000_000_000) as i64
    };
    if !(0..=31).contains(&high_water) {
        return Err(Error::InvalidLatencyConfiguration);
    }
    io.write32(
        0xf8,
        (1 << 30) | (1 << 31) | (1 << 15) | encoded | (encoded << 16),
    );
    update(io, 0xf4, 31, high_water as u32);
    update(io, 0xf0, 0, 0x1001);
    Ok(())
}

/// Everything e1000_check_for_copper_link_ich8lan does without link.
fn configure_link_down(io: &mut impl Io, row: &Device) -> Result<(), Error> {
    if row.k1_lpt_lp {
        k1_workaround_lpt_lp(io, None)?;
    }
    configure_link_down_latency(io);
    Ok(())
}

fn configure_link_down_latency(io: &mut impl Io) {
    // Intel e1000_platform_pm_pch_lpt(link=false): SEND is set, neither
    // snoop/no-snoop requirement is asserted, both encoded latencies are zero.
    // OBFF remains enabled with a zero high-water mark and unmasked interrupts.
    io.write32(0xf8, 1 << 30);
    update(io, 0xf4, 31, 0);
    update(io, 0xf0, 0, 0x1001);
}

/// Refresh a carrier transition without resetting hardware or modifying rings.
/// The caller serializes this with transmit/receive and records the returned
/// carrier state. A down result does not return ownership of any DMA memory.
/// Retry an unresolved up transition; MAC link alone can be stale during AN.
pub fn refresh_link(io: &mut impl Io) -> Result<bool, Error> {
    resolve_link(io).map(|link| link.is_some())
}

/// [`refresh_link`], reporting what was negotiated. 10 and 100 Mb/s at
/// either duplex and 1000 Mb/s full duplex are configured; 1000 Mb/s half
/// duplex is never advertised and is refused.
pub fn resolve_link(io: &mut impl Io) -> Result<Option<Link>, Error> {
    let row = row(io)?;
    let status = io.read32(STATUS);
    if status & 2 == 0 {
        configure_link_down(io, row)?;
        return Ok(None);
    }
    if row.generation.link_settle_ms != 0 {
        delay(io, row.generation.link_settle_ms)?;
    }
    acquire(io)?;
    let resolved: Result<bool, Error> = (|| {
        // Restart is self-clearing. Read BMSR twice because link status is
        // latch-low (Intel e1000_phy_has_link_generic). Require current link
        // and AN completion before applying the negotiated-speed workarounds.
        let control = phy(io, 0, 0, None)?;
        phy(io, 0, 1, None)?;
        let status = phy(io, 0, 1, None)?;
        Ok(control & 0x200 == 0 && status & 0x24 == 0x24)
    })();
    release(io);
    if !resolved? {
        configure_link_down(io, row)?;
        return Ok(None);
    }
    // Only judge speed after PHY negotiation resolves: MAC speed can retain
    // the previous link during restart. Check before speed-specific writes.
    let Some(link) = Link::of(io.read32(STATUS)) else {
        configure_link_down(io, row)?;
        return Ok(None);
    };
    if link.mbps == 1000 && !link.full {
        return Err(Error::UnsupportedLink);
    }
    configure_link(io, row, link)?;
    // Carrier can change while the MDIO workarounds run. Do not publish the
    // earlier observation if it has already ceased to hold.
    match Link::of(io.read32(STATUS)) {
        None => {
            configure_link_down(io, row)?;
            Ok(None)
        }
        Some(now) if now != link => Err(Error::UnsupportedLink),
        Some(now) => Ok(Some(now)),
    }
}

/// Program queue 0 only. Memory is caller-owned, pinned, zeroed, DMA-addressable
/// and coherent; RX descriptors must already contain valid 2048-byte buffers.
/// Counts must be multiples of eight (128-byte lengths). No DMA starts here.
pub fn configure_legacy_rings(
    io: &mut impl Io,
    tx: u64,
    tx_count: u16,
    rx: u64,
    rx_count: u16,
) -> Result<(), Error> {
    for (address, count) in [(tx, tx_count), (rx, rx_count)] {
        if address == 0
            || address & 127 != 0
            || count < 8
            || count % 8 != 0
            || count > 4096
            || address.checked_add(u64::from(count) * 16).is_none()
        {
            return Err(Error::InvalidRing);
        }
    }
    let tx_end = tx + u64::from(tx_count) * 16;
    let rx_end = rx + u64::from(rx_count) * 16;
    if tx < rx_end && rx < tx_end {
        return Err(Error::InvalidRing);
    }
    if io.read32(RCTL) & 2 != 0 || io.read32(TCTL) & 2 != 0 {
        return Err(Error::InheritedDescriptors);
    }
    // Extended RX writeback would overwrite the legacy buffer-address word.
    // RCTL is programmed from zero at activation (DTYP=0); force legacy RFCTL
    // explicitly as well, rather than relying on an inherited reset default.
    update(io, 0x5008, 1 << 15, 0);
    if io.read32(0x5008) & (1 << 15) != 0 {
        return Err(Error::InvalidRing);
    }
    // Before any ring address: a failure leaves no ring installed.
    acquire(io)?;
    let defaults = standard_frame_defaults(io);
    release(io);
    defaults?;
    for (base, address, count) in [(0x3800, tx, tx_count), (0x2800, rx, rx_count)] {
        io.write32(base, address as u32);
        io.write32(base + 4, (address >> 32) as u32);
        io.write32(base + 8, u32::from(count) * 16);
        io.write32(base + 0x10, 0);
        io.write32(
            base + 0x18,
            if base == 0x2800 {
                u32::from(count) - 1
            } else {
                0
            },
        );
    }
    io.write32(0x5000, 0); // no RX checksum offload
    io.read32(STATUS);
    Ok(())
}

/// e1000_lv_jumbo_workaround_ich8lan(hw, false), which the reference runs
/// on every receive initialization at the standard MTU for every MAC type
/// of this family: put back the MAC, Kumeran and PHY values the jumbo
/// workaround changes, whoever enabled it and whether or not the PHY was
/// reset since. The receive path of the PHY is held off meanwhile
/// (PHY 769.20 bit 14). The reference discards this function's result and
/// carries on with stale data after a failed read; here any MDIO failure
/// refuses. Semaphore held by the caller.
///
/// Once the receive gate is set it is withdrawn on every path, the
/// failures included (the reference returns with it set): a port handed
/// back to firmware must not be left unable to receive. A withdrawal that
/// cannot be confirmed (the write fails, or after a failure 769.20 does
/// not read back with the bit clear) is `ReceiveGateHeld`.
fn standard_frame_defaults(io: &mut impl Io) -> Result<(), Error> {
    const GATE: u16 = 1 << 14;
    let rx_path = phy(io, 769, 20, None)?;
    phy(io, 769, 20, Some(rx_path | GATE))?;
    let restored: Result<(), Error> = (|| {
        update(io, 0x5f04, 0xf << 14, 0); // FFLT_DBG
        update(io, RCTL, 1 << 26, 0); // keep the Ethernet CRC
        let control = kumeran_read(io, 1)?;
        kumeran_write(io, 1, control & !1)?;
        let half_duplex = kumeran_read(io, 0x10)?;
        kumeran_write(io, 0x10, (half_duplex & !(0xf << 8)) | (0xb << 8))?;
        phy_update(io, 769, 23, 0x7f << 5, 0)?;
        phy_update(io, 769, 16, 0, 1 << 13)?;
        phy_update(io, 776, 20, 0x3ff << 2, 8 << 2)?;
        phy(io, 776, 23, Some(0x7e00))?;
        phy_update(io, 770, 17, 1 << 10, 0)
    })();
    if restored.is_err() && cfg!(absd_mutant_i219_rx_gate_left) {
        return restored;
    }
    let withdrawn = phy(io, 769, 20, Some(rx_path & !GATE));
    match (restored, withdrawn) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(error), Ok(_)) => match phy(io, 769, 20, None) {
            Ok(now) if now & GATE == 0 => Err(error),
            _ => Err(Error::ReceiveGateHeld),
        },
        (_, Err(_)) => Err(Error::ReceiveGateHeld),
    }
}

/// Caller must have installed valid rings and retained their DMA allocations.
/// PCI bus mastering can remain disabled until this succeeds. Never call this
/// to recover a previous active generation; that requires qualified quiescence.
pub fn enable_legacy(io: &mut impl Io) -> Result<(), Error> {
    if !refresh_link(io)? {
        return Err(Error::LinkDown);
    }
    update(io, CTRL, 4, 0);
    // No long packets, loopback, promiscuous receive, or VLAN filtering.
    io.write32(RCTL, 2 | (1 << 15) | (1 << 26)); // broadcast, strip FCS, 2K
    // Collision threshold 15 and the reference's collision distance of 63
    // byte times (e1000_config_collision_dist_generic); they matter only at
    // half duplex.
    io.write32(TCTL, 2 | 8 | (15 << 4) | (63 << 12) | (1 << 24) | (1 << 28));
    io.read32(STATUS);
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    #[derive(Debug, PartialEq, Eq)]
    enum Op {
        Read(u32),
        Write(u32, u32),
        Config(u8),
        Delay(u32),
        /// Accesses through the flash-register BAR.
        FlashRead(u32),
        FlashWrite(u32, u32),
        /// The DMA arming request for a ring flush.
        Arm,
    }

    /// The SPI flash controller behind either access method, holding one
    /// NVM region of two banks. A reading of the reference's use of it.
    struct Chip {
        image: Vec<u8>,
        /// Byte address of the region (flash BAR method; zero otherwise).
        base: u32,
        status: u16,
        control: u16,
        address: u32,
        data: u32,
        /// Status reads that still show a cycle in progress.
        busy_reads: u32,
        /// Started cycles never set done.
        never_done: bool,
        /// Cycles that end with the error bit before one succeeds.
        error_cycles: u32,
        /// Control values written with the go bit.
        started: Vec<u16>,
        /// The data register was written.
        data_written: bool,
    }

    impl Chip {
        /// `bank` holds a valid image of `words`; the other bank is blank.
        fn new(bank: Option<usize>, words: &[u16], bank_words: usize, base: u32) -> Self {
            let mut image = std::vec![0u8; bank_words * 4];
            if let Some(bank) = bank {
                for (index, word) in words.iter().enumerate() {
                    let at = (bank * bank_words + index) * 2;
                    image[at..at + 2].copy_from_slice(&word.to_le_bytes());
                }
            }
            Self {
                image,
                base,
                status: FLASH_DESCRIPTOR_VALID,
                control: 0,
                address: 0,
                data: 0,
                busy_reads: 0,
                never_done: false,
                error_cycles: 0,
                started: Vec::new(),
                data_written: false,
            }
        }
        fn read_status(&mut self) -> u16 {
            if self.busy_reads != 0 {
                self.busy_reads -= 1;
                return self.status | FLASH_IN_PROGRESS;
            }
            self.status
        }
        fn write_status(&mut self, value: u16) {
            self.status &= !(value & 7);
        }
        fn write_control(&mut self, value: u16) {
            self.control = value & !FLASH_GO;
            if value & FLASH_GO == 0 {
                return;
            }
            self.started.push(value);
            if value & FLASH_CYCLE != 0 || self.never_done {
                return;
            }
            if self.error_cycles != 0 {
                self.error_cycles -= 1;
                self.status |= FLASH_ERROR | FLASH_DONE;
                return;
            }
            let at = (self.address - self.base) as usize;
            let mut bytes = [0u8; 4];
            let count = usize::from((value >> 8) & 3) + 1;
            bytes[..count].copy_from_slice(&self.image[at..at + count]);
            self.data = u32::from_le_bytes(bytes);
            self.status |= FLASH_DONE;
        }
        /// No write or erase cycle was started and no data was offered.
        fn only_read(&self) -> bool {
            !self.data_written && self.started.iter().all(|value| value & FLASH_CYCLE == 0)
        }
    }

    /// An image whose checksum holds: the bank signature, the
    /// checksum-valid bit, and `entries` (value, register) from word
    /// `pointer`.
    fn nvm_words(pointer: usize, entries: &[(u16, u16)]) -> Vec<u16> {
        let mut words = std::vec![0u16; pointer + entries.len() * 2];
        words[0] = 0x1234;
        words[3] = 1;
        words[0x13] = 0x8000;
        let sum = words[..0x3f]
            .iter()
            .fold(0u16, |sum, word| sum.wrapping_add(*word));
        words[0x3f] = 0xbabau16.wrapping_sub(sum);
        for (index, (value, register)) in entries.iter().enumerate() {
            words[pointer + index * 2] = *value;
            words[pointer + index * 2 + 1] = *register;
        }
        words
    }

    struct Fake {
        registers: BTreeMap<u32, u32>,
        phy: BTreeMap<(u8, u16, u8), u16>,
        page: u16,
        trace: Vec<Op>,
        pci_id: u32,
        pending: bool,
        mdio_fault: u32,
        timer_failure: Option<u32>,
        post_reset_timer_failure: bool,
        reset_finishes: bool,
        nvm_finishes: bool,
        negotiation_waits: Option<u32>,
        negotiation_pending: bool,
        bmsr_latched: Option<u16>,
        /// FWSM reads left before firmware sets reset-allowed (bit 6).
        reset_allowed_after: Option<u32>,
        /// The PHY has power. It answers MDIO only when it also agrees with
        /// the MAC about the interconnect: PHY 769.23 bit 0 (SMBus) equal to
        /// CTRL_EXT forced-SMBus.
        phy_alive: bool,
        /// A LANPHYPC toggle powers the PHY up, in this SMBus mode.
        toggle_revives: Option<bool>,
        /// The toggle raises the power-good indication (CTRL_EXT bit 2).
        power_good: bool,
        toggles: u32,
        toggle_low: bool,
        /// The clock fails while the LANPHYPC pin is held low.
        clock_fails_while_low: bool,
        /// FWSM reads that still show ULP configured after a well-formed
        /// request (ULP clear, enforce set); `None`: firmware never answers.
        ulp_done_after: Option<u32>,
        ulp_requested: bool,
        phy_reset_finishes: bool,
        /// STATUS link bits once negotiation completes.
        negotiated: u32,
        /// Configuration register 0xa8 (platform latency tolerance).
        ltr: u32,
        /// Kumeran registers behind KMRNCTRLSTA, by offset.
        kumeran: BTreeMap<u32, u16>,
        /// Firmware blocks PHY reset again once the PHY has been reset.
        reblock_after_phy_reset: bool,
        /// PHY registers whose reads end with the MDIO error bit until the
        /// MAC reset.
        unreadable: Vec<(u8, u16, u8)>,
        /// Firmware changes its mind once: at the first write to this
        /// register with all these bits set, PHY reset becomes allowed
        /// (true) or blocked (false).
        fwsm_turns: Option<(u32, u32, bool)>,
        chip: Option<Chip>,
        /// The Lynx Point flash-register BAR is assigned and mapped.
        flash_bar: bool,
        /// PCI bus mastering as found.
        bus_master: bool,
        /// What the kernel's DMA policy answers a ring-flush arming request.
        arm: Option<FlushRings>,
        /// What the kernel reports about containment before arming.
        dma: FlushDma,
        /// The pending-flush indication clears with the transmit flush (1)
        /// or with the receive flush (2); 0: it stays.
        flush_clears: u8,
        /// The clock fails once the flush has enabled the transmit engine.
        flush_fails_clock: bool,
        /// Firmware takes the PHY (blocks PHY reset for good) as the first
        /// flash cycle starts, by either access method.
        block_at_flash_cycle: bool,
        /// An arming the policy grants sets bus mastering in the command
        /// register (false: the write does not take).
        arm_takes: bool,
        /// The clock fails at the delay that follows the next Kumeran
        /// transaction, once.
        kumeran_clock_fails: bool,
        fail_next_delay: bool,
        /// PHY 769.20 bit 14 (the receive gate) does not come off.
        rx_gate_stuck: bool,
    }

    impl Fake {
        fn new() -> Self {
            let mut registers = BTreeMap::new();
            registers.insert(FWSM, 0x40);
            registers.insert(0x5400, 0x33221102);
            registers.insert(0x5404, 0x80005544);
            registers.insert(0x1000, 26);
            let mut phy = BTreeMap::new();
            phy.insert((2, 0, 2), (PHY_ID >> 16) as u16);
            phy.insert((2, 0, 3), PHY_ID as u16 | 1);
            // Nonzero inherited configuration exercises masked writes rather
            // than making every read/modify/write pass against zero.
            phy.insert((2, 0, 22), 0x0c15);
            phy.insert((2, 0, 18), 0x0225);
            phy.insert((2, 0, 9), 0x1901);
            phy.insert((1, 772, 20), 0x6041);
            phy.insert((1, 772, 28), 0xa555);
            phy.insert((1, 776, 20), 0xa003);
            registers.insert(0xf4, 0x5a00_0017);
            registers.insert(0xf0, 0x0055_0080);
            registers.insert(0x10, 0x8000_0140);
            registers.insert(0xf18, 0x8000_0000);
            Self {
                registers,
                phy,
                page: 0,
                trace: Vec::new(),
                pci_id: 0x15b7_8086,
                pending: false,
                mdio_fault: 0,
                timer_failure: None,
                post_reset_timer_failure: false,
                reset_finishes: true,
                nvm_finishes: true,
                negotiation_waits: None,
                negotiation_pending: false,
                bmsr_latched: None,
                reset_allowed_after: None,
                phy_alive: true,
                toggle_revives: None,
                power_good: true,
                toggles: 0,
                toggle_low: false,
                clock_fails_while_low: false,
                ulp_done_after: Some(0),
                ulp_requested: false,
                phy_reset_finishes: true,
                negotiated: 0x83,
                ltr: 0,
                kumeran: BTreeMap::new(),
                reblock_after_phy_reset: false,
                fwsm_turns: None,
                unreadable: Vec::new(),
                chip: None,
                flash_bar: false,
                bus_master: false,
                arm: None,
                dma: FlushDma::Unavailable,
                flush_clears: 0,
                flush_fails_clock: false,
                block_at_flash_cycle: false,
                arm_takes: true,
                kumeran_clock_fails: false,
                fail_next_delay: false,
                rx_gate_stuck: false,
            }
        }
        /// A flash cycle was started (the go bit written).
        fn flash_cycle(&mut self, control: u32) {
            if control & u32::from(FLASH_GO) != 0 && core::mem::take(&mut self.block_at_flash_cycle)
            {
                self.reset_allowed_after = None;
                *self.registers.entry(FWSM).or_default() &= !0x40;
            }
        }
        fn wrote_reset(&self) -> bool {
            self.trace
                .iter()
                .any(|op| matches!(op, Op::Write(CTRL, v) if v & MAC_RESET != 0))
        }
        fn lan_flash(&self) -> bool {
            crate::i219_pci::device_of(self.pci_id)
                .is_some_and(|row| row.generation.nvm == NvmAccess::LanMemory)
        }
        /// An NVM whose extended configuration holds `entries`, reached
        /// the way this device's generation reaches it, with the straps
        /// that make the bring-up load it.
        fn load_nvm(&mut self, bank: Option<usize>, entries: &[(u16, u16)]) {
            let words = nvm_words(0x50, entries);
            self.registers.insert(FEXTNVM, SOFTWARE_CONFIG);
            self.registers
                .insert(EXTCNF_SIZE, (entries.len() as u32) << 16);
            self.registers.insert(EXTCNF_CTRL, 0x28 << 16);
            if self.lan_flash() {
                // One 4 KiB sector strapped: two banks of 1024 words.
                self.chip = Some(Chip::new(bank, &words, 1024, 0));
            } else {
                self.chip = Some(Chip::new(bank, &words, 1024, 0x3000));
                self.flash_bar = true;
            }
        }
        fn enabled_dma(&self) -> bool {
            self.trace
                .iter()
                .any(|op| matches!(op, Op::Write(RCTL | TCTL, v) if v & 2 != 0))
        }
    }

    impl Io for Fake {
        fn read32(&mut self, offset: u32) -> u32 {
            self.trace.push(Op::Read(offset));
            if offset == FWSM
                && let Some(left) = self.reset_allowed_after.as_mut()
            {
                if *left == 0 {
                    *self.registers.entry(FWSM).or_default() |= 0x40;
                } else {
                    *left -= 1;
                }
            }
            if offset == FWSM
                && self.ulp_requested
                && let Some(left) = self.ulp_done_after.as_mut()
            {
                if *left == 0 {
                    *self.registers.entry(FWSM).or_default() &= !0x400;
                } else {
                    *left -= 1;
                }
            }
            if self.lan_flash()
                && let Some(chip) = self.chip.as_mut()
            {
                match offset.wrapping_sub(FLASH_AT) {
                    HSFSTS => {
                        return u32::from(chip.read_status()) | u32::from(chip.control) << 16;
                    }
                    FADDR => return chip.address,
                    FDATA0 => return chip.data,
                    _ => {}
                }
            }
            self.registers.get(&offset).copied().unwrap_or(0)
        }
        fn write32(&mut self, offset: u32, value: u32) {
            self.trace.push(Op::Write(offset, value));
            if offset == STRAP {
                return; // straps are read-only
            }
            if self.lan_flash() && self.chip.is_some() && offset == FLASH_AT + HSFSTS {
                self.flash_cycle(value >> 16);
            }
            if self.lan_flash()
                && let Some(chip) = self.chip.as_mut()
            {
                match offset.wrapping_sub(FLASH_AT) {
                    HSFSTS => {
                        chip.write_status(value as u16);
                        chip.write_control((value >> 16) as u16);
                        return;
                    }
                    FADDR => return chip.address = value,
                    FDATA0 => return chip.data_written = true,
                    _ => {}
                }
            }
            // The transmit flush: the tail moved with the engine enabled;
            // the receive flush: the engine enabled after the thresholds.
            let on = |io: &Self, reg| io.registers.get(&reg).copied().unwrap_or(0) & 2 != 0;
            if (self.flush_clears == 1 && offset == TDBAL + 0x18 && on(self, TCTL))
                || (self.flush_clears == 2
                    && offset == RCTL
                    && value & 2 != 0
                    && self.registers.contains_key(&RXDCTL))
            {
                self.pending = false;
            }
            if let Some((register, bits, allow)) = self.fwsm_turns
                && offset == register
                && value & bits == bits
            {
                self.fwsm_turns = None;
                let fwsm = self.registers.entry(FWSM).or_default();
                *fwsm = if allow { *fwsm | 0x40 } else { *fwsm & !0x40 };
            }
            if offset == MDIC {
                let address = ((value >> 21) & 31) as u8;
                let reg = ((value >> 16) & 31) as u8;
                let key = (address, if reg <= 15 { 0 } else { self.page }, reg);
                let mut response = value | 0x1000_0000;
                let forced = self.registers.get(&CTRL_EXT).copied().unwrap_or(0) & FORCE_SMBUS != 0;
                let smbus = self.phy.get(&(1, 769, 23)).copied().unwrap_or(0) & 1 != 0;
                if !self.phy_alive || forced != smbus {
                    response |= 0x4000_0000;
                } else if value & 0x0400_0000 != 0 {
                    if reg == 31 && address == 1 {
                        self.page = (value as u16) >> 5;
                    } else {
                        let stuck = if self.rx_gate_stuck && key == (1, 769, 20) {
                            1 << 14
                        } else {
                            0
                        };
                        self.phy.insert(key, value as u16 | stuck);
                        if key == (2, 0, 0) && value & 0x200 != 0 {
                            self.negotiation_pending = true;
                            self.phy.insert((2, 0, 1), 0);
                            self.bmsr_latched = Some(0);
                        }
                    }
                } else if self.unreadable.contains(&key) && !self.wrote_reset() {
                    response |= 0x4000_0000;
                } else {
                    let data = if key == (2, 0, 1) {
                        self.bmsr_latched
                            .take()
                            .unwrap_or_else(|| self.phy.get(&key).copied().unwrap_or(0))
                    } else {
                        self.phy.get(&key).copied().unwrap_or(0)
                    };
                    response = (response & !0xffff) | u32::from(data);
                }
                // A fault flips ready or address bits, or forces the error bit.
                self.registers.insert(
                    offset,
                    (response ^ self.mdio_fault) | (self.mdio_fault & 0x4000_0000),
                );
            } else if offset == 0x34 {
                self.fail_next_delay |= core::mem::take(&mut self.kumeran_clock_fails);
                let at = (value >> 16) & 0x1f;
                if value & 0x20_0000 != 0 {
                    let data = self.kumeran.get(&at).copied().unwrap_or(0);
                    self.registers
                        .insert(offset, value & !0xffff | u32::from(data));
                } else {
                    self.kumeran.insert(at, value as u16);
                    self.registers.insert(offset, value);
                }
            } else if offset == H2ME {
                self.ulp_requested = value & (H2ME_ULP | H2ME_ENFORCE) == H2ME_ENFORCE;
                self.registers.insert(offset, value);
            } else if offset == CTRL && value & LANPHYPC_OVERRIDE != 0 {
                self.toggle_low = value & LANPHYPC_VALUE == 0;
                self.registers.insert(offset, value);
            } else if offset == CTRL && self.toggle_low {
                self.toggle_low = false;
                self.toggles += 1;
                if let Some(smbus) = self.toggle_revives {
                    self.phy_alive = true;
                    self.phy.insert((1, 769, 23), u16::from(smbus));
                }
                if self.power_good {
                    *self.registers.entry(CTRL_EXT).or_default() |= 4;
                }
                self.registers.insert(offset, value);
            } else if offset == CTRL && value & (MAC_RESET | PHY_RESET) == PHY_RESET {
                if self.phy_reset_finishes {
                    *self.registers.entry(STATUS).or_default() |= 0x600;
                }
                if self.reblock_after_phy_reset {
                    *self.registers.entry(FWSM).or_default() &= !0x40;
                }
                self.registers.insert(offset, value);
            } else if offset == CTRL && value & MAC_RESET != 0 {
                self.registers
                    .insert(offset, if self.reset_finishes { 0 } else { value });
                if self.nvm_finishes && value & PHY_RESET != 0 {
                    let status = self.registers.get(&STATUS).copied().unwrap_or(0);
                    self.registers.insert(STATUS, status | 0x600);
                }
                // The semaphore and gate go; the extended-configuration
                // pointer is reloaded from the NVM.
                let pointer = self.registers.get(&EXTCNF_CTRL).copied().unwrap_or(0);
                self.registers.insert(EXTCNF_CTRL, pointer & 0x0fff_0000);
            } else {
                self.registers.insert(offset, value);
            }
        }
        fn read_config32(&mut self, offset: u8) -> u32 {
            self.trace.push(Op::Config(offset));
            match offset {
                0 => self.pci_id,
                4 if self.bus_master => 4,
                0xe4 if self.pending => 0x100,
                0xa8 => self.ltr,
                _ => 0,
            }
        }
        fn flash_mapped(&mut self) -> bool {
            self.flash_bar
        }
        fn flash_read16(&mut self, offset: u32) -> u16 {
            self.trace.push(Op::FlashRead(offset));
            let chip = self.chip.as_mut().unwrap();
            match offset {
                HSFSTS => chip.read_status(),
                HSFCTL => chip.control,
                _ => panic!("flash read16 at {offset:#x}"),
            }
        }
        fn flash_read32(&mut self, offset: u32) -> u32 {
            self.trace.push(Op::FlashRead(offset));
            let chip = self.chip.as_mut().unwrap();
            match offset {
                // One sector at the region base.
                GFPREG => (chip.base >> 12) | (chip.base >> 12) << 16,
                FADDR => chip.address,
                FDATA0 => chip.data,
                _ => panic!("flash read32 at {offset:#x}"),
            }
        }
        fn flash_write16(&mut self, offset: u32, value: u16) {
            self.trace.push(Op::FlashWrite(offset, u32::from(value)));
            if offset == HSFCTL {
                self.flash_cycle(u32::from(value));
            }
            let chip = self.chip.as_mut().unwrap();
            match offset {
                HSFSTS => chip.write_status(value),
                HSFCTL => chip.write_control(value),
                _ => panic!("flash write16 at {offset:#x}"),
            }
        }
        fn flash_write32(&mut self, offset: u32, value: u32) {
            self.trace.push(Op::FlashWrite(offset, value));
            let chip = self.chip.as_mut().unwrap();
            match offset {
                FADDR => chip.address = value,
                FDATA0 => chip.data_written = true,
                _ => panic!("flash write32 at {offset:#x}"),
            }
        }
        fn arm_flush(&mut self) -> Option<FlushRings> {
            self.trace.push(Op::Arm);
            self.bus_master |= self.arm.is_some() && self.arm_takes;
            self.arm
        }
        fn flush_dma(&mut self) -> FlushDma {
            self.dma
        }
        fn delay_ms(&mut self, ms: u32) -> bool {
            self.trace.push(Op::Delay(ms));
            if core::mem::take(&mut self.fail_next_delay) {
                return false;
            }
            if self.negotiation_pending
                && ms == 100
                && let Some(waits) = self.negotiation_waits.as_mut()
            {
                *waits = waits.saturating_sub(1);
                if *waits == 0 {
                    self.negotiation_pending = false;
                    let control = self.phy[&(2, 0, 0)] & !0x200;
                    self.phy.insert((2, 0, 0), control);
                    self.phy.insert((2, 0, 1), 0x24);
                    let status = self.registers.get(&STATUS).copied().unwrap_or(0);
                    self.registers
                        .insert(STATUS, (status & !0xc3) | self.negotiated);
                }
            }
            self.timer_failure != Some(ms)
                && !(self.post_reset_timer_failure && self.wrote_reset() && ms == 1)
                && !(self.clock_fails_while_low && self.toggle_low)
                && !(self.flush_fails_clock
                    && self.registers.get(&TCTL).copied().unwrap_or(0) & 2 != 0)
        }
    }

    #[test]
    fn unsupported_device_never_touches_mmio() {
        let mut io = Fake::new();
        io.pci_id = 0x100e8086;
        assert_eq!(initialize(&mut io), Err(Error::UnsupportedDevice));
        assert_eq!(io.trace, [Op::Config(0)]);
    }

    #[test]
    fn firmware_and_inherited_states_refuse_before_reset_or_dma() {
        // An engine firmware left on, a flush pending, bus mastering off:
        // the one inherited state still refused from the record.
        let mut io = Fake::new();
        io.pending = true;
        io.registers.insert(TDLEN, 0x1000);
        io.registers.insert(RCTL, 2);
        assert_eq!(initialize(&mut io), Err(Error::InheritedDescriptors));
        assert!(!io.wrote_reset());
        assert!(!io.enabled_dma());
        assert!(writes(&io).is_empty() && !io.trace.contains(&Op::Arm));
    }

    fn writes(io: &Fake) -> Vec<(u32, u32)> {
        io.trace
            .iter()
            .filter_map(|op| match op {
                Op::Write(reg, value) => Some((*reg, *value)),
                _ => None,
            })
            .collect()
    }

    fn lines(seen: &Preflight) -> std::string::String {
        let mut text = std::string::String::new();
        seen.write_lines(&mut text).unwrap();
        text
    }

    fn tried(log: &Attempt) -> std::string::String {
        let mut text = std::string::String::new();
        log.write_lines(&mut text).unwrap();
        text
    }

    const READ: u32 = 0x0800_0000;
    const WRITE: u32 = 0x0400_0000;
    /// Semaphore writes once the PHY configuration gate is set.
    const GATE: (u32, u32) = (EXTCNF_CTRL, GATE_PHY_CONFIG);
    const TAKE: (u32, u32) = (EXTCNF_CTRL, GATE_PHY_CONFIG | SWFLAG);
    const GIVE: (u32, u32) = GATE;
    /// Unequal lengths, as the kernel's shared e1000 rings are: each
    /// must reach its own register.
    const RINGS: FlushRings = FlushRings {
        tx: 0x10_0000,
        tx_bytes: 256,
        rx: 0x20_0000,
        rx_bytes: 512,
    };

    // HV PHY addressing: address 2 for page 0, address 1 for the page
    // select (register 31) and the paged registers.
    fn select(page: u32) -> (u32, u32) {
        (MDIC, WRITE | 1 << 21 | 31 << 16 | page << 5)
    }
    fn get(address: u32, reg: u32) -> (u32, u32) {
        (MDIC, READ | address << 21 | reg << 16)
    }
    fn put(address: u32, reg: u32, value: u32) -> (u32, u32) {
        (MDIC, WRITE | address << 21 | reg << 16 | value)
    }

    /// A state that still refuses is refused from the record: no write at
    /// all, alone or together with states the bring-up now handles.
    #[test]
    fn refusals_perform_exactly_the_writes_they_performed_before_diagnosis() {
        type Setup = fn(&mut Fake);
        let cases: [(Setup, Error); 3] = [
            (
                // A flush is due and the DMA policy does not arm.
                |io| {
                    io.pending = true;
                    io.registers.insert(TDLEN, 0x1000);
                },
                Error::InheritedDescriptors,
            ),
            (
                // A flush is due with an engine on and bus mastering off.
                |io| {
                    io.pending = true;
                    io.registers.insert(TDLEN, 0x1000);
                    io.registers.insert(TCTL, 2);
                    io.arm = Some(RINGS);
                    io.dma = FlushDma::Contained;
                },
                Error::InheritedDescriptors,
            ),
            (
                |io| {
                    // Everything at once, as a laptop might be left.
                    io.registers.insert(FWSM, 0x8400);
                    io.registers.insert(CTRL_EXT, 0x800);
                    io.registers.insert(FEXTNVM, 1 << 27);
                    io.registers.insert(EXTCNF_SIZE, 0x00ff_0000);
                    io.registers.insert(RCTL, 2);
                    io.registers.insert(TCTL, 2);
                    io.registers.insert(TDLEN, 0x1000);
                    io.pending = true;
                    io.phy.insert((2, 0, 0), 0xc00);
                    io.phy.insert((1, 769, 23), 1);
                },
                Error::InheritedDescriptors,
            ),
        ];
        for (index, (setup, error)) in cases.into_iter().enumerate() {
            let mut io = Fake::new();
            setup(&mut io);
            assert_eq!(initialize(&mut io), Err(error), "case {index}");
            assert!(writes(&io).is_empty(), "case {index}");
            assert!(io.trace.iter().all(|op| !matches!(op, Op::Delay(_))));
        }
    }

    #[test]
    fn observed_and_plain_initialization_issue_identical_operations() {
        let setups: [fn(&mut Fake); 5] = [
            |_| {},
            |io| {
                io.registers.insert(FWSM, 0x8440);
            },
            |io| {
                io.phy.insert((2, 0, 2), 0xffff);
            },
            |io| {
                io.phy.insert((1, 779, 16), 0x100);
            },
            |io| io.mdio_fault = 0x4000_0000,
        ];
        for setup in setups {
            let (mut plain, mut observed) = (Fake::new(), Fake::new());
            setup(&mut plain);
            setup(&mut observed);
            let mut seen = Preflight::default();
            assert_eq!(
                initialize(&mut plain),
                initialize_observed(&mut observed, &mut seen)
            );
            assert_eq!(plain.trace, observed.trace);
            assert!(seen.taken);
        }
    }

    #[test]
    fn snapshot_precedes_every_write_and_is_reads_only() {
        let mut io = Fake::new();
        let mut seen = Preflight::default();
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut seen, &mut log).unwrap();
        let first_write = io
            .trace
            .iter()
            .position(|op| matches!(op, Op::Write(_, _)))
            .unwrap();
        assert_eq!(
            &io.trace[..first_write],
            &[
                Op::Config(0),
                Op::Read(FWSM),
                Op::Read(CTRL),
                Op::Read(CTRL_EXT),
                Op::Read(STATUS),
                Op::Read(FEXTNVM),
                Op::Read(EXTCNF_CTRL),
                Op::Read(EXTCNF_SIZE),
                Op::Read(RCTL),
                Op::Read(TCTL),
                Op::Config(0xe4),
                Op::Read(RAH0),
                Op::Read(MANC),
                Op::Read(FACTPS),
                Op::Read(TDLEN),
                Op::Config(4),
                Op::Delay(1),
                Op::Read(FWSM),
                Op::Read(EXTCNF_CTRL),
            ]
        );
        assert_eq!(io.trace[first_write], Op::Write(GATE.0, GATE.1));
        // The record is the state as found, not the state after bring-up.
        assert_eq!(seen.fwsm, 0x40);
        assert_eq!((seen.ctrl, seen.rctl, seen.tctl), (0, 0, 0));
        assert_eq!(seen.conditions(), 0);
        assert_eq!(log.phy.id, Some(PHY_ID | 1));
        assert_eq!(
            (log.phy.control, log.phy.smbus, log.phy.ulp),
            (Some(0), Some(0), Some(1)) // the software exit's start bit
        );
        // `observe` alone is the same reads and nothing else.
        let mut alone = Fake::new();
        assert_eq!(observe(&mut alone), Ok(seen));
        assert_eq!(&alone.trace[..], &io.trace[..first_write - 3]);
    }

    #[test]
    fn diagnosis_lists_every_condition_that_holds_not_only_the_first() {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8400);
        io.registers.insert(CTRL, 0x0018_0240);
        io.registers.insert(CTRL_EXT, 0x0058_0800);
        io.registers.insert(STATUS, 0x0008_0080);
        io.registers.insert(FEXTNVM, 0x0800_0001);
        io.registers.insert(EXTCNF_SIZE, 0x0012_0304);
        io.registers.insert(RCTL, 0x0400_8002);
        io.registers.insert(TCTL, 0x3103_f0fa);
        io.registers.insert(MANC, 0x0022_2000);
        io.registers.insert(FACTPS, 0x2000_0008);
        io.registers.insert(TDLEN, 0x1000);
        io.pending = true;
        let mut seen = Preflight::default();
        let mut log = Attempt::default();
        assert_eq!(
            initialize_logged(&mut io, &mut seen, &mut log),
            Err(Error::InheritedDescriptors)
        );
        assert!(writes(&io).is_empty());
        assert_eq!(seen.conditions(), 0x1ff);
        assert_eq!(
            lines(&seen),
            "I219 DIAG mac fwsm=00008400 ctrl=00180240 ext=00580800 status=00080080\n\
             I219 DIAG mac fextnvm=08000001 extcnf=00000000 rctl=04008002 tctl=3103f0fa\n\
             I219 DIAG mac cfg-e4=00000100 addr-valid=1 manc=00222000 factps=20000008\n\
             I219 DIAG mac extsize=00120304 tdlen=00001000 flash=lan\n\
             I219 DIAG why flush-unarmed\n\
             I219 DIAG note fw-valid reset-blocked ulp smbus sw-phy-cfg pending rx-on tx-on\n\
             I219 DIAG plan gen=spt fw=present mng=none\n"
        );
        assert!(lines(&seen).lines().all(|line| line.len() <= 80));
        // A refusal from the record tried nothing and read no PHY register.
        assert_eq!(
            tried(&log),
            "I219 DIAG try none\nI219 DIAG phy id=-------- r0=---- smb=---- ulp=----\n"
        );
    }

    #[test]
    fn every_condition_alone_names_itself_and_returns_its_refusal() {
        // (setup, condition bit, refusal); the bit order is the test order.
        type Setup = fn(&mut Fake);
        let cases: [(Setup, u16, Option<Error>); 8] = [
            (
                |io| {
                    io.registers.insert(FWSM, 0x8040);
                },
                1,
                None,
            ),
            (
                |io| {
                    io.registers.insert(FWSM, 0);
                },
                2,
                None,
            ),
            (
                |io| {
                    io.registers.insert(FWSM, 0x440);
                },
                4,
                None,
            ),
            (
                |io| {
                    io.registers.insert(CTRL_EXT, 0x800);
                },
                8,
                None,
            ),
            (|io| io.load_nvm(Some(0), &[(0x0400, 16)]), 0x10, None),
            (|io| io.pending = true, 0x20, None),
            (
                |io| {
                    io.registers.insert(RCTL, 2);
                },
                0x40,
                None,
            ),
            (
                |io| {
                    io.registers.insert(TCTL, 2);
                },
                0x80,
                None,
            ),
        ];
        for (index, (setup, bit, error)) in cases.into_iter().enumerate() {
            let (table_bit, name, refusal) = CONDITIONS[index];
            assert_eq!((table_bit, refusal), (bit, error));
            let mut io = Fake::new();
            setup(&mut io);
            let mut seen = Preflight::default();
            let result = initialize_observed(&mut io, &mut seen);
            assert_eq!(result.err(), error, "{name}");
            assert_eq!(seen.conditions(), bit, "{name}");
            let text = lines(&seen);
            let (why, note) = if error.is_some() {
                (name, "none")
            } else {
                ("none", name)
            };
            assert!(
                text.contains(&std::format!(
                    "I219 DIAG why {why}\nI219 DIAG note {note}\n"
                )),
                "{text}"
            );
        }
        // The ninth is a conjunction and never holds alone: a flush that is
        // due, bus mastering off, and an engine firmware left enabled.
        let mut io = Fake::new();
        io.pending = true;
        io.registers.insert(TDLEN, 0x1000);
        io.registers.insert(RCTL, 2);
        let seen = observe(&mut io).unwrap();
        assert_eq!(seen.conditions(), 0x160);
        assert_eq!(CONDITIONS[8].0, 0x100);
        assert!(
            lines(&seen).contains("I219 DIAG why flush-unarmed\nI219 DIAG note pending rx-on\n")
        );
        for relief in 0..3 {
            let mut io = Fake::new();
            io.pending = true;
            io.registers.insert(TDLEN, 0x1000);
            io.registers.insert(RCTL, 2);
            match relief {
                0 => io.bus_master = true,
                1 => {
                    io.registers.remove(&RCTL);
                }
                _ => {
                    io.registers.remove(&TDLEN);
                }
            }
            assert_eq!(observe(&mut io).unwrap().conditions() & 0x100, 0);
        }
    }

    #[test]
    fn the_attempt_lines_name_the_stages_and_the_deciding_register() {
        // Success: every stage in order, the PHY as read, `done`.
        let mut io = Fake::new();
        let (mut seen, mut log) = (Preflight::default(), Attempt::default());
        initialize_logged(&mut io, &mut seen, &mut log).unwrap();
        assert_eq!(
            tried(&log),
            "I219 DIAG try reset-gate gate ulp-sw phy-id phy-reset load drain reset nvm phy\n\
             I219 DIAG try copper mac addr link\n\
             I219 DIAG phy id=015400a1 r0=0000 smb=0000 ulp=0001\n\
             I219 DIAG done\n"
        );
        // A PHY that answers with another identity: the stage, the refusal
        // and the last MDIC result read.
        let mut io = Fake::new();
        io.phy.insert((2, 0, 3), 0x00b1);
        assert_eq!(
            initialize_logged(&mut io, &mut seen, &mut log),
            Err(Error::UnsupportedPhy)
        );
        assert_eq!(
            tried(&log),
            "I219 DIAG try reset-gate gate ulp-sw phy-id\n\
             I219 DIAG phy id=015400b1 r0=0000 smb=0000 ulp=0001\n\
             I219 DIAG fail step=phy-id err=UnsupportedPhy reg=0020 val=18300001\n"
        );
        // A failure after the MAC reset: the reset never completes.
        let mut io = Fake::new();
        io.reset_finishes = false;
        assert_eq!(
            initialize_logged(&mut io, &mut seen, &mut log),
            Err(Error::ResetTimeout)
        );
        assert_eq!(
            tried(&log),
            "I219 DIAG try reset-gate gate ulp-sw phy-id phy-reset load drain reset\n\
             I219 DIAG phy id=015400a1 r0=0000 smb=0000 ulp=0001\n\
             I219 DIAG fail step=reset err=ResetTimeout reg=0000 val=84000004\n"
        );
        // A PHY that never completes an MDIO cycle: every escalation is
        // named, the notes say the software exit could not finish, and no
        // PHY register is shown.
        let mut io = Fake::new();
        io.mdio_fault = 0x1000_0000;
        assert_eq!(
            initialize_logged(&mut io, &mut seen, &mut log),
            Err(Error::PhyUnreachable)
        );
        let text = tried(&log);
        assert!(
            text.starts_with(
                "I219 DIAG try reset-gate gate ulp-sw phy-id smbus lanphypc pcie\n\
                 I219 DIAG note ulp-exit-incomplete\n\
                 I219 DIAG phy id=-------- r0=---- smb=---- ulp=----\n\
                 I219 DIAG fail step=pcie err=PhyUnreachable reg=0020 val="
            ),
            "{text}"
        );
        assert_eq!(log.failed.unwrap().value & 0x1000_0000, 0); // never ready
        for text in [tried(&log), tried(&Attempt::default())] {
            assert!(text.lines().all(|line| line.len() <= 80), "{text}");
        }
        // A long attempt wraps onto further `try` lines instead of overflowing.
        let mut long = Attempt::default();
        for _ in 0..12 {
            long.step(Step::Drain);
            long.step(Step::PhyId);
        }
        let text = tried(&long);
        assert_eq!(text.matches("I219 DIAG try ").count(), 3);
        assert!(text.lines().all(|line| line.len() <= 80), "{text}");
    }

    /// The reference's decision: firmware-valid alone selects nothing here,
    /// the iAMT mode bit needs firmware-valid, and pass-through needs the
    /// receive-TCO filter, an ungated clock and exactly the pass-through
    /// mode, with or without firmware-valid.
    #[test]
    fn the_firmware_decision_is_the_reference_decision() {
        const TCO: u32 = 1 << 17;
        const GATED: u32 = 1 << 29;
        let decide = |fwsm, manc, factps| {
            let firmware = Firmware::decide(fwsm, manc, factps);
            (firmware.valid, firmware.amt, firmware.pass_through)
        };
        assert_eq!(decide(0x40, 0, 0), (false, false, false));
        assert_eq!(decide(0x8040, 0, 0), (true, false, false));
        assert_eq!(decide(0x8040, TCO, 0), (true, false, false));
        // Mode 2 (pass-through), 3, 6 and 7 carry the iAMT bit.
        for mode in [2, 3, 6, 7] {
            assert_eq!(decide(0x8040 | mode << 1, 0, 0), (true, true, false));
            assert!(!decide(0x40 | mode << 1, 0, 0).1);
        }
        assert_eq!(decide(0x8044, TCO, 0), (true, true, true));
        assert_eq!(decide(0x0044, TCO, 0), (false, false, true));
        assert_eq!(decide(0x8044, TCO, GATED), (true, true, false));
        assert_eq!(decide(0x8046, TCO, 0), (true, true, false)); // mode 3
        assert_eq!(decide(0x8042, TCO, 0), (true, false, false)); // mode 1
        for (fwsm, manc, plan) in [
            (0x40, 0, "I219 DIAG plan gen=spt fw=absent mng=none\n"),
            (0x8040, 0, "I219 DIAG plan gen=spt fw=present mng=none\n"),
            (0x8044, 0, "I219 DIAG plan gen=spt fw=present mng=amt\n"),
            (
                0x8044,
                TCO,
                "I219 DIAG plan gen=spt fw=present mng=amt+pt\n",
            ),
            (0x0044, TCO, "I219 DIAG plan gen=spt fw=absent mng=pt\n"),
        ] {
            let seen = Preflight {
                taken: true,
                device: 0x15b7,
                fwsm,
                manc,
                ..Preflight::default()
            };
            assert!(lines(&seen).ends_with(plan), "{fwsm:x}");
        }
    }

    /// Running management firmware no longer refuses. The manageability
    /// mode changes no write unless it is pass-through, which adds exactly
    /// the three writes of the reference's manageability setup after the
    /// MAC setup.
    #[test]
    fn running_firmware_adds_only_the_pass_through_writes() {
        let mut plain = Fake::new();
        plain.registers.insert(FWSM, 0x8040);
        initialize(&mut plain).unwrap();
        for (fwsm, manc) in [(0x8040, 1 << 17), (0x8044, 0), (0x8046, 1 << 17)] {
            let mut io = Fake::new();
            io.registers.insert(FWSM, fwsm);
            io.registers.insert(MANC, manc);
            let mut seen = Preflight::default();
            assert!(initialize_observed(&mut io, &mut seen).is_ok(), "{fwsm:x}");
            assert_eq!(seen.conditions(), 1);
            assert_eq!(writes(&io), writes(&plain), "{fwsm:x} {manc:x}");
        }
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8044);
        io.registers.insert(MANC, 0x0002_2001); // receive TCO, ARP offload
        io.registers.insert(MANC2H, 0x0000_0003);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert!(log.steps().eq([
            Step::ResetGate,
            Step::Gate,
            Step::UlpFirmware,
            Step::PhyId,
            Step::PhyReset,
            Step::Load,
            Step::Drain,
            Step::Reset,
            Step::Nvm,
            Step::PhySetup,
            Step::Copper,
            Step::MacSetup,
            Step::Manage,
            Step::Address,
            Step::Link,
        ]));
        let (managed, plain) = (writes(&io), writes(&plain));
        let at = plain
            .iter()
            .position(|write| *write == (0x2168, 0))
            .unwrap()
            + 1;
        assert_eq!(&managed[..at], &plain[..at]);
        assert_eq!(
            &managed[at..at + 3],
            &[
                (MANC2H, 0x0000_0063),
                (MANC, 0x0022_0001),
                (CTRL_EXT, io.registers[&CTRL_EXT]),
            ]
        );
        assert_eq!(&managed[at + 3..], &plain[at..]);
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, DRIVER_LOADED);
    }

    fn count(io: &Fake, wanted: Op) -> usize {
        io.trace.iter().filter(|op| **op == wanted).count()
    }

    /// Firmware may hold PHY reset blocked briefly. The wait is reads and
    /// 10 ms delays only, at most 30 reads, and a block that clears inside
    /// it changes nothing else about the bring-up.
    #[test]
    fn a_reset_block_that_clears_within_the_bounded_wait_changes_no_write() {
        let mut clean = Fake::new();
        clean.registers.insert(FWSM, 0x8040);
        initialize(&mut clean).unwrap();
        for reads in [1, 2, 30, 31] {
            let mut io = Fake::new();
            io.registers.insert(FWSM, 0x8000);
            // The record itself reads FWSM once before the wait starts.
            io.reset_allowed_after = Some(reads);
            let mut log = Attempt::default();
            let ready = initialize_logged(&mut io, &mut Preflight::default(), &mut log);
            assert!(ready.is_ok(), "{reads}");
            assert!(!log.phy_reset_blocked);
            assert_eq!(writes(&io), writes(&clean), "{reads}");
            let before = io
                .trace
                .iter()
                .position(|op| matches!(op, Op::Write(..)))
                .unwrap();
            let waited = io.trace[..before]
                .iter()
                .filter(|op| **op == Op::Delay(10))
                .count();
            assert_eq!(waited, reads as usize - 1, "{reads}");
        }
    }

    /// A block that outlasts the wait: exactly 31 reads and 31 delays, then
    /// the reference's reduced path. The MAC is reset without the PHY, no
    /// PHY register is written at all, and the lines say so.
    #[test]
    fn a_lasting_reset_block_resets_the_mac_alone_and_writes_no_phy_register() {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8000);
        let (mut seen, mut log) = (Preflight::default(), Attempt::default());
        let ready = initialize_logged(&mut io, &mut seen, &mut log).unwrap();
        assert_eq!(ready.phy_id, PHY_ID | 1);
        assert!(log.phy_reset_blocked);
        let first = io
            .trace
            .iter()
            .position(|op| matches!(op, Op::Write(..)))
            .unwrap();
        // One read for the record, thirty-one for the wait, each followed
        // by its 10 ms.
        assert_eq!(
            io.trace[..first]
                .iter()
                .filter(|op| **op == Op::Read(FWSM))
                .count(),
            32
        );
        assert_eq!(
            io.trace[..first]
                .iter()
                .filter(|op| **op == Op::Delay(10))
                .count(),
            31
        );
        let list = writes(&io);
        let resets: Vec<_> = list
            .iter()
            .filter(|(reg, value)| *reg == CTRL && value & MAC_RESET != 0)
            .collect();
        assert_eq!(resets, [&(CTRL, MAC_RESET | 4)]);
        assert!(
            !list
                .iter()
                .any(|(reg, value)| *reg == CTRL && value & PHY_RESET != 0)
        );
        // MDIC: reads and page selects only, never a data write.
        for (_, value) in list.iter().filter(|(reg, _)| *reg == MDIC) {
            assert!(
                value & 0x0800_0000 != 0 || (value >> 16) & 31 == 31,
                "{value:08x}"
            );
        }
        assert!(!list.iter().any(|(reg, _)| *reg == STATUS));
        assert_eq!(
            tried(&log),
            "I219 DIAG try reset-gate gate ulp-fw phy-id load drain reset mac addr link\n\
             I219 DIAG note phy-reset-blocked mac-only-reset phy-as-found\n\
             I219 DIAG phy id=015400a1 r0=0000 smb=0000 ulp=0000\n\
             I219 DIAG done\n"
        );
        // Afterwards: firmware-valid read afresh for the low-power exit
        // and for the SMBus unforce, the exit's own one read, and a full
        // wait at each of the three later places the reference asks again
        // (PHY reset, MAC reset, copper-link setup; the post-reset work is
        // not due without a PHY reset).
        assert_eq!(count(&io, Op::Read(FWSM)), 32 + 2 + 1 + 3 * 31);
    }

    /// F6: the three PHY reads made for the printed line decide nothing.
    /// One that fails prints dashes; the ULP register is not read at all
    /// on the parts the reference never reads it on.
    #[test]
    fn diagnostic_phy_reads_are_not_fatal_and_skip_ulp_where_there_is_none() {
        for (key, line) in [
            ((2, 0, 0), "r0=---- smb=0000 ulp=0000"),
            ((1, 769, 23), "r0=0000 smb=---- ulp=0000"),
            ((1, 779, 16), "r0=0000 smb=0000 ulp=----"),
        ] {
            let mut io = Fake::new();
            io.registers.insert(FWSM, 0x8040);
            io.unreadable.push(key);
            let mut log = Attempt::default();
            let ready = initialize_logged(&mut io, &mut Preflight::default(), &mut log);
            assert!(ready.is_ok(), "{key:?}");
            assert!(tried(&log).contains(line), "{}", tried(&log));
        }
        for row in &crate::i219_pci::DEVICES {
            let mut io = Fake::new();
            io.pci_id = u32::from(row.id) << 16 | 0x8086;
            io.registers.insert(FWSM, 0x8040);
            let mut log = Attempt::default();
            initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
            assert_eq!(log.phy.ulp.is_some(), row.ulp, "{:04x}", row.id);
            assert_eq!(
                writes(&io).contains(&select(779)),
                row.ulp,
                "{:04x}",
                row.id
            );
        }
    }

    /// F2: what em_init_manageability and em_get_hw_control took is given
    /// back, by the quiesce of a failed attempt and by `release_management` after
    /// a successful one, once and only where the attempt took it.
    #[test]
    fn management_filters_and_driver_loaded_are_given_back() {
        let provisioned = |io: &mut Fake| {
            io.registers.insert(FWSM, 0x8044);
            io.registers.insert(MANC, 0x0002_2001);
            io.registers.insert(MANC2H, 0x0000_0023);
        };
        // Success, then the port stops being served.
        let mut io = Fake::new();
        provisioned(&mut io);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert_eq!(io.registers[&MANC], 0x0022_0001);
        assert_eq!(io.registers[&MANC2H], 0x0000_0063);
        let mut held = log.held();
        let before = io.trace.len();
        release_management(&mut io, &mut held);
        assert_eq!(
            io.trace[before..],
            [
                Op::Read(MANC),
                Op::Write(MANC, 0x0002_2001),
                Op::Read(MANC2H),
                Op::Write(MANC2H, 0x0000_0023),
                Op::Read(CTRL_EXT),
                Op::Write(CTRL_EXT, io.registers[&CTRL_EXT]),
            ]
        );
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, 0);
        let before = io.trace.len();
        release_management(&mut io, &mut held);
        assert_eq!(io.trace.len(), before);
        // A failure after the management stage: the quiesce gives it back.
        let mut io = Fake::new();
        provisioned(&mut io);
        io.registers.insert(RAH0, 0);
        let mut log = Attempt::default();
        assert_eq!(
            initialize_logged(&mut io, &mut Preflight::default(), &mut log),
            Err(Error::InvalidMac)
        );
        assert!(steps(&log).contains(&"mng"));
        assert_eq!(io.registers[&MANC], 0x0002_2001);
        assert_eq!(io.registers[&MANC2H], 0x0000_0023);
        assert_eq!(log.held(), Held::default());
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, 0);
        assert_eq!(io.registers[&IMC], u32::MAX);
        // Firmware ARP off and driver-loaded set as found stay as found;
        // without pass-through no filter register is written at all.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8044);
        io.registers.insert(MANC, 0x0002_0000);
        io.registers.insert(CTRL_EXT, DRIVER_LOADED);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        release_management(&mut io, &mut log.held());
        assert_eq!(io.registers[&MANC], 0x0002_0000);
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, DRIVER_LOADED);
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        let before = io.trace.len();
        release_management(&mut io, &mut log.held());
        assert_eq!(
            io.trace[before..],
            [
                Op::Read(CTRL_EXT),
                Op::Write(CTRL_EXT, io.registers[&CTRL_EXT])
            ]
        );
    }

    /// MMIO writes so far, shared between the device, the screen and the
    /// fence of one probe.
    struct Counted<'a>(Fake, &'a core::cell::Cell<usize>);

    impl Io for Counted<'_> {
        fn read32(&mut self, offset: u32) -> u32 {
            self.0.read32(offset)
        }
        fn write32(&mut self, offset: u32, value: u32) {
            self.1.set(self.1.get() + 1);
            self.0.write32(offset, value);
        }
        fn read_config32(&mut self, offset: u8) -> u32 {
            self.0.read_config32(offset)
        }
        fn delay_ms(&mut self, milliseconds: u32) -> bool {
            self.0.delay_ms(milliseconds)
        }
    }

    /// Each printed fragment with the number of MMIO writes before it.
    struct Screen<'a>(
        Vec<(usize, std::string::String)>,
        &'a core::cell::Cell<usize>,
    );

    impl fmt::Write for Screen<'_> {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0.push((self.1.get(), text.into()));
            Ok(())
        }
    }

    fn probe(
        fake: Fake,
        fenced: bool,
    ) -> (
        Result<Initialized, Error>,
        std::string::String,
        usize,
        Vec<usize>,
    ) {
        let writes = core::cell::Cell::new(0);
        let mut io = Counted(fake, &writes);
        let mut screen = Screen(Vec::new(), &writes);
        let mut fences = Vec::new();
        let result = observed_bring_up(&mut io, &mut screen, || {
            fences.push(writes.get());
            fenced
        });
        let text: std::string::String = screen.0.iter().map(|(_, text)| text.as_str()).collect();
        // Writes that preceded the last fragment of the as-found record.
        let record_end = ["I219 DIAG try", "I219 DIAG pci"]
            .iter()
            .filter_map(|mark| text.find(mark))
            .min()
            .unwrap_or(text.len());
        let mut seen = 0;
        let mut before_record = 0;
        for (count, fragment) in &screen.0 {
            if seen < record_end {
                before_record = *count;
            }
            seen += fragment.len();
        }
        (result.map(|(ready, _)| ready), text, before_record, fences)
    }

    /// The whole as-found record is printed before the first MMIO write,
    /// on success and on failure; a failure is fenced once, after its last
    /// MMIO write and before the attempt's lines; success is not fenced.
    #[test]
    fn the_record_is_on_the_screen_before_the_first_write_and_failures_are_fenced() {
        let mut fake = Fake::new();
        fake.registers.insert(FWSM, 0x8040);
        let (result, text, before_record, fences) = probe(fake, true);
        assert!(result.is_ok());
        assert!(text.starts_with("I219 DIAG mac") && text.contains("I219 DIAG try"));
        assert_eq!((before_record, fences.len()), (0, 0));

        let mut fake = Fake::new();
        fake.registers.insert(FWSM, 0x8040);
        fake.registers.insert(RAH0, 0);
        let mut total = Fake::new();
        total.registers.insert(FWSM, 0x8040);
        total.registers.insert(RAH0, 0);
        let _ = initialize(&mut total);
        let (result, text, before_record, fences) = probe(fake, false);
        assert_eq!(result, Err(Error::InvalidMac));
        assert_eq!(before_record, 0);
        assert_eq!(fences, [writes(&total).len()]);
        let stuck = text.find("I219 DIAG pci bus-master=stuck").unwrap();
        assert!(stuck < text.find("I219 DIAG try").unwrap());
        assert!(text.contains("err=InvalidMac"));

        // A refusal from the record (a pending flush the policy does not
        // arm), and an unlisted device: no MMIO write at all, the record (or
        // its placeholder) printed, and (owner ruling 2026-12-04, P5) no
        // fence: nothing established the function idle, so the bus
        // mastering firmware left stays as found and is reported.
        let mut fake = Fake::new();
        fake.pending = true;
        fake.registers.insert(TDLEN, 0x1000);
        let (result, text, _, fences) = probe(fake, true);
        assert_eq!(result, Err(Error::InheritedDescriptors));
        assert!(text.starts_with("I219 DIAG mac"));
        assert_eq!(fences, []);
        assert!(text.contains(BUS_MASTER_LEFT));
        let mut fake = Fake::new();
        fake.pci_id = 0x1234_8086;
        let (result, text, _, fences) = probe(fake, true);
        assert_eq!(result, Err(Error::UnsupportedDevice));
        assert!(text.starts_with("I219 DIAG mac") && !text.contains("stuck"));
        assert_eq!(fences, []);
        assert!(text.contains(BUS_MASTER_LEFT));
    }

    const LPT: u32 = 0x153a_8086;
    /// Page 769 register 20; page 0 register 17; page 2 register 5 (the
    /// debug-register route). The values appear nowhere else.
    const ENTRIES: [(u16, u16); 6] = [
        (769 << 5, 31),
        (0x5a7b, 20),
        (0, 31),
        (0x6c8d, 17),
        (2 << 5, 31),
        (0x7e9f, 5),
    ];

    fn with_nvm(id: u32, bank: Option<usize>, entries: &[(u16, u16)]) -> Fake {
        let mut io = Fake::new();
        io.pci_id = id;
        io.registers.insert(FWSM, 0x8040);
        io.load_nvm(bank, entries);
        io
    }

    fn flash_writes(io: &Fake) -> Vec<(u32, u32)> {
        io.trace
            .iter()
            .filter_map(|op| match op {
                Op::FlashWrite(reg, value) => Some((*reg, *value)),
                Op::Write(reg, value) if (FLASH_AT..FLASH_AT + 0x20).contains(reg) => {
                    Some((*reg - FLASH_AT, *value))
                }
                _ => None,
            })
            .collect()
    }

    /// After an NVM refusal: the reset was made, so the usual `quiesced`
    /// does not apply; everything else it asks holds, and the flash was
    /// only ever read.
    fn refused_after_reset(io: &Fake) {
        assert!(io.wrote_reset() && !io.enabled_dma());
        assert_eq!(io.registers[&IMC], u32::MAX);
        assert_eq!(io.registers[&CTRL] & 4, 4);
        assert_eq!(io.registers[&EXTCNF_CTRL] & SWFLAG, 0);
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, 0);
        assert!(!writes(io).contains(&get(1, 26)));
        assert!(io.chip.as_ref().is_none_or(Chip::only_read));
    }

    /// Gap 1, success: both access methods, either bank. The SMBus
    /// address and LED configuration, then each entry, in the reference's
    /// order and by the reference's three PHY routes; the flash only read.
    #[test]
    fn the_extended_configuration_is_loaded_through_either_flash_method() {
        for (id, via) in [(0x15b7_8086, "lan-mem"), (LPT, "flash-bar")] {
            for bank in 0..2 {
                let mut io = with_nvm(id, Some(bank), &ENTRIES);
                io.registers.insert(STRAP, 0x64 << 17 | 2 << 12);
                io.registers.insert(LEDCTL, 0x0007_8406);
                io.phy.insert((1, 0, 26), 0x1115);
                let mut log = Attempt::default();
                initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
                let list = writes(&io);
                let at = list.iter().position(|w| *w == get(1, 26)).unwrap() - 1;
                assert_eq!(
                    list[at..at + 14],
                    [
                        select(0),
                        get(1, 26),
                        select(0),
                        put(1, 26, 0x03e4),
                        select(0),
                        put(1, 30, 0x8406),
                        select(769),
                        put(1, 20, 0x5a7b),
                        select(0),
                        put(2, 17, 0x6c8d),
                        put(2, 16, 5),
                        put(2, 17, 0x7e9f),
                        select(0),
                        get(1, 25),
                    ],
                    "{via} {bank}"
                );
                let text = tried(&log);
                assert!(
                    text.contains(&std::format!(
                        "I219 DIAG nvm via={via} ptr=0050 len=06 bank={bank} csum=ok wrote=03\n"
                    )),
                    "{text}"
                );
                assert!(steps(&log).contains(&"lcd"));
                // Word indexes and decision bits only: no NVM value.
                for value in ["5a7b", "6c8d", "7e9f", "1234"] {
                    assert!(!text.contains(value), "{text}");
                }
                let chip = io.chip.as_ref().unwrap();
                assert!(chip.only_read() && !chip.started.is_empty());
            }
        }
    }

    /// The exact flash write sequence of one word read by each method, and
    /// over a whole load: the control register is only ever written with
    /// cycle "read", and the data register is never written.
    #[test]
    fn flash_cycles_are_reads_and_the_data_register_is_never_written() {
        let mut io = with_nvm(0x15b7_8086, Some(0), &[(0x0400, 16)]);
        initialize(&mut io).unwrap();
        let list = flash_writes(&io);
        // Bank detection, first cycle: clear errors, clear done, 4 bytes,
        // the address of word 0x13, go.
        assert_eq!(
            list[..5],
            [
                (HSFSTS, 0x4006),
                (HSFSTS, 0x4007),
                (HSFSTS, 0x0300 << 16),
                (FADDR, 0x26),
                (HSFSTS, 0x0301 << 16),
            ]
        );
        for (reg, value) in &list {
            assert!(*reg == HSFSTS || *reg == FADDR, "{reg:x}");
            if *reg == HSFSTS {
                assert_eq!(value >> 16 & u32::from(FLASH_CYCLE), 0);
            }
        }
        let mut io = with_nvm(LPT, Some(0), &[(0x0400, 16)]);
        initialize(&mut io).unwrap();
        let list = flash_writes(&io);
        // One byte at the high half of word 0x13, region base added.
        assert_eq!(
            list[..5],
            [
                (HSFSTS, 0x4006),
                (HSFSTS, 0x4007),
                (HSFCTL, 0),
                (FADDR, 0x3027),
                (HSFCTL, 1),
            ]
        );
        for (reg, value) in &list {
            assert!(matches!(*reg, HSFSTS | HSFCTL | FADDR), "{reg:x}");
            if *reg == HSFCTL {
                assert_eq!(*value as u16 & FLASH_CYCLE, 0);
            }
        }
        for io in [
            with_nvm(LPT, Some(1), &ENTRIES),
            with_nvm(0x15b7_8086, Some(1), &ENTRIES),
        ] {
            let mut io = io;
            initialize(&mut io).unwrap();
            assert!(io.chip.as_ref().unwrap().only_read());
        }
        // The source holds one writer of each control register form and no
        // write of the data register (driver code only, not these tests).
        let source = include_str!("i219.rs");
        let driver = &source[..source.find("#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(driver.matches("flash_write16(HSFCTL").count(), 1);
        assert_eq!(driver.matches("write32(FLASH_AT + HSFSTS").count(), 2);
        assert_eq!(driver.matches("flash_write32(F").count(), 1);
        assert!(driver.contains("io.flash_write32(FADDR, address)"));
        assert!(!driver.contains("write32(FDATA0") && !driver.contains("FLASH_AT + FDATA0,"));
    }

    /// Each generation uses its own method and never the other.
    #[test]
    fn no_generation_reaches_the_flash_by_the_other_generations_method() {
        for row in &crate::i219_pci::DEVICES {
            let mut io = with_nvm(u32::from(row.id) << 16 | 0x8086, Some(0), &ENTRIES);
            initialize(&mut io).unwrap();
            let bar = io
                .trace
                .iter()
                .any(|op| matches!(op, Op::FlashRead(_) | Op::FlashWrite(..)));
            let lan = io.trace.iter().any(|op| {
                matches!(op, Op::Read(reg) | Op::Write(reg, _)
                    if (FLASH_AT..FLASH_AT + 0x20).contains(reg))
            });
            let lpt = row.generation.name == "lpt";
            assert_eq!((bar, lan), (lpt, !lpt), "{:04x}", row.id);
            assert_eq!(row.generation.nvm == NvmAccess::FlashBar, lpt);
        }
    }

    /// Gap 1, every refusal, by both methods: named, after the reset, with
    /// no PHY register loaded, the device quiesced and the flash unwritten.
    #[test]
    fn every_nvm_refusal_is_named_and_loads_nothing() {
        type Spoil = fn(&mut Fake);
        let cases: [(Spoil, Error, &str); 8] = [
            (
                |io| *io = with_nvm(io.pci_id, None, &ENTRIES),
                Error::NvmNoValidBank,
                "bank=- csum=- wrote=00\n",
            ),
            (
                |io| io.chip.as_mut().unwrap().never_done = true,
                Error::NvmTimeout,
                "bank=- csum=-",
            ),
            (
                |io| io.chip.as_mut().unwrap().busy_reads = u32::MAX,
                Error::NvmTimeout,
                "bank=- csum=-",
            ),
            (
                |io| io.chip.as_mut().unwrap().error_cycles = u32::MAX,
                Error::NvmRead,
                "bank=- csum=-",
            ),
            (
                |io| io.chip.as_mut().unwrap().status = 0,
                Error::NvmRead,
                "bank=- csum=-",
            ),
            (
                |io| io.chip.as_mut().unwrap().image[2 * 2] ^= 1,
                Error::NvmChecksum,
                "bank=0 csum=bad wrote=00\n",
            ),
            (
                // An entry for the PHY wake-up page.
                |io| *io = with_nvm(io.pci_id, Some(0), &[(800 << 5, 31), (1, 1)]),
                Error::ExtendedConfiguration,
                "bank=0 csum=ok wrote=00 entry=01\n",
            ),
            (
                // A pointer past the bank.
                |io| {
                    io.registers.insert(EXTCNF_CTRL, 0x3ff << 16);
                },
                Error::ExtendedConfiguration,
                "bank=0 csum=ok wrote=00 entry=00\n",
            ),
        ];
        for id in [0x15b7_8086, LPT] {
            for (index, (spoil, error, line)) in cases.iter().enumerate() {
                let mut io = with_nvm(id, Some(0), &ENTRIES);
                spoil(&mut io);
                let mut log = Attempt::default();
                assert_eq!(
                    initialize_logged(&mut io, &mut Preflight::default(), &mut log),
                    Err(*error),
                    "{id:x} {index}"
                );
                refused_after_reset(&io);
                let text = tried(&log);
                assert!(text.contains(line), "{index} {text}");
                assert!(text.contains(&std::format!("fail step=lcd err={error:?}")));
                assert!(!text.contains("5a7b"));
            }
        }
        // Bounds: a cycle that never completes is one bounded wait; one
        // that always errors is the reference's eleven attempts.
        let mut io = with_nvm(0x15b7_8086, Some(0), &ENTRIES);
        io.chip.as_mut().unwrap().never_done = true;
        let _ = initialize(&mut io);
        assert_eq!(io.chip.as_ref().unwrap().started.len(), 1);
        assert!(io.trace.len() < 4 * FLASH_POLLS as usize);
        let mut io = with_nvm(0x15b7_8086, Some(0), &ENTRIES);
        io.chip.as_mut().unwrap().error_cycles = u32::MAX;
        let _ = initialize(&mut io);
        assert_eq!(io.chip.as_ref().unwrap().started.len(), 11);
        // Lynx Point without its flash BAR: refused by name, the flash
        // never touched.
        let mut io = with_nvm(LPT, Some(0), &ENTRIES);
        io.flash_bar = false;
        let mut seen = Preflight::default();
        let mut log = Attempt::default();
        assert_eq!(
            initialize_logged(&mut io, &mut seen, &mut log),
            Err(Error::FlashUnmapped)
        );
        refused_after_reset(&io);
        assert!(lines(&seen).contains("flash=none"));
        assert!(flash_writes(&io).is_empty());
        assert!(!io.trace.iter().any(|op| matches!(op, Op::FlashRead(_))));
    }

    /// Transient flash errors and a busy controller are retried and waited
    /// out as the reference does; a checksum the image does not claim is
    /// noted and never repaired.
    #[test]
    fn transient_flash_errors_recover_and_an_unset_checksum_is_only_noted() {
        for id in [0x15b7_8086, LPT] {
            let mut io = with_nvm(id, Some(0), &ENTRIES);
            io.chip.as_mut().unwrap().error_cycles = 3;
            io.chip.as_mut().unwrap().busy_reads = 5;
            initialize(&mut io).unwrap();
            assert!(writes(&io).contains(&put(1, 20, 0x5a7b)));
            assert!(io.chip.as_ref().unwrap().only_read());
            // Checksum-valid bit clear and the sum wrong: the reference
            // would rewrite the image; here it is read-only.
            let mut io = with_nvm(id, Some(0), &ENTRIES);
            let chip = io.chip.as_mut().unwrap();
            chip.image[3 * 2] = 0;
            let mut log = Attempt::default();
            initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
            assert!(tried(&log).contains("csum=unset wrote=03\n"));
            assert!(io.chip.as_ref().unwrap().only_read());
            // No strapped SMBus frequency: noted, the bits left alone.
            let mut io = with_nvm(id, Some(0), &ENTRIES);
            io.phy.insert((1, 0, 26), 0x1100);
            let mut log = Attempt::default();
            initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
            assert!(tried(&log).contains("I219 DIAG note nvm-no-smbus-frequency\n"));
            assert!(writes(&io).contains(&put(1, 26, 0x1380)));
        }
        // Under a reset block the PHY keeps firmware's configuration: the
        // NVM is not consulted at all.
        let mut io = with_nvm(0x15b7_8086, Some(0), &ENTRIES);
        io.registers.insert(FWSM, 0x8000);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert!(!steps(&log).contains(&"lcd") && flash_writes(&io).is_empty());
    }

    fn flush_case(setup: impl FnOnce(&mut Fake)) -> (Fake, Result<Initialized, Error>, Attempt) {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.pending = true;
        io.registers.insert(TDLEN, 0x2000);
        setup(&mut io);
        let mut log = Attempt::default();
        let result = initialize_logged(&mut io, &mut Preflight::default(), &mut log);
        (io, result, log)
    }

    /// The writes between the driver-loaded indication and the drain.
    fn flush_writes(io: &Fake) -> Vec<(u32, u32)> {
        let list = writes(io);
        let from = list
            .iter()
            .position(|(reg, value)| *reg == CTRL_EXT && value & DRIVER_LOADED != 0)
            .unwrap();
        let to = list[from..]
            .iter()
            .position(|(reg, _)| *reg == CTRL)
            .unwrap();
        list[from + 1..from + to].to_vec()
    }

    /// Gap 2: the flush runs only armed by the DMA policy, on the
    /// caller's rings, in the reference's order; the receive half only
    /// when the indication outlasts the transmit half.
    #[test]
    fn a_pending_flush_runs_on_owned_rings_only_when_armed_contained() {
        let install_tx = [
            (TDLEN, 256),
            (TDBAL + 4, 0),
            (TDBAL, 0x10_0000),
            (TDBAL + 0x18, 0),
            (TDBAL + 0x10, 0),
        ];
        // Cleared by the transmit half.
        let (io, result, log) = flush_case(|io| {
            io.arm = Some(RINGS);
            io.dma = FlushDma::Contained;
            io.flush_clears = 1;
        });
        assert!(result.is_ok());
        let mut expected = std::vec![(FEXTNVM11, 0x2000)];
        expected.extend(install_tx);
        expected.extend([(TCTL, 2), (TDBAL + 0x18, 1)]);
        assert_eq!(flush_writes(&io), expected);
        assert!(
            tried(&log).contains(
                "I219 DIAG flush tdlen=00002000 dma=armed tx=1 rx=0 pending-after-tx=0\n"
            )
        );
        assert_eq!(steps(&log)[..2], ["dma-arm", "reset-gate"]);
        assert!(steps(&log).contains(&"flush"));
        // The arming request precedes the first write of the attempt.
        let arm = io.trace.iter().position(|op| *op == Op::Arm).unwrap();
        let first = io
            .trace
            .iter()
            .position(|op| matches!(op, Op::Write(..)))
            .unwrap();
        assert!(arm < first);
        assert_eq!(io.trace.iter().filter(|op| **op == Op::Arm).count(), 1);
        // Still pending after the transmit half: the receive half too.
        let (io, result, log) = flush_case(|io| {
            io.arm = Some(RINGS);
            io.dma = FlushDma::Contained;
            io.flush_clears = 2;
            io.registers.insert(RXDCTL, 0x0001_c000 | 0x3f3f);
        });
        assert!(result.is_ok());
        expected.extend([
            (RCTL, 0),
            (RDBAL + 8, 512),
            (RDBAL + 4, 0),
            (RDBAL, 0x20_0000),
            (RDBAL + 0x18, 0),
            (RDBAL + 0x10, 0),
            (RXDCTL, 0x0101_c11f),
            (RCTL, 2),
            (RCTL, 0),
        ]);
        assert_eq!(flush_writes(&io), expected);
        assert!(tried(&log).contains("dma=armed tx=1 rx=1 pending-after-tx=1\n"));
        // An engine firmware left on is stopped before the rings change;
        // allowed only because bus mastering was already on as found.
        let (io, result, _) = flush_case(|io| {
            io.arm = Some(RINGS);
            io.dma = FlushDma::Contained;
            io.flush_clears = 1;
            io.bus_master = true;
            io.registers.insert(TCTL, 0x3f0fa);
        });
        assert!(result.is_ok());
        assert_eq!(flush_writes(&io)[1..3], [(TCTL, 0x3f0f8), (TDLEN, 256)]);
    }

    /// Gap 2, the refusals and the cases without a flush.
    #[test]
    fn a_flush_without_containment_is_refused_with_no_write_and_no_arming() {
        // Uncontained (the recording profile, which would arm): the flush
        // is new DMA nobody selected, so arming is not even requested. No
        // write, no bus-master enable, the old refusal.
        // Unavailable (initialization only): the same.
        // Contained but refused by the policy: asked, refused, no write.
        for (dma, rings, asked, token) in [
            (FlushDma::Uncontained, Some(RINGS), false, "uncontained"),
            (FlushDma::Unavailable, Some(RINGS), false, "unavailable"),
            (FlushDma::Contained, None, true, "refused"),
        ] {
            let (io, result, log) = flush_case(|io| {
                io.dma = dma;
                io.arm = rings;
            });
            assert_eq!(result, Err(Error::InheritedDescriptors), "{token}");
            assert!(writes(&io).is_empty(), "{token}");
            assert_eq!(io.trace.contains(&Op::Arm), asked, "{token}");
            assert_eq!(
                tried(&log),
                std::format!(
                    "I219 DIAG try dma-arm\n\
                     I219 DIAG flush tdlen=00002000 dma={token} tx=0 rx=0 pending-after-tx=0\n\
                     I219 DIAG phy id=-------- r0=---- smb=---- ulp=----\n\
                     I219 DIAG fail step=dma-arm err=InheritedDescriptors reg=3808 val=00002000\n"
                )
            );
        }
        // Rings the driver could not use are refused the same way.
        for bad in [
            FlushRings { tx: 0, ..RINGS },
            FlushRings {
                rx: 0x20_0040,
                ..RINGS
            },
            FlushRings {
                tx_bytes: 100,
                ..RINGS
            },
            FlushRings {
                rx_bytes: 0,
                ..RINGS
            },
        ] {
            let (io, result, _) = flush_case(|io| {
                io.arm = Some(bad);
                io.dma = FlushDma::Contained;
            });
            assert_eq!(result, Err(Error::InvalidRing));
            assert!(writes(&io).is_empty());
        }
        // Pending with an empty transmit ring: the reference does nothing,
        // nothing is armed, and the bring-up goes on.
        let (io, result, log) = flush_case(|io| {
            io.registers.remove(&TDLEN);
        });
        assert!(result.is_ok());
        assert!(!io.trace.contains(&Op::Arm));
        assert_eq!(flush_writes(&io), [(FEXTNVM11, 0x2000)]);
        assert!(tried(&log).contains("I219 DIAG note flush-pending-ring-empty\n"));
        // Not pending: the MULR fix is still disabled, nothing else.
        let (io, result, _) = flush_case(|io| io.pending = false);
        assert!(result.is_ok());
        assert!(!io.trace.contains(&Op::Arm));
        assert_eq!(flush_writes(&io), [(FEXTNVM11, 0x2000)]);
        // Lynx Point has no such state: no write, whatever 0xe4 reads.
        let (io, result, _) = flush_case(|io| io.pci_id = LPT);
        assert!(result.is_ok());
        assert!(!io.trace.contains(&Op::Arm) && flush_writes(&io).is_empty());
        // A clock failure inside the flush ends in the usual quiesce.
        let (io, result, _) = flush_case(|io| {
            io.arm = Some(RINGS);
            io.dma = FlushDma::Contained;
            io.registers.insert(FWSM, 0x8040);
            io.flush_fails_clock = true;
        });
        assert_eq!(result, Err(Error::TimerUnavailable));
        assert_eq!(io.registers[&TCTL] & 2, 0);
        assert_eq!(io.registers[&IMC], u32::MAX);
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, 0);
        assert!(!io.wrote_reset());
    }

    /// Review finding 3: the flush goes ahead only on a function whose
    /// command register reads back with bus mastering on after the arming
    /// (refused before any write otherwise), and the MAC reset only once
    /// configuration 0xe4 no longer reports a flush pending (below).
    #[test]
    fn a_flush_needs_bus_mastering_read_back_after_the_arming() {
        // The policy armed it and the command write did not take.
        let (io, result, log) = flush_case(|io| {
            io.arm = Some(RINGS);
            io.dma = FlushDma::Contained;
            io.flush_clears = 1;
            io.arm_takes = false;
        });
        assert!(result.is_err());
        assert!(io.trace.contains(&Op::Arm));
        assert!(writes(&io).is_empty(), "no write at all");
        assert!(tried(&log).contains("err=FlushNotArmed"), "{}", tried(&log));
    }

    /// Review finding 3, second half: a pending state that neither half
    /// clears. The receive half runs, then the attempt stops, quiesced,
    /// without the MAC reset; cleared by either half, the reset follows.
    #[test]
    fn a_flush_that_leaves_the_state_pending_withholds_the_reset() {
        let (io, result, log) = flush_case(|io| {
            io.arm = Some(RINGS);
            io.dma = FlushDma::Contained;
            io.flush_clears = 0;
            io.registers.insert(RXDCTL, 0x0001_c000);
        });
        assert!(result.is_err());
        assert!(!io.wrote_reset(), "no reset with descriptors pending");
        assert!(writes(&io).contains(&(RCTL, 2)), "the receive half ran");
        assert_eq!(io.registers[&TCTL] & 2, 0);
        assert_eq!(io.registers[&RCTL] & 2, 0);
        assert_eq!(io.registers[&IMC], u32::MAX);
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, 0);
        let text = tried(&log);
        assert!(
            text.contains(
                "dma=armed tx=1 rx=1 pending-after-tx=1 pending-after=1
"
            ) && text.contains("fail step=flush err=FlushIncomplete"),
            "{text}"
        );
        // Cleared by the transmit half alone, or only by the receive half:
        // the reset follows.
        for clears in [1, 2] {
            let (io, result, _) = flush_case(|io| {
                io.arm = Some(RINGS);
                io.dma = FlushDma::Contained;
                io.flush_clears = clears;
                io.registers.insert(RXDCTL, 0x0001_c000);
            });
            assert!(result.is_ok() && io.wrote_reset(), "{clears}");
        }
    }

    fn mac_resets(io: &Fake) -> Vec<u32> {
        writes(io)
            .into_iter()
            .filter(|(reg, value)| *reg == CTRL && value & MAC_RESET != 0)
            .map(|(_, value)| value)
            .collect()
    }

    fn phy_resets(io: &Fake) -> usize {
        writes(io)
            .iter()
            .filter(|(reg, value)| *reg == CTRL && value & (MAC_RESET | PHY_RESET) == PHY_RESET)
            .count()
    }

    fn steps(log: &Attempt) -> Vec<&'static str> {
        log.steps().map(Step::name).collect()
    }

    /// F1: firmware may take the PHY at any point after the first wait
    /// found reset allowed. Each place the reference asks again holds back
    /// on its own answer.
    #[test]
    fn a_block_that_appears_mid_attempt_holds_back_each_later_site() {
        // Taken as the ULP exit is requested: no PHY reset, the MAC reset
        // without the PHY, no configuration wait, no PHY setup.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.fwsm_turns = Some((H2ME, H2ME_ENFORCE, false));
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert_eq!(phy_resets(&io), 0);
        assert_eq!(mac_resets(&io), [MAC_RESET | 4]);
        assert_eq!(
            steps(&log),
            [
                "reset-gate",
                "gate",
                "ulp-fw",
                "phy-id",
                "load",
                "drain",
                "reset",
                "mac",
                "addr",
                "link"
            ]
        );
        assert!(log.phy_reset_blocked);
        // Taken after the PHY reset was allowed and made (and its own
        // re-check passed): the MAC reset still leaves the PHY bit out.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.fwsm_turns = Some((CTRL_EXT, DRIVER_LOADED, false));
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert_eq!(phy_resets(&io), 1);
        assert_eq!(mac_resets(&io), [MAC_RESET | 4]);
        assert!(!steps(&log).contains(&"nvm") && !steps(&log).contains(&"phy"));
        assert!(!steps(&log).contains(&"copper"));
        // Taken by the time the MAC reset (with the PHY) has been written:
        // the configuration wait runs, the PHY setup does not, and no PHY
        // register is written after the reset.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.fwsm_turns = Some((CTRL, MAC_RESET, false));
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert_eq!(mac_resets(&io), [MAC_RESET | PHY_RESET | 4]);
        assert!(steps(&log).contains(&"nvm") && !steps(&log).contains(&"phy"));
        assert!(!steps(&log).contains(&"copper"));
        let list = writes(&io);
        let reset = list
            .iter()
            .position(|(reg, value)| *reg == CTRL && value & MAC_RESET != 0)
            .unwrap();
        assert!(!list[reset..].iter().any(|(reg, _)| *reg == MDIC));
        // Taken while the PHY is being looked for: the power toggle is
        // refused although the first wait allowed reset.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.phy_alive = false;
        io.toggle_revives = Some(false);
        io.fwsm_turns = Some((CTRL_EXT, FORCE_SMBUS, false));
        assert_eq!(initialize(&mut io), Err(Error::PowerToggleBlocked));
        assert_eq!((io.toggles, phy_resets(&io)), (0, 0));
        // Without firmware-valid, the software low-power exit's own PHY
        // reset asks too.
        let mut io = Fake::new();
        io.fwsm_turns = Some((FEXTNVM7, 0, false));
        initialize(&mut io).unwrap();
        assert_eq!(phy_resets(&io), 0);
        assert_eq!(mac_resets(&io), [MAC_RESET | 4]);
    }

    /// F1, the other direction: a block that outlasts the first wait and
    /// is then lifted does not condemn the attempt to the reduced path.
    #[test]
    fn a_block_that_lifts_after_the_first_wait_gets_the_full_path() {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8000);
        io.fwsm_turns = Some((EXTCNF_CTRL, GATE_PHY_CONFIG, true));
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert!(log.phy_reset_blocked); // seen, and printed
        assert_eq!(phy_resets(&io), 1);
        assert_eq!(mac_resets(&io), [MAC_RESET | PHY_RESET | 4]);
        assert!(steps(&log).contains(&"phy-reset") && steps(&log).contains(&"phy"));
        assert!(steps(&log).contains(&"copper"));
    }

    /// Review finding 2: firmware takes the PHY while the NVM is being
    /// read, after the post-reset check allowed the work. As the reference,
    /// the extended configuration is still loaded and the OEM bits written,
    /// but the OEM bits' own check withholds the negotiation restart, and
    /// the copper-link setup's own check withholds every write of it
    /// (BMCR above all). By either flash method.
    #[test]
    fn a_block_that_arrives_during_the_nvm_reads_holds_back_the_restart_and_copper_setup() {
        for id in [0x15b7_8086, LPT] {
            let mut io = with_nvm(id, Some(0), &ENTRIES);
            io.block_at_flash_cycle = true;
            let mut log = Attempt::default();
            initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
            assert_eq!(mac_resets(&io), [MAC_RESET | PHY_RESET | 4]);
            let list = writes(&io);
            let oem: Vec<_> = list
                .iter()
                .filter(|(reg, value)| *reg == MDIC && value & 0x07ff_0000 == 0x0439_0000)
                .collect();
            assert_eq!(oem.len(), 1, "{id:08x}: one OEM-bits write");
            assert_eq!(oem[0].1 & 0x400, 0, "{id:08x}: no negotiation restart");
            let reset = list
                .iter()
                .position(|(reg, value)| *reg == CTRL && value & MAC_RESET != 0)
                .unwrap();
            // Nothing written to the base page (MDIO address 2) after the
            // reset except the extended configuration's own entries.
            let base: Vec<_> = list[reset..]
                .iter()
                .filter(|(reg, value)| {
                    *reg == MDIC && value & 0x0400_0000 != 0 && (value >> 21) & 31 == 2
                })
                .collect();
            assert_eq!(
                base,
                [&put(2, 17, 0x6c8d), &put(2, 16, 5), &put(2, 17, 0x7e9f)],
                "{id:08x}"
            );
            assert!(steps(&log).contains(&"lcd"), "{id:08x}");
            assert!(!steps(&log).contains(&"copper"), "{id:08x}");
            assert!(log.phy_reset_blocked, "{id:08x}");
        }
        // Control: without the block, the restart bit and the copper setup.
        let mut io = with_nvm(0x15b7_8086, Some(0), &ENTRIES);
        initialize(&mut io).unwrap();
        let list = writes(&io);
        assert!(list.iter().any(|(reg, value)| *reg == MDIC
            && value & 0x07ff_0000 == 0x0439_0000
            && value & 0x400 != 0));
        assert!(list.contains(&put(2, 4, 0x01e1)));
    }

    #[test]
    fn a_clock_failure_during_the_reset_block_wait_writes_nothing() {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0);
        io.timer_failure = Some(10);
        let mut log = Attempt::default();
        assert_eq!(
            initialize_logged(&mut io, &mut Preflight::default(), &mut log),
            Err(Error::TimerUnavailable)
        );
        assert!(writes(&io).is_empty());
        assert_eq!(
            tried(&log),
            "I219 DIAG try reset-gate\n\
             I219 DIAG phy id=-------- r0=---- smb=---- ulp=----\n\
             I219 DIAG fail step=reset-gate err=TimerUnavailable reg=5b54 val=00000000\n"
        );
    }

    #[test]
    fn the_driver_loaded_indication_precedes_the_drain_and_is_withdrawn_on_failure() {
        let mut io = Fake::new();
        io.registers.insert(CTRL_EXT, 0x0040_0000);
        initialize(&mut io).unwrap();
        let list = writes(&io);
        let load = list
            .iter()
            .position(|write| *write == (CTRL_EXT, 0x1040_0004))
            .unwrap();
        // The MULR fix off (the flush stage's unconditional write), then
        // the drain.
        assert_eq!(list[load + 1..load + 3], [(FEXTNVM11, 0x2000), (CTRL, 4)]);
        assert!(
            !list[..load]
                .iter()
                .any(|(reg, _)| *reg == IMC || *reg == RCTL)
        );
        assert_eq!(io.registers[&CTRL_EXT] & DRIVER_LOADED, DRIVER_LOADED);
        // A failure after it: interrupts masked, both engines off, DMA
        // requests blocked, the indication and the gate withdrawn.
        for found in [0, DRIVER_LOADED] {
            let mut io = Fake::new();
            io.registers.insert(CTRL_EXT, 0x0040_0000 | found);
            io.registers.insert(RAH0, 0);
            assert_eq!(initialize(&mut io), Err(Error::InvalidMac));
            let list = writes(&io);
            assert_eq!(
                &list[list.len() - 6..],
                &[
                    (IMC, u32::MAX),
                    (RCTL, 0),
                    (TCTL, 8),
                    (CTRL, 0x0008_0044),
                    (CTRL_EXT, 0x0052_0004 | found),
                    (EXTCNF_CTRL, 0),
                ]
            );
            assert!(!io.enabled_dma());
        }
    }

    fn firmware_laptop() -> Fake {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8444); // valid, iAMT, ULP configured
        io.registers.insert(H2ME, 0x0000_0801); // ULP requested earlier
        io.registers.insert(CTRL_EXT, 0x0040_0800); // MAC on SMBus
        io.phy.insert((1, 769, 23), 1); // and the PHY
        io.phy.insert((1, 779, 16), 0x0d75);
        io
    }

    /// Adversarial case 1: management firmware, ULP configured and both
    /// ends on SMBus. The request, the wait and the withdrawal come in that
    /// order before any PHY access, and the SMBus setting, which is
    /// firmware's when firmware runs, is not touched by this driver.
    #[test]
    fn firmware_undoes_ulp_by_request_wait_then_withdrawal() {
        let mut io = firmware_laptop();
        io.ulp_done_after = Some(3);
        let (mut seen, mut log) = (Preflight::default(), Attempt::default());
        initialize_logged(&mut io, &mut seen, &mut log).unwrap();
        assert_eq!(seen.conditions(), 0b1101);
        let list = writes(&io);
        assert_eq!(
            &list[..5],
            &[
                GATE,
                (H2ME, 0x0000_1001),
                (H2ME, 0x0000_0001),
                TAKE,
                get(2, 2),
            ]
        );
        // Between the two requests: four reads of FWSM, three 10 ms waits.
        let at = |wanted: Op| io.trace.iter().position(|op| *op == wanted).unwrap();
        let (request, withdrawal) = (at(Op::Write(H2ME, 0x1001)), at(Op::Write(H2ME, 1)));
        let between = &io.trace[request + 1..withdrawal];
        assert_eq!(
            between.iter().filter(|op| **op == Op::Read(FWSM)).count(),
            4
        );
        assert_eq!(between.iter().filter(|op| **op == Op::Delay(10)).count(), 3);
        assert!(!between.iter().any(|op| matches!(op, Op::Write(..))));
        // No write takes the MAC or the PHY out of SMBus mode, and the
        // PHY's ULP configuration is not written by the host.
        assert!(
            !list
                .iter()
                .any(|(reg, value)| *reg == CTRL_EXT && value & FORCE_SMBUS == 0)
        );
        assert!(!list.contains(&put(1, 23, 0)));
        assert!(
            !list
                .iter()
                .any(|(reg, _)| *reg == FEXTNVM3 || *reg == FEXTNVM7)
        );
        assert_eq!(io.toggles, 0);
        assert_eq!(
            tried(&log),
            "I219 DIAG try reset-gate gate ulp-fw phy-id phy-reset load drain reset nvm phy\n\
             I219 DIAG try copper mac addr link\n\
             I219 DIAG phy id=015400a1 r0=0000 smb=0001 ulp=0d75\n\
             I219 DIAG done\n"
        );
    }

    /// Firmware that never reports the configuration undone: 31 reads and
    /// 30 waits, no more; the attempt goes on as the reference does, with
    /// the request left asserted and the fact printed. A later failure
    /// withdraws the request.
    #[test]
    fn a_firmware_ulp_exit_that_never_completes_is_bounded_and_noted() {
        let mut io = firmware_laptop();
        io.ulp_done_after = None;
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert!(log.ulp_exit_timed_out);
        let request = io
            .trace
            .iter()
            .position(|op| *op == Op::Write(H2ME, 0x1001))
            .unwrap();
        let next = request
            + 1
            + io.trace[request + 1..]
                .iter()
                .position(|op| matches!(op, Op::Write(..)))
                .unwrap();
        let wait = &io.trace[request + 1..next];
        assert_eq!(wait.iter().filter(|op| **op == Op::Read(FWSM)).count(), 31);
        assert_eq!(wait.iter().filter(|op| **op == Op::Delay(10)).count(), 30);
        assert_eq!(io.trace[next], Op::Write(TAKE.0, TAKE.1));
        assert_eq!(io.registers[&H2ME], 0x1001);
        assert!(tried(&log).contains("\nI219 DIAG note ulp-exit-timeout\n"));

        let mut io = firmware_laptop();
        io.ulp_done_after = None;
        io.registers.insert(RAH0, 0);
        assert_eq!(initialize(&mut io), Err(Error::InvalidMac));
        let list = writes(&io);
        assert_eq!(
            &list[list.len() - 3..],
            &[
                (CTRL_EXT, 0x0052_0800),
                (H2ME, 0x0000_0001),
                (EXTCNF_CTRL, 0),
            ]
        );
        // A dead clock in the wait: refused, request withdrawn, no reset.
        let mut io = firmware_laptop();
        io.ulp_done_after = None;
        io.timer_failure = Some(10);
        assert_eq!(initialize(&mut io), Err(Error::TimerUnavailable));
        assert_eq!(io.registers[&H2ME], 1);
        assert!(!io.wrote_reset());
    }

    /// Without firmware the host undoes ULP itself. The exact writes, in
    /// the reference's order: gate; under the semaphore, the LANPHYPC
    /// toggle, PHY out of SMBus then MAC out of SMBus, K1 on, ULP
    /// configuration cleared then committed, SMBus release on PERST#; then
    /// the PHY reset.
    #[test]
    fn software_ulp_exit_writes_exactly_the_reference_sequence() {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x440);
        io.registers.insert(CTRL, 0x0002_0000 | 0x40);
        io.registers.insert(CTRL_EXT, 0x0040_0800);
        io.registers.insert(FEXTNVM3, 0x0400_0001);
        io.registers.insert(FEXTNVM7, 0x0000_0021);
        io.phy.insert((1, 769, 23), 0x0041);
        io.phy.insert((1, 770, 17), 0x0002);
        io.phy.insert((1, 779, 16), 0x3d74);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        let list = writes(&io);
        let expected = [
            GATE,
            TAKE,
            (FEXTNVM3, 0x0800_0001),
            (CTRL, 0x0001_0040),
            (CTRL, 0x0000_0040),
            select(769),
            get(1, 23),
            select(769),
            put(1, 23, 0x0040),
            (CTRL_EXT, 0x0040_0004),
            select(770),
            get(1, 17),
            select(770),
            put(1, 17, 0x4002),
            select(779),
            get(1, 16),
            select(779),
            put(1, 16, 0x2000),
            select(779),
            put(1, 16, 0x2001),
            (FEXTNVM7, 0x0000_0001),
            GIVE,
            TAKE,
            (CTRL, PHY_RESET | 0x40),
            (CTRL, 0x40),
            GIVE,
            (STATUS, 0),
        ];
        assert_eq!(&list[..expected.len()], &expected);
        assert_eq!(io.toggles, 1);
        // The toggle holds the pin 1 ms, polls power-good 5 ms apart and
        // settles 30 ms; the exit ends with the reference's 50 ms.
        let low = io
            .trace
            .iter()
            .position(|op| *op == Op::Write(CTRL, 0x0001_0040))
            .unwrap();
        assert_eq!(
            &io.trace[low + 1..low + 9],
            &[
                Op::Read(STATUS),
                Op::Delay(1),
                Op::Write(CTRL, 0x40),
                Op::Read(STATUS),
                Op::Delay(5),
                Op::Read(CTRL_EXT),
                Op::Delay(30),
                Op::Write(MDIC, select(769).1),
            ]
        );
        assert_eq!(count(&io, Op::Delay(50)), 1);
        assert!(
            tried(&log).starts_with("I219 DIAG try reset-gate gate ulp-sw phy-id phy-reset load")
        );
    }

    /// The PHY is on SMBus and the MAC is not, so the first PHY read of the
    /// software exit fails: the MAC is forced to SMBus for 50 ms and the
    /// read repeated, as the reference.
    #[test]
    fn software_ulp_exit_forces_smbus_to_reach_a_phy_left_on_it() {
        let mut io = Fake::new();
        io.phy.insert((1, 769, 23), 1);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        let list = writes(&io);
        let force = list
            .iter()
            .position(|write| *write == (CTRL_EXT, 0x804))
            .unwrap();
        assert_eq!(
            &list[force - 1..force + 6],
            &[
                select(769), // not answered: the read is not attempted
                (CTRL_EXT, 0x804),
                select(769),
                get(1, 23),
                select(769),
                put(1, 23, 0),
                (CTRL_EXT, 4),
            ]
        );
        assert!(!log.ulp_exit_incomplete);
        assert_eq!(log.phy.smbus, Some(0));
    }

    /// F3: the clock fails during the 1 ms the pin is held low. The
    /// override is still withdrawn before the refusal, with or without
    /// firmware (software low-power exit, or the escalation's toggle).
    #[test]
    fn a_clock_failure_while_lanphypc_is_low_still_releases_the_pin() {
        for fwsm in [0x40, 0x8040] {
            let mut io = Fake::new();
            io.registers.insert(FWSM, fwsm);
            io.registers.insert(CTRL, 0x40);
            io.phy_alive = false;
            io.clock_fails_while_low = true;
            assert_eq!(initialize(&mut io), Err(Error::TimerUnavailable));
            let pin: Vec<_> = writes(&io)
                .into_iter()
                .filter(|(reg, value)| *reg == CTRL && value & 0x40 != 0)
                .map(|(_, value)| value & (LANPHYPC_OVERRIDE | LANPHYPC_VALUE))
                .collect();
            assert_eq!(pin[..2], [LANPHYPC_OVERRIDE, 0], "{fwsm:x}");
            assert_eq!(io.registers[&CTRL] & LANPHYPC_OVERRIDE, 0, "{fwsm:x}");
            assert!(!io.toggle_low && io.toggles == 1);
            assert!(!io.wrote_reset());
        }
    }

    #[test]
    fn the_lanphypc_toggle_is_bounded_when_power_good_never_shows() {
        let mut io = Fake::new();
        io.power_good = false;
        initialize(&mut io).unwrap();
        assert_eq!(count(&io, Op::Delay(5)), 21);
        assert_eq!(count(&io, Op::Delay(30)), 1);
    }

    /// With firmware running, a PHY that does not answer is escalated
    /// exactly as the reference: force SMBus; toggle LANPHYPC; back to PCIe.
    #[test]
    fn an_unanswering_phy_is_escalated_in_the_reference_order() {
        // Reached by forcing SMBus alone: no toggle.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.phy.insert((1, 769, 23), 1);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert_eq!(io.toggles, 0);
        assert!(
            tried(&log)
                .starts_with("I219 DIAG try reset-gate gate ulp-fw phy-id smbus phy-reset load")
        );
        // A PHY without power: the toggle brings it up in PCIe mode while
        // the MAC is still forced to SMBus, so the last step is needed too.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.phy_alive = false;
        io.toggle_revives = Some(false);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert_eq!(io.toggles, 1);
        assert!(tried(&log).starts_with(
            "I219 DIAG try reset-gate gate ulp-fw phy-id smbus lanphypc pcie phy-reset load"
        ));
        let list = writes(&io);
        let force = list.iter().position(|w| *w == (CTRL_EXT, 0x800)).unwrap();
        let toggle = list
            .iter()
            .position(|w| *w == (FEXTNVM3, 0x0800_0000))
            .unwrap();
        let unforce = list.iter().position(|w| *w == (CTRL_EXT, 4)).unwrap();
        assert!(force < toggle && toggle < unforce);
        assert_eq!(
            &list[toggle..toggle + 3],
            &[
                (FEXTNVM3, 0x0800_0000),
                (CTRL, LANPHYPC_OVERRIDE),
                (CTRL, 0),
            ]
        );
        // Brought up on SMBus instead: answers right after the toggle.
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.phy_alive = false;
        io.toggle_revives = Some(true);
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert!(tried(&log).starts_with(
            "I219 DIAG try reset-gate gate ulp-fw phy-id smbus lanphypc phy-reset load"
        ));
    }

    fn quiesced(io: &Fake) {
        assert_eq!(io.registers[&IMC], u32::MAX);
        assert_eq!(io.registers.get(&RCTL).copied().unwrap_or(0) & 2, 0);
        assert_eq!(io.registers[&TCTL] & 2, 0);
        assert_eq!(io.registers[&CTRL] & 4, 4);
        assert_eq!(io.registers[&EXTCNF_CTRL] & (SWFLAG | GATE_PHY_CONFIG), 0);
        assert_eq!(io.registers[&CTRL_EXT] & (DRIVER_LOADED | FORCE_SMBUS), 0);
        assert!(!io.wrote_reset() && !io.enabled_dma());
    }

    /// Adversarial case 2: the PHY does not answer and firmware blocks PHY
    /// reset. The only step left is the power toggle, which the reference
    /// will not take against the block: refuse by name, never toggle.
    #[test]
    fn a_blocked_reset_with_an_unanswering_phy_refuses_without_the_toggle() {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8000);
        io.phy_alive = false;
        io.toggle_revives = Some(false);
        let mut log = Attempt::default();
        assert_eq!(
            initialize_logged(&mut io, &mut Preflight::default(), &mut log),
            Err(Error::PowerToggleBlocked)
        );
        assert_eq!(io.toggles, 0);
        let list = writes(&io);
        assert!(!list.iter().any(|(reg, value)| {
            *reg == FEXTNVM3 || (*reg == CTRL && value & (LANPHYPC_OVERRIDE | PHY_RESET) != 0)
        }));
        quiesced(&io);
        let text = tried(&log);
        assert!(
            text.starts_with(
                "I219 DIAG try reset-gate gate ulp-fw phy-id smbus\n\
                 I219 DIAG note phy-reset-blocked mac-only-reset phy-as-found\n\
                 I219 DIAG phy id=-------- r0=---- smb=---- ulp=----\n\
                 I219 DIAG fail step=smbus err=PowerToggleBlocked reg=5b54 val=00008000\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_phy_that_never_answers_is_refused_after_one_toggle_and_quiesced() {
        for fwsm in [0x8040, 0x40] {
            let mut io = Fake::new();
            io.registers.insert(FWSM, fwsm);
            io.phy_alive = false;
            assert_eq!(initialize(&mut io), Err(Error::PhyUnreachable));
            // Without firmware the software ULP exit toggles once as well.
            assert_eq!(io.toggles, if fwsm & FW_VALID != 0 { 1 } else { 2 });
            quiesced(&io);
        }
    }

    #[test]
    fn firmware_blocking_reset_again_after_the_phy_reset_is_refused() {
        let mut io = Fake::new();
        io.registers.insert(FWSM, 0x8040);
        io.reblock_after_phy_reset = true;
        let mut log = Attempt::default();
        assert_eq!(
            initialize_logged(&mut io, &mut Preflight::default(), &mut log),
            Err(Error::ResetBlocked)
        );
        quiesced(&io);
        assert!(
            tried(&log)
                .contains("I219 DIAG fail step=phy-reset err=ResetBlocked reg=5b54 val=00008000\n")
        );
        // The second wait is the same bounded one.
        assert_eq!(count(&io, Op::Delay(10)), 31 + 1);
    }

    #[test]
    fn low_power_exit_timeouts_and_clock_failures_refuse_quiesced() {
        type Break = fn(&mut Fake);
        let cases: [(Break, Error); 4] = [
            (|io| io.timer_failure = Some(5), Error::TimerUnavailable),
            (|io| io.timer_failure = Some(30), Error::TimerUnavailable),
            (|io| io.timer_failure = Some(50), Error::TimerUnavailable),
            (
                |io| {
                    io.registers.insert(EXTCNF_CTRL, SWFLAG);
                },
                Error::SemaphoreBusy,
            ),
        ];
        for (index, (broken, error)) in cases.into_iter().enumerate() {
            let mut io = Fake::new();
            broken(&mut io);
            assert_eq!(initialize(&mut io), Err(error), "{index}");
            assert!(!io.wrote_reset() && !io.enabled_dma(), "{index}");
            assert_eq!(io.registers[&IMC], u32::MAX, "{index}");
            assert_eq!(io.registers[&CTRL] & 4, 4, "{index}");
        }
    }

    #[test]
    fn diagnosis_never_reads_or_prints_the_station_address() {
        let mut io = Fake::new();
        io.registers.insert(0x5400, 0xa7b6_c5d4);
        io.registers.insert(RAH0, 0x8000_f9e8);
        let mut seen = Preflight::default();
        let ready = initialize_observed(&mut io, &mut seen).unwrap();
        assert_eq!(ready.mac, [0xd4, 0xc5, 0xb6, 0xa7, 0xe8, 0xf9]);
        assert!(seen.address_valid);
        let text = lines(&seen);
        assert!(text.contains(" addr-valid=1 "));
        for byte in ready.mac {
            assert!(!text.contains(&std::format!("{byte:02x}")), "{byte:02x}");
        }
        // A refused device: the low address word is never read at all.
        let mut io = Fake::new();
        io.pending = true;
        io.registers.insert(TDLEN, 0x1000);
        io.registers.insert(0x5400, 0xa7b6_c5d4);
        io.registers.insert(RAH0, 0x0000_f9e8);
        let mut seen = Preflight::default();
        assert_eq!(
            initialize_observed(&mut io, &mut seen),
            Err(Error::InheritedDescriptors)
        );
        assert!(!io.trace.contains(&Op::Read(0x5400)));
        assert!(!seen.address_valid);
        let text = lines(&seen);
        assert!(text.contains(" addr-valid=0 "));
        for digits in ["d4", "c5", "b6", "a7", "e8", "f9"] {
            assert!(!text.contains(digits), "{digits}");
        }
        // An address the driver rejects is the deciding register of the
        // failure, and still is not printed: the low word is recorded as
        // zero and the high word as its valid bit.
        for high in [0x0000_f9e8u32, 0x8000_f9e8] {
            let mut io = Fake::new();
            io.registers.insert(0x5400, 0xa7b6_c5d5); // multicast bit
            io.registers.insert(RAH0, high);
            let mut log = Attempt::default();
            assert_eq!(
                initialize_logged(&mut io, &mut seen, &mut log),
                Err(Error::InvalidMac)
            );
            let failure = log.failed.unwrap();
            assert_eq!(
                (failure.step, failure.register, failure.value),
                (Step::Address, RAH0, high & 0x8000_0000)
            );
            let text = tried(&log);
            assert!(text.contains(" err=InvalidMac reg=5404 val="), "{text}");
            for digits in ["d5", "c5", "b6", "a7", "e8", "f9"] {
                assert!(!text.contains(digits), "{digits}");
            }
        }
    }

    #[test]
    fn the_result_line_prints_the_manufacturer_prefix_and_not_the_address() {
        let mut io = Fake::new();
        io.registers.insert(0x5400, 0xa7b6_c5d4);
        io.registers.insert(RAH0, 0x8000_f9e8);
        let ready = initialize(&mut io).unwrap();
        assert_eq!(ready.mac, [0xd4, 0xc5, 0xb6, 0xa7, 0xe8, 0xf9]);
        let mut text = std::string::String::new();
        ready.write_line(0x15d7, &mut text).unwrap();
        assert_eq!(
            text,
            "I219 INITIALIZED device=15d7 phy=015400a1 oui=d4c5b6 addr-valid=1 link=down\n"
        );
        for digits in ["a7", "e8", "f9"] {
            assert!(!text.contains(digits), "{digits}");
        }
        let mut text = std::string::String::new();
        Initialized {
            link_up: true,
            link: Link::of(0x83),
            ..ready
        }
        .write_line(0x15d7, &mut text)
        .unwrap();
        assert!(text.ends_with(" link=1000-full\n") && text.trim_end().len() <= 80);
    }

    #[test]
    fn every_listed_id_initializes_and_unlisted_ids_touch_no_mmio() {
        for row in &crate::i219_pci::DEVICES {
            let device = row.id;
            let mut io = Fake::new();
            io.pci_id = u32::from(device) << 16 | 0x8086;
            let mut seen = Preflight::default();
            assert!(
                initialize_observed(&mut io, &mut seen).is_ok(),
                "{device:04x}"
            );
            // The lines name the generation that was selected.
            assert!(
                lines(&seen).contains(&std::format!(
                    "I219 DIAG plan gen={} fw=absent mng=none\n",
                    row.generation.name
                )),
                "{device:04x}"
            );
        }
        for id in [
            0x1502_8086,
            0x10ea_8086,
            0x15f2_8086,
            0x100e_8086,
            0x15d7_17aa,
        ] {
            let mut io = Fake::new();
            io.pci_id = id;
            let mut seen = Preflight::default();
            assert_eq!(
                initialize_observed(&mut io, &mut seen),
                Err(Error::UnsupportedDevice)
            );
            assert_eq!(io.trace, [Op::Config(0)]);
            assert!(!seen.taken);
            assert_eq!(lines(&seen), "I219 DIAG mac not-read\n");
        }
    }

    /// Review R3-S4: one ownership test for the firmware-left stop. A valid
    /// ME alone (FW_VALID, the common case) does not own the MAC; with the
    /// iAMT mode it does. Composition (generic-contain-compose-20261204):
    /// the intel-eth-nvm driver has no `check_profile`; it brings an
    /// iAMT-managed MAC up through its own management steps (`mng=amt`),
    /// so only the stop half of the original assertion remains.
    #[test]
    fn the_driver_and_the_stop_agree_on_me_ownership() {
        for (fwsm, owned) in [
            (0x8040, false),
            (0x8044, true),
            (0x0044, false),
            (0x40, false),
        ] {
            assert_eq!(firmware_manages(fwsm), owned, "{fwsm:#x}");
        }
    }

    #[test]
    fn mdio_failures_release_semaphore_without_reset() {
        // No MDIO cycle completes: the PHY is unreachable, whatever the fault.
        for fault in [0x4000_0000, 0x0001_0000, 0x1000_0000] {
            let mut io = Fake::new();
            io.mdio_fault = fault;
            assert_eq!(initialize(&mut io), Err(Error::PhyUnreachable));
            assert_eq!(io.registers[&EXTCNF_CTRL] & SWFLAG, 0);
            assert!(!io.wrote_reset());
            assert!(!io.enabled_dma());
        }
    }

    #[test]
    fn a_wrong_phy_refuses_before_the_mac_reset_and_phy_low_power_states_proceed() {
        let mut io = Fake::new();
        io.phy.insert((2, 0, 2), 0x1234);
        assert_eq!(initialize(&mut io), Err(Error::UnsupportedPhy));
        assert!(!io.wrote_reset());
        // All ones is no answer at all, not a wrong identity.
        let mut io = Fake::new();
        io.phy.insert((2, 0, 2), 0xffff);
        assert_eq!(initialize(&mut io), Err(Error::PhyUnreachable));
        assert!(!io.wrote_reset());
        for (key, value) in [
            ((1, 769, 23), 1),
            ((1, 779, 16), 0x1d75),
            ((2, 0, 0), 0x0c00),
        ] {
            let mut io = Fake::new();
            io.phy.insert(key, value);
            assert!(initialize(&mut io).is_ok(), "{key:?}");
        }
    }

    #[test]
    fn successful_idle_init_observes_reset_no_mmio_window_and_keeps_dma_off() {
        let mut io = Fake::new();
        let ready = initialize(&mut io).unwrap();
        assert_eq!(ready.mac, [2, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(!ready.link_up);
        assert!(!io.enabled_dma());
        assert_eq!(io.registers[&EXTCNF_CTRL] & SWFLAG, 0);
        assert_eq!(io.registers[&CTRL] & 4, 4);
        let reset = io
            .trace
            .iter()
            .position(|op| matches!(op, Op::Write(CTRL,v) if v & MAC_RESET != 0))
            .unwrap();
        assert_eq!(
            &io.trace[reset + 1..reset + 4],
            &[Op::Delay(20), Op::Config(0), Op::Write(STRAP, 0x8086)]
        );
    }

    #[test]
    fn reset_delay_failure_does_not_touch_mmio_again() {
        let mut io = Fake::new();
        io.timer_failure = Some(20);
        assert_eq!(initialize(&mut io), Err(Error::ResetRecoveryRequired));
        assert_eq!(io.trace.last(), Some(&Op::Delay(20)));
        assert!(!io.enabled_dma());
    }

    #[test]
    fn reset_and_nvm_timeouts_never_enable_dma() {
        let mut io = Fake::new();
        io.reset_finishes = false;
        assert_eq!(initialize(&mut io), Err(Error::ResetTimeout));
        assert!(!io.enabled_dma());
        // A hardware configuration cycle that never shows is bounded, noted
        // and, as in the reference, not fatal: after the MAC reset or after
        // a PHY reset.
        for after_mac_reset in [true, false] {
            let mut io = Fake::new();
            io.nvm_finishes = !after_mac_reset;
            io.phy_reset_finishes = after_mac_reset;
            let mut log = Attempt::default();
            initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
            assert!(log.lan_init_wait_expired);
            assert!(tried(&log).contains("\nI219 DIAG note lan-init-wait-expired\n"));
            assert!(!io.enabled_dma());
        }
        let mut io = Fake::new();
        let mut log = Attempt::default();
        initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
        assert!(!log.lan_init_wait_expired && !log.master_drain_timed_out);
    }

    /// Engines firmware left running are stopped the reference's way:
    /// master disable, a bounded drain, then both engines off, all before
    /// the reset. A drain that never finishes is noted and not fatal.
    #[test]
    fn inherited_engines_are_drained_and_stopped_before_the_reset() {
        let mut io = Fake::new();
        io.registers.insert(RCTL, 0x0400_8002);
        io.registers.insert(TCTL, 0x3103_f0fa);
        io.registers.insert(STATUS, 0x0008_0000); // requests outstanding
        let (mut seen, mut log) = (Preflight::default(), Attempt::default());
        initialize_logged(&mut io, &mut seen, &mut log).unwrap();
        assert_eq!(seen.conditions(), 0xc0);
        assert!(lines(&seen).contains("I219 DIAG why none\nI219 DIAG note rx-on tx-on\n"));
        let at = |wanted: Op| io.trace.iter().position(|op| *op == wanted).unwrap();
        let disable = io
            .trace
            .iter()
            .position(|op| matches!(op, Op::Write(CTRL, value) if value & 4 != 0))
            .unwrap();
        let (rx_off, tx_off) = (at(Op::Write(RCTL, 0)), at(Op::Write(TCTL, 8)));
        let reset = io
            .trace
            .iter()
            .position(|op| matches!(op, Op::Write(CTRL, value) if value & MAC_RESET != 0))
            .unwrap();
        assert!(disable < rx_off && rx_off < tx_off && tx_off < reset);
        // No write touches a ring register or re-enables an engine before
        // the reset, and the drain was waited for in full.
        assert!(!io.trace[..reset].iter().any(|op| matches!(
            op,
            Op::Write(RCTL | TCTL, value) if value & 2 != 0
        )));
        assert_eq!(
            io.trace[disable..rx_off]
                .iter()
                .filter(|op| **op == Op::Delay(1))
                .count(),
            100
        );
        assert!(log.master_drain_timed_out);
        assert!(tried(&log).contains("\nI219 DIAG note master-drain-timeout\n"));
    }

    /// The software-configuration strap with an empty extended
    /// configuration: nothing to load from the NVM, so the device proceeds
    /// and only the platform's OEM choices are carried into the PHY.
    #[test]
    fn software_configuration_with_nothing_to_load_writes_only_the_oem_bits() {
        let mut plain = Fake::new();
        initialize(&mut plain).unwrap();
        for (platform, oem) in [
            (0u32, 0x0509u16),
            (0x40, 0x0549),
            (0x02, 0x050d),
            (0x42, 0x054d),
        ] {
            let mut io = Fake::new();
            io.registers.insert(FEXTNVM, SOFTWARE_CONFIG | 1);
            io.registers.insert(EXTCNF_SIZE, 0x0000_0304);
            io.registers.insert(0xf10, platform);
            io.phy.insert((1, 0, 25), 0x014d);
            let mut seen = Preflight::default();
            initialize_observed(&mut io, &mut seen).unwrap();
            assert_eq!(seen.conditions(), 0);
            assert_eq!(io.phy[&(1, 0, 25)], oem, "{platform:x}");
            let (list, plain) = (writes(&io), writes(&plain));
            let at = list.iter().position(|w| *w == select(0)).unwrap();
            assert_eq!(
                &list[at..at + 4],
                &[select(0), get(1, 25), select(0), put(1, 25, u32::from(oem))]
            );
            assert_eq!(list.len(), plain.len() + 4);
            assert_eq!((&list[..at], &list[at + 4..]), (&plain[..at], &plain[at..]));
        }
        // One word of extended configuration sends the bring-up to the
        // NVM; a flash controller without a valid descriptor is refused
        // there, after the reset, with no PHY register loaded.
        let mut io = Fake::new();
        io.registers.insert(FEXTNVM, SOFTWARE_CONFIG);
        io.registers.insert(EXTCNF_SIZE, 0x0001_0000);
        assert_eq!(initialize(&mut io), Err(Error::NvmRead));
        assert!(io.wrote_reset() && !writes(&io).contains(&get(1, 26)));
    }

    #[test]
    fn the_mac_setup_sets_the_receive_buffer_share_and_disarms_wake_filters() {
        let mut io = Fake::new();
        io.registers.insert(0x1000, 0x0006_0012);
        io.registers.insert(0x5808, 0x0000_0002);
        initialize(&mut io).unwrap();
        let list = writes(&io);
        let pba = list.iter().position(|w| *w == (0x1000, 26)).unwrap();
        assert_eq!(list[pba + 1], (0x5808, 0));
        // Both precede the first link configuration that reads the share.
        assert!(pba < list.iter().position(|w| *w == (0x2168, 0)).unwrap());
    }

    #[test]
    fn clock_failure_during_reset_poll_requires_no_more_mmio() {
        let mut io = Fake::new();
        io.reset_finishes = false;
        io.post_reset_timer_failure = true;
        assert_eq!(initialize(&mut io), Err(Error::ResetRecoveryRequired));
        assert_eq!(io.trace.last(), Some(&Op::Delay(1)));
        let reset = io
            .trace
            .iter()
            .position(|op| matches!(op, Op::Write(CTRL, v) if v & MAC_RESET != 0))
            .unwrap();
        assert_eq!(
            &io.trace[reset + 1..],
            &[
                Op::Delay(20),
                Op::Config(0),
                Op::Write(STRAP, 0x8086),
                Op::Read(CTRL),
                Op::Delay(1)
            ]
        );
    }

    #[test]
    fn legacy_rx_format_is_selected_even_if_extended_mode_was_set() {
        let mut io = Fake::new();
        io.registers.insert(0x5008, 0x8000 | 0xc0);
        configure_legacy_rings(&mut io, 0x100000, 16, 0x200000, 32).unwrap();
        assert_eq!(io.registers[&0x5008], 0xc0);
        assert!(!io.enabled_dma());
    }

    /// F7: receive initialization puts the jumbo workaround's values back
    /// to the standard-frame defaults, in the reference's order, with the
    /// PHY receive path held off around it and the semaphore held.
    #[test]
    fn receive_initialization_restores_the_standard_frame_defaults() {
        let mut io = Fake::new();
        // As an earlier owner's enabled workaround left them.
        io.phy.insert((1, 769, 20), 0x0101);
        io.registers.insert(0x5f04, 0x0003_d000);
        io.registers.insert(RCTL, 1 << 26);
        io.kumeran.insert(1, 0x0003);
        io.kumeran.insert(0x10, 0x0f55);
        io.phy.insert((1, 769, 23), 0x0fe2);
        io.phy.insert((1, 769, 16), 0x0400);
        io.phy.insert((1, 776, 20), 0x0ffd);
        io.phy.insert((1, 776, 23), 0xf100);
        io.phy.insert((1, 770, 17), 0x4400);
        configure_legacy_rings(&mut io, 0x1000, 16, 0x2000, 32).unwrap();
        let list = writes(&io);
        let start = list
            .iter()
            .position(|write| *write == (EXTCNF_CTRL, SWFLAG))
            .unwrap();
        assert_eq!(
            list[start..start + 26],
            [
                (EXTCNF_CTRL, SWFLAG),
                select(769),
                get(1, 20),
                select(769),
                put(1, 20, 0x4101),
                (0x5f04, 0x0000_1000),
                (RCTL, 0),
                (0x34, 0x0021_0000),
                (0x34, 0x0001_0002),
                (0x34, 0x0030_0000),
                (0x34, 0x0010_0b55),
                select(769),
                get(1, 23),
                select(769),
                put(1, 23, 0x0002),
                select(769),
                get(1, 16),
                select(769),
                put(1, 16, 0x2400),
                select(776),
                get(1, 20),
                select(776),
                put(1, 20, 0x0021),
                select(776),
                put(1, 23, 0x7e00),
                select(770),
            ]
        );
        assert_eq!(
            list[start + 26..start + 33],
            [
                get(1, 17),
                select(770),
                put(1, 17, 0x4000),
                select(769),
                put(1, 20, 0x0101),
                (EXTCNF_CTRL, 0),
                (0x3800, 0x1000),
            ]
        );
        // An MDIO failure refuses with the semaphore released and no ring
        // address written.
        let mut io = Fake::new();
        io.mdio_fault = 0x4000_0000;
        assert_eq!(
            configure_legacy_rings(&mut io, 0x1000, 16, 0x2000, 32),
            Err(Error::MdioError)
        );
        assert_eq!(io.registers[&EXTCNF_CTRL] & SWFLAG, 0);
        assert!(!io.registers.contains_key(&0x3800));
        // Every generation: the reference's condition is the MAC type, and
        // every admitted type meets it.
        for row in &crate::i219_pci::DEVICES {
            let mut io = Fake::new();
            io.pci_id = u32::from(row.id) << 16 | 0x8086;
            configure_legacy_rings(&mut io, 0x1000, 16, 0x2000, 32).unwrap();
            assert!(writes(&io).contains(&put(1, 23, 0x7e00)));
        }
    }

    /// Review finding 4: once the receive gate (PHY 769.20 bit 14) is set,
    /// a failure of the standard-frame restore still withdraws it, with
    /// the semaphore held, before the refusal: a clock failure in the
    /// first Kumeran transaction, and an MDIO error later. A gate whose
    /// withdrawal cannot be confirmed is a recovery-required refusal of its
    /// own, not the ordinary one.
    #[test]
    fn a_failed_standard_frame_restore_still_withdraws_the_receive_gate() {
        for (case, setup, error) in [
            (
                "kumeran clock",
                (|io: &mut Fake| io.kumeran_clock_fails = true) as fn(&mut Fake),
                "Err(TimerUnavailable)",
            ),
            (
                "mdio",
                |io: &mut Fake| io.unreadable.push((1, 769, 23)),
                "Err(MdioError)",
            ),
        ] {
            let mut io = Fake::new();
            io.phy.insert((1, 769, 20), 0x0101);
            setup(&mut io);
            let result = configure_legacy_rings(&mut io, 0x1000, 16, 0x2000, 32);
            assert_eq!(std::format!("{result:?}"), error, "{case}");
            assert_eq!(io.phy[&(1, 769, 20)], 0x0101, "{case}: gate withdrawn");
            let list = writes(&io);
            let release = list
                .iter()
                .rposition(|write| *write == (EXTCNF_CTRL, 0))
                .unwrap();
            let withdrawn = list
                .iter()
                .rposition(|write| *write == put(1, 20, 0x0101))
                .unwrap();
            assert!(withdrawn < release, "{case}: under the semaphore");
            assert_eq!(io.registers[&EXTCNF_CTRL] & SWFLAG, 0, "{case}");
            assert!(!io.registers.contains_key(&0x3800), "{case}: no ring");
        }
        let mut io = Fake::new();
        io.phy.insert((1, 769, 20), 0x0101);
        io.unreadable.push((1, 769, 23));
        io.rx_gate_stuck = true;
        let result = configure_legacy_rings(&mut io, 0x1000, 16, 0x2000, 32);
        assert_eq!(std::format!("{result:?}"), "Err(ReceiveGateHeld)");
        assert_eq!(io.registers[&EXTCNF_CTRL] & SWFLAG, 0);
        assert!(!io.registers.contains_key(&0x3800));
    }

    #[test]
    fn rings_are_validated_before_any_register_mutation() {
        for (tx, nt, rx, nr) in [
            (0, 16, 0x2000, 32),
            (0x1001, 16, 0x2000, 32),
            (0x1000, 7, 0x2000, 32),
            (0x1000, 16, 0x1000, 32),
            (0x1000, 16, 0x2000, 4097),
            (u64::MAX - 127, 16, 0x2000, 32),
        ] {
            let mut io = Fake::new();
            assert_eq!(
                configure_legacy_rings(&mut io, tx, nt, rx, nr),
                Err(Error::InvalidRing)
            );
            assert!(io.trace.is_empty());
        }
    }

    #[test]
    fn separate_ring_counts_and_high_addresses_are_preserved() {
        let mut io = Fake::new();
        configure_legacy_rings(&mut io, 0x1_0000_1000, 16, 0x2_0000_2000, 32).unwrap();
        assert_eq!(io.registers[&0x3804], 1);
        assert_eq!(io.registers[&0x2804], 2);
        assert_eq!(io.registers[&0x3808], 256);
        assert_eq!(io.registers[&0x2808], 512);
        assert_eq!(io.registers[&0x2818], 31);
        assert!(!io.enabled_dma());
    }

    #[test]
    fn unsupported_link_never_enables_dma() {
        for (status, error) in [
            (0, Error::LinkDown),
            (0x82, Error::UnsupportedLink), // 1000 half
            (0xc2, Error::UnsupportedLink),
        ] {
            let mut io = Fake::new();
            io.registers.insert(STATUS, status);
            io.phy.insert((2, 0, 0), 0x1000);
            io.phy.insert((2, 0, 1), 0x24);
            assert_eq!(enable_legacy(&mut io), Err(error));
            assert!(!io.enabled_dma());
        }
    }

    fn negotiated(status: u32) -> Fake {
        let mut io = Fake::new();
        io.registers.insert(STATUS, status);
        io.registers.insert(TIPG, 0x0060_2008);
        io.phy.insert((2, 0, 0), 0x1000);
        io.phy.insert((2, 0, 1), 0x24);
        io.ltr = 0x1003_1003;
        io
    }

    /// Every admitted speed and duplex gets the reference's values for it:
    /// (STATUS, name, inter-packet gap, EMI receive configuration, PLL
    /// clock gate, 776.20, encoded latency).
    #[test]
    fn each_negotiated_speed_and_duplex_gets_its_own_reference_values() {
        let cases = [
            (
                0x83u32,
                "1000-full",
                8u32,
                1u32,
                0xa0fau16,
                0xa063u16,
                0x08b9u32,
            ),
            (0x43, "100-full", 0xc, 1, 0xa3e8, 0xc023, 0x0c3a),
            (0x42, "100-half", 8, 1, 0xa3e8, 0xc023, 0x0c3a),
            (0x03, "10-full", 0xc, 1, 0xa3e8, 0xc023, 0x0e40),
            (0x02, "10-half", 0xff, 0, 0xa3e8, 0xc023, 0x0e40),
        ];
        for (status, name, gap, emi, pll, pointer, latency) in cases {
            let mut io = negotiated(status);
            let link = resolve_link(&mut io).unwrap().unwrap();
            assert_eq!(link.name(), name);
            assert_eq!(Link::of(status), Some(link));
            let list = writes(&io);
            assert_eq!(io.registers[&TIPG], 0x0060_2000 | gap, "{name}");
            let address = list.iter().position(|w| *w == put(2, 16, 0xb20c)).unwrap();
            assert_eq!(
                &list[address + 1..address + 3],
                &[select(0), put(2, 17, emi)],
                "{name}"
            );
            assert_eq!(io.phy[&(1, 772, 28)], pll, "{name}");
            assert_eq!(io.phy[&(1, 776, 20)], pointer, "{name}");
            // The K1 clock request is a gigabit-only write.
            assert_eq!(list.contains(&select(770)), status & 0x80 != 0, "{name}");
            assert_eq!(
                io.registers[&0xf8],
                0xc000_8000 | latency | latency << 16,
                "{name}"
            );
            // Buffer high-water mark: the same three kilobytes at any speed.
            assert_eq!(io.registers[&0xf4], 0x5a00_0003, "{name}");
            enable_legacy(&mut io).unwrap();
            assert!(io.enabled_dma(), "{name}");
        }
    }

    /// Adversarial case 5, written out: the complete write list for a
    /// 10 Mb/s half-duplex link.
    #[test]
    fn a_ten_half_link_is_configured_by_exactly_these_writes() {
        let mut io = negotiated(0x02);
        assert_eq!(
            resolve_link(&mut io),
            Ok(Some(Link {
                mbps: 10,
                full: false
            }))
        );
        const TAKE: (u32, u32) = (EXTCNF_CTRL, SWFLAG);
        const GIVE: (u32, u32) = (EXTCNF_CTRL, 0);
        assert_eq!(
            writes(&io),
            [
                TAKE,
                get(2, 0),
                get(2, 1),
                get(2, 1),
                GIVE,
                (TIPG, 0x0060_20ff),
                TAKE,
                select(0),
                put(2, 16, 0xb20c),
                select(0),
                put(2, 17, 0),
                select(772),
                get(1, 28),
                select(772),
                put(1, 28, 0xa3e8),
                select(776),
                put(1, 20, 0xc023),
                select(772),
                get(1, 20),
                select(772),
                put(1, 20, 0x0041),
                (0x34, 0x003e_0000),
                (0x34, 0x001e_0010),
                GIVE,
                (0x10, 0x8000_0140),
                (0xf8, 0xce40_8e40),
                (0xf4, 0x5a00_0003),
                (0xf0, 0x0055_1081),
            ]
        );
    }

    #[test]
    fn the_result_line_reports_the_negotiated_speed_and_duplex() {
        for (status, name) in [(0x43, "100-full"), (0x02, "10-half")] {
            let mut io = Fake::new();
            io.negotiation_waits = Some(1);
            io.negotiated = status;
            io.registers.insert(STATUS, 0x83);
            let ready = initialize(&mut io).unwrap();
            assert_eq!(ready.link.map(Link::name), Some(name));
            let mut text = std::string::String::new();
            ready.write_line(0x15b7, &mut text).unwrap();
            assert!(text.ends_with(&std::format!(" link={name}\n")), "{text}");
            assert!(text.trim_end().len() <= 80);
        }
    }

    fn of_device(device: u16, status: u32) -> Fake {
        let mut io = Fake::new();
        io.pci_id = u32::from(device) << 16 | 0x8086;
        io.negotiation_waits = Some(1);
        io.negotiated = status;
        io.registers.insert(STATUS, 0x83);
        io.registers.insert(0x3840, 0x1000_0000);
        io
    }

    fn touched(io: &Fake, reg: u32) -> bool {
        io.trace
            .iter()
            .any(|op| matches!(op, Op::Read(r) | Op::Write(r, _) if *r == reg))
    }

    /// Adversarial case 4, one direction: nothing the table gives Sunrise
    /// Point alone, or Sunrise Point and later, is done to a Lynx Point part.
    #[test]
    fn no_sunrise_point_step_runs_on_lynx_point() {
        for device in [0x153a, 0x155a, 0x15a1, 0x15a3] {
            for status in [0x83, 0x43] {
                let mut io = of_device(device, status);
                // Register 0xe4 bit 8 means something else before Sunrise
                // Point: it is not a pending ring flush and does not refuse.
                io.pending = true;
                let mut seen = Preflight::default();
                let ready = initialize_observed(&mut io, &mut seen).unwrap();
                assert_eq!(ready.link, Link::of(status), "{device:04x}");
                assert_eq!(seen.conditions(), 0);
                // TX errata, MULR fix, K1-off source, DMA clock ungate.
                for reg in [0xf28, 0x5bbc, 0xf18, 0x5f04] {
                    assert!(!touched(&io, reg), "{device:04x} {reg:x}");
                }
                assert_eq!(io.registers[&0x3840] & 0x3000_0000, 0x1000_0000);
                assert!(!writes(&io).contains(&select(776)), "{device:04x}");
                // 100 full keeps the gap of 8; no settle before the PHY read.
                assert_eq!(io.registers[&TIPG] & 0x3ff, 8, "{device:04x}");
                let row = crate::i219_pci::device(0x8086, device).unwrap();
                assert_eq!(
                    count(&io, Op::Delay(50)),
                    usize::from(row.ulp),
                    "{device:04x}"
                );
            }
        }
    }

    /// The other direction: the I218 K1 workaround (Kumeran K1
    /// configuration, in-band control, the two FEXTNVM6 bits) touches no
    /// part outside the four IDs marked for it.
    #[test]
    fn no_lynx_point_lp_step_runs_on_any_other_part() {
        for row in &crate::i219_pci::DEVICES {
            if row.k1_lpt_lp {
                continue;
            }
            for status in [0x83, 0x02] {
                let mut io = of_device(row.id, status);
                io.registers.insert(0x10, 0x0000_0340);
                initialize(&mut io).unwrap();
                let list = writes(&io);
                assert!(
                    !list
                        .iter()
                        .any(|(reg, value)| *reg == 0x34 && (value >> 16) & 0x1f == 7),
                    "{:04x}",
                    row.id
                );
                assert!(!list.contains(&get(1, 18)), "{:04x}", row.id);
                assert_eq!(io.registers[&0x10] & 0x300, 0x300, "{:04x}", row.id);
            }
        }
    }

    #[test]
    fn the_i218_k1_workaround_writes_the_reference_values_by_speed() {
        // 1000 Mb/s: K1 off, PLL clock requested, K1 restored.
        let mut io = of_device(0x155a, 0x83);
        io.kumeran.insert(7, 0x0306);
        io.registers.insert(0x10, 0x0000_0040);
        initialize(&mut io).unwrap();
        let list = writes(&io);
        let read = list.iter().position(|w| *w == (0x34, 0x0027_0000)).unwrap();
        assert_eq!(
            &list[read - 1..read + 5],
            &[
                (EXTCNF_CTRL, SWFLAG),
                (0x34, 0x0027_0000),
                (0x34, 0x0007_0304),
                (0x10, 0x0000_0140),
                (0x34, 0x0007_0306),
                (EXTCNF_CTRL, 0),
            ]
        );
        // Slower links on an old PHY revision: timeout 5 at 100 half, 50
        // at 10, with the K1 entry condition off and on; clock released.
        for (status, inband, fextnvm6) in [
            (0x42u32, 0x0541u16, 0x0000_0040u32),
            (0x03, 0x3241, 0x0000_0240),
            (0x02, 0x3241, 0x0000_0240),
        ] {
            let mut io = of_device(0x15a2, status);
            io.registers.insert(0x10, 0x0000_0140);
            io.phy.insert((1, 770, 18), 0x3f41);
            initialize(&mut io).unwrap();
            assert_eq!(io.phy[&(1, 770, 18)], inband, "{status:x}");
            assert_eq!(io.registers[&0x10], fextnvm6, "{status:x}");
        }
        // 100 full, or a PHY newer than revision 5: only the clock release.
        for (status, revision) in [(0x43, 1), (0x02, 6)] {
            let mut io = of_device(0x1559, status);
            io.phy.insert((2, 0, 3), PHY_ID as u16 | revision);
            io.registers.insert(0x10, 0x0000_0340);
            io.phy.insert((1, 770, 18), 0x3f41);
            initialize(&mut io).unwrap();
            assert_eq!(io.phy[&(1, 770, 18)], 0x3f41);
            assert_eq!(io.registers[&0x10], 0x0000_0240);
        }
        // Without link the clock request is released too.
        let mut io = Fake::new();
        io.pci_id = 0x155a_8086;
        io.registers.insert(0x10, 0x0000_0340);
        assert_eq!(refresh_link(&mut io), Ok(false));
        assert_eq!(io.registers[&0x10], 0x0000_0240);
    }

    #[test]
    fn parts_without_ulp_skip_the_low_power_exit_entirely() {
        for device in [0x153au16, 0x153b, 0x15a0, 0x15a1] {
            for fwsm in [0x40, 0x8440] {
                let mut io = Fake::new();
                io.pci_id = u32::from(device) << 16 | 0x8086;
                io.registers.insert(FWSM, fwsm);
                io.ulp_done_after = None;
                let mut log = Attempt::default();
                initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
                assert!(!touched(&io, H2ME) && io.toggles == 0, "{device:04x}");
                assert!(
                    tried(&log).starts_with("I219 DIAG try reset-gate gate phy-id phy-reset "),
                    "{device:04x}"
                );
            }
        }
    }

    #[test]
    fn the_firmware_ulp_wait_is_the_generation_rows() {
        for (device, waits) in [(0x15b7u16, 30), (0x15bb, 100), (0x15fb, 30), (0x155a, 30)] {
            let mut io = Fake::new();
            io.pci_id = u32::from(device) << 16 | 0x8086;
            io.registers.insert(FWSM, 0x8440);
            io.ulp_done_after = None;
            let mut log = Attempt::default();
            initialize_logged(&mut io, &mut Preflight::default(), &mut log).unwrap();
            assert!(log.ulp_exit_timed_out);
            let request = io
                .trace
                .iter()
                .position(|op| matches!(op, Op::Write(H2ME, _)))
                .unwrap();
            let end = request
                + 1
                + io.trace[request + 1..]
                    .iter()
                    .position(|op| matches!(op, Op::Write(..)))
                    .unwrap();
            let wait = &io.trace[request + 1..end];
            assert_eq!(
                wait.iter().filter(|op| **op == Op::Delay(10)).count(),
                waits,
                "{device:04x}"
            );
            assert_eq!(
                wait.iter().filter(|op| **op == Op::Read(FWSM)).count(),
                waits + 1,
                "{device:04x}"
            );
        }
    }

    #[test]
    fn the_dma_clock_is_ungated_from_tiger_point_on_and_nowhere_else() {
        for row in &crate::i219_pci::DEVICES {
            let mut io = Fake::new();
            io.pci_id = u32::from(row.id) << 16 | 0x8086;
            io.registers.insert(0x5f04, 0x0000_0001);
            initialize(&mut io).unwrap();
            let ungated = ["tgp", "adp", "mtp", "ptp"].contains(&row.generation.name);
            assert_eq!(
                writes(&io).contains(&(0x5f04, 0x0000_1001)),
                ungated,
                "{:04x}",
                row.id
            );
            assert_eq!(touched(&io, 0x5f04), ungated, "{:04x}", row.id);
            // The SPT-only errata stay on Sunrise Point.
            assert_eq!(
                touched(&io, 0xf28),
                row.generation.name == "spt",
                "{:04x}",
                row.id
            );
        }
    }

    #[test]
    fn existing_semaphore_owner_is_not_cleared() {
        let mut io = Fake::new();
        io.registers.insert(EXTCNF_CTRL, SWFLAG);
        assert_eq!(initialize(&mut io), Err(Error::SemaphoreBusy));
        assert_eq!(io.registers[&EXTCNF_CTRL], SWFLAG);
        // The gate is set and withdrawn around the owner's flag, never over it.
        assert!(
            !io.trace
                .iter()
                .any(|op| matches!(op, Op::Write(EXTCNF_CTRL, value) if value & SWFLAG == 0))
        );
        assert!(!io.wrote_reset() && io.toggles == 0);
    }

    #[test]
    fn gigabit_path_applies_errata_before_enabling_engines() {
        let mut io = Fake::new();
        io.negotiation_waits = Some(2);
        io.registers.insert(STATUS, 0x83);
        let ready = initialize(&mut io).unwrap();
        assert!(ready.link_up);
        assert!(!io.enabled_dma());
        assert_eq!(io.registers[&CTRL] & 4, 4);
        assert_eq!(io.registers[&0xf28] & 0x10000, 0x10000);
        assert_eq!(io.registers[&0x3840] & 0x3000_0000, 0x2000_0000);
        configure_legacy_rings(&mut io, 0x1000, 16, 0x2000, 32).unwrap();
        enable_legacy(&mut io).unwrap();
        assert!(io.enabled_dma());
        assert_eq!(io.registers[&CTRL] & 4, 0);
        assert_eq!(
            ready.link,
            Some(Link {
                mbps: 1000,
                full: true
            })
        );
        assert_eq!(io.registers[&TCTL], 0x1103_f0fa);
        assert_eq!(io.phy[&(2, 0, 4)], 0x01e1);
        assert_eq!(io.phy[&(2, 0, 9)] & 0x300, 0x200);
        assert_eq!(io.phy[&(1, 772, 20)] & 0x6000, 0);
        assert_eq!(io.phy[&(2, 0, 22)], 0x8c15); // CRS on transmit, downshift
        assert_eq!(io.phy[&(2, 0, 18)], 0x0425);
        assert_eq!(io.phy[&(2, 0, 9)], 0x0a01);
        assert_eq!(io.phy[&(1, 772, 20)], 0x41);
        assert_eq!(io.phy[&(1, 772, 28)], 0xa0fa);
        assert_eq!(io.phy[&(1, 776, 20)], 0xa063);
        assert_eq!(
            io.trace.iter().filter(|op| **op == Op::Delay(100)).count(),
            2
        );
    }

    #[test]
    fn carrier_down_programs_source_defined_latency_without_mdio_or_ring_writes() {
        let mut io = Fake::new();
        io.registers.insert(RCTL, 2 | (1 << 15) | (1 << 26));
        io.registers.insert(TCTL, 0x1104_00fa);
        io.registers.insert(0xf8, 0xcabc_8def);
        let before_rx = io.registers[&RCTL];
        let before_tx = io.registers[&TCTL];
        assert_eq!(refresh_link(&mut io), Ok(false));
        // Golden literal sequence from platform_pm(link=false), preserving
        // fields outside SVT.OFF_HWM and SVCR.OFF_EN/OFF_MASKINT.
        assert_eq!(
            io.trace,
            [
                Op::Config(0),
                Op::Read(STATUS),
                Op::Write(0xf8, 0x4000_0000),
                Op::Read(0xf4),
                Op::Write(0xf4, 0x5a00_0000),
                Op::Read(0xf0),
                Op::Write(0xf0, 0x0055_1081),
            ]
        );
        assert_eq!(io.registers[&RCTL], before_rx);
        assert_eq!(io.registers[&TCTL], before_tx);
    }

    #[test]
    fn stale_mac_link_does_not_admit_restart_or_incomplete_phy_negotiation() {
        for (mac, control, phy_status) in [
            (0x83, 0x1200, 0x24),
            (0x43, 0x1200, 0x24),
            (0x43, 0x1000, 4),
            (0x83, 0x1000, 4),
            (0x83, 0x1000, 0x20),
        ] {
            let mut io = Fake::new();
            io.registers.insert(STATUS, mac);
            io.phy.insert((2, 0, 0), control);
            io.phy.insert((2, 0, 1), phy_status);
            assert_eq!(refresh_link(&mut io), Ok(false));
            assert_eq!(io.registers[&0xf8], 0x4000_0000);
            assert_eq!(io.phy[&(1, 772, 28)], 0xa555);
            assert!(!io.enabled_dma());
            assert!(!io.wrote_reset());
        }
    }

    #[test]
    fn carrier_return_replays_phy_clock_and_latency_without_ring_reconfiguration() {
        let mut io = Fake::new();
        assert_eq!(refresh_link(&mut io), Ok(false));
        io.trace.clear();
        io.registers.insert(STATUS, 0x83);
        io.registers.insert(0xf18, 0); // successor link sees K1-off disabled
        io.phy.insert((2, 0, 0), 0x1000);
        io.phy.insert((2, 0, 1), 0x24);
        io.bmsr_latched = Some(0); // first BMSR read retains prior link loss
        assert_eq!(refresh_link(&mut io), Ok(true));
        assert_eq!(io.phy[&(1, 772, 28)], 0xa0fa);
        assert_eq!(io.phy[&(1, 776, 20)], 0xa063);
        assert_eq!(io.registers[&0x10], 0x140);
        assert_eq!(io.registers[&0xf8], 0xc000_8000);
        assert_eq!(io.registers[&0xf4], 0x5a00_0000);
        assert_eq!(io.registers[&0xf0], 0x0055_1081);
        assert_eq!(
            io.trace
                .iter()
                .filter(|op| matches!(op,
            Op::Write(MDIC, command) if command & 0x0bff_0000 == 0x0841_0000))
                .count(),
            2
        );
        assert!(!io.trace.iter().any(|op| matches!(op,
            Op::Write(reg, _) if *reg == RCTL || *reg == TCTL || *reg == CTRL
                || (0x2800..=0x2818).contains(reg) || (0x3800..=0x3818).contains(reg))));
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    /// A port whose master-enable status clears `after` polls after the
    /// disable is written (never, for `None`).
    struct Port {
        ctrl: u32,
        polls: u32,
        after: Option<u32>,
        writes: std::vec::Vec<(u32, u32)>,
    }

    impl Io for Port {
        fn read32(&mut self, offset: u32) -> u32 {
            match offset {
                CTRL => self.ctrl,
                STATUS => {
                    if self.ctrl & GIO_MASTER_DISABLE == 0 {
                        return GIO_MASTER_ENABLE;
                    }
                    self.polls += 1;
                    match self.after {
                        Some(after) if self.polls > after => 0,
                        _ => GIO_MASTER_ENABLE,
                    }
                }
                _ => 0,
            }
        }
        fn write32(&mut self, offset: u32, value: u32) {
            self.writes.push((offset, value));
            if offset == CTRL {
                self.ctrl = value;
            }
        }
        fn read_config32(&mut self, _offset: u8) -> u32 {
            0
        }
        fn delay_ms(&mut self, _milliseconds: u32) -> bool {
            true
        }
    }

    fn port(after: Option<u32>) -> Port {
        Port {
            ctrl: 0,
            polls: 0,
            after,
            writes: std::vec::Vec::new(),
        }
    }

    /// Codex vtd-contain r4 item 3 and audit #4: the I219 stop confirms a
    /// drain before anything may clear Bus Master Enable. At 6cb1e9d0 the
    /// disable wrote RCTL and TCTL and confirmed nothing (no such function).
    #[test]
    fn the_stop_confirms_the_master_drain_or_reports_none() {
        let mut drained = port(Some(3));
        assert!(stop_engines(&mut drained));
        assert!(drained.writes.contains(&(RCTL, 0)));
        assert!(drained.writes.contains(&(TCTL, 8)));
        let disable = drained
            .writes
            .iter()
            .position(|w| *w == (CTRL, GIO_MASTER_DISABLE))
            .expect("master disable written");
        let engines = drained.writes.iter().position(|w| *w == (TCTL, 8)).unwrap();
        assert!(engines < disable, "engines stop before the drain");
        let mut stuck = port(None);
        assert!(!stop_engines(&mut stuck), "an undrained port reported idle");
    }

    /// Audit #7: a port that reads all ones gets no write at all. At
    /// 6cb1e9d0 `Nic::disable` wrote IMC, RCTL, TCTL and the management
    /// read-modify-writes to it (`answering` does not exist there).
    #[test]
    fn an_unanswering_port_is_not_written() {
        struct Gone(u32);
        impl Io for Gone {
            fn read32(&mut self, _offset: u32) -> u32 {
                u32::MAX
            }
            fn write32(&mut self, _offset: u32, _value: u32) {
                self.0 += 1;
            }
            fn read_config32(&mut self, _offset: u8) -> u32 {
                0
            }
            fn delay_ms(&mut self, _milliseconds: u32) -> bool {
                true
            }
        }
        let mut gone = Gone(0);
        assert!(!answering(&mut gone));
        assert!(!stop_engines(&mut gone));
        assert_eq!(gone.0, 0, "a write reached an unanswering port");
    }
}
