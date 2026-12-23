//! Bounded selection of a full-speed UAC1 playback alternate for foreground PCM.
//! These rules only interpret descriptors and encode control requests.

use crate::usb_keyboard::setup;

/// Must fit in the xHCI driver's single EP0 data page.
pub const CONFIG_BYTES: usize = 4096;
/// 48 signed 16-bit stereo frames per millisecond at 48 kHz.
pub const PACKET_BYTES: u16 = 192;
const RATE: u32 = 48_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Configuration,
    Descriptor,
    Interface,
    Endpoint,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Playback {
    pub configuration: u8,
    pub interface: u8,
    pub alternate: u8,
    pub endpoint: u8,
    pub max_packet: u16,
    sampling_frequency_control: bool,
}

impl Playback {
    pub fn set_configuration(self) -> u64 {
        setup(0, 9, u16::from(self.configuration), 0, 0)
    }

    pub fn set_interface(self, active: bool) -> u64 {
        let alternate = if active { self.alternate } else { 0 };
        setup(1, 11, u16::from(alternate), u16::from(self.interface), 0)
    }

    /// Endpoint-recipient SET_CUR and its 24-bit little-endian frequency.
    /// A fixed-rate endpoint without this control may stall that request.
    pub fn set_sampling_frequency(self) -> Option<(u64, [u8; 3])> {
        let [low, middle, high, _] = RATE.to_le_bytes();
        self.sampling_frequency_control.then_some({
            (
                setup(0x22, 1, 0x0100, u16::from(self.endpoint), 3),
                [low, middle, high],
            )
        })
    }
}

fn descriptor<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let length = usize::from(*bytes.first().ok_or(Error::Descriptor)?);
    let (current, next) = bytes.split_at_checked(length).ok_or(Error::Descriptor)?;
    if length < 2 {
        return Err(Error::Descriptor);
    }
    *bytes = next;
    Ok(current)
}

/// Visit each standard interface with exactly its own subordinate bytes.
/// Check all standard endpoint counts and addresses, including after a match.
fn interfaces(
    mut rest: &[u8],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    while !rest.is_empty() {
        let interface = descriptor(&mut rest)?;
        match interface[1] {
            2 => return Err(Error::Configuration),
            5 => return Err(Error::Interface),
            4 if interface.len() != 9 => return Err(Error::Descriptor),
            4 => {}
            _ => continue,
        }
        let group = rest;
        let mut endpoints = 0u32;
        while !rest.is_empty() && rest.get(1) != Some(&4) {
            let item = descriptor(&mut rest)?;
            match item[1] {
                2 => return Err(Error::Configuration),
                5 => {
                    let address = *item.get(2).ok_or(Error::Endpoint)?;
                    if item.len() < 7 || address & 0x70 != 0 || address & 15 == 0 {
                        return Err(Error::Endpoint);
                    }
                    let bit = 1 << ((address & 15) + ((address >> 7) * 16));
                    if endpoints & bit != 0 {
                        return Err(Error::Endpoint);
                    }
                    endpoints |= bit;
                }
                _ => {}
            }
        }
        if endpoints.count_ones() != u32::from(interface[4]) {
            return Err(Error::Interface);
        }
        visit(interface, &group[..group.len() - rest.len()])?;
    }
    Ok(())
}

const DEFAULT: u8 = 1;
const IDLE_AUDIO: u8 = 2;
const UAC1_COLLECTION: u8 = 4;

fn collect_uac1_members(
    mut group: &[u8],
    interface_count: u8,
    flags: &mut [u8; 256],
) -> Result<(), Error> {
    while !group.is_empty() {
        let item = descriptor(&mut group)?;
        if item.get(1..3) != Some(&[0x24, 1]) {
            continue;
        }
        let version = item.get(3..5).ok_or(Error::Descriptor)?;
        if version != [0, 1] {
            return Ok(());
        }
        let members = item.get(8..).ok_or(Error::Descriptor)?;
        let length = usize::from(u16::from_le_bytes([item[5], item[6]]));
        if usize::from(item[7]) != members.len()
            || length < item.len()
            || length - item.len() > group.len()
        {
            return Err(Error::Descriptor);
        }
        for &member in members {
            if member >= interface_count || flags[usize::from(member)] & UAC1_COLLECTION != 0 {
                return Err(Error::Interface);
            }
            flags[usize::from(member)] |= UAC1_COLLECTION;
        }
        break;
    }
    Ok(())
}

fn rate(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0])
}

/// Some(true) means exactly 48 kHz, Some(false) means selectable 48 kHz.
fn format(item: &[u8]) -> Option<bool> {
    if item.get(3..7)? != [1, 2, 2, 16] {
        return None;
    }
    match *item.get(7)? {
        0 if item.len() == 14 => {
            let minimum = rate(&item[8..11]);
            let maximum = rate(&item[11..14]);
            (minimum != 0 && (minimum..=maximum).contains(&RATE)).then_some(minimum == maximum)
        }
        count if count != 0 && item.len() == 8 + 3 * usize::from(count) => item[8..]
            .as_chunks::<3>()
            .0
            .iter()
            .any(|entry| rate(entry) == RATE)
            .then_some(count == 1),
        _ => None,
    }
}

fn endpoint(item: &[u8]) -> Option<(u8, u16)> {
    // Exactly one OUT data endpoint, adaptive or synchronous, with no
    // feedback address. At full speed bInterval=1 is one millisecond.
    if item.len() != 9
        || !(1..=15).contains(&item[2])
        || !matches!(item[3], 0x09 | 0x0d)
        || item[6..] != [1, 0, 0]
    {
        return None;
    }
    let max_packet = u16::from_le_bytes([item[4], item[5]]);
    (PACKET_BYTES..=1023)
        .contains(&max_packet)
        .then_some((item[2], max_packet))
}

fn playback(
    interface: &[u8],
    mut group: &[u8],
    configuration: u8,
) -> Result<Option<Playback>, Error> {
    let (mut pcm, mut sample_format, mut out, mut frequency_control) = (None, None, None, None);
    while !group.is_empty() {
        let item = descriptor(&mut group)?;
        match (item[1], item.get(2).copied()) {
            (0x24, Some(1)) if pcm.is_none() && out.is_none() => {
                pcm = Some(item.len() == 7 && item[3] != 0 && item[5..] == [1, 0]);
            }
            (0x24, Some(2)) if sample_format.is_none() && out.is_none() => {
                sample_format = Some(format(item));
            }
            (5, _) => out = endpoint(item),
            (0x25, Some(1)) if frequency_control.is_none() && out.is_some() && item.len() == 7 => {
                frequency_control = Some(item[3] & 1 != 0);
            }
            (0x24 | 0x25, _) => return Ok(None),
            _ => {}
        }
    }
    let (Some(true), Some(Some(fixed)), Some((endpoint, max_packet)), Some(control)) =
        (pcm, sample_format, out, frequency_control)
    else {
        return Ok(None);
    };
    if !fixed && !control {
        return Ok(None);
    }
    Ok(Some(Playback {
        configuration,
        interface: interface[2],
        alternate: interface[3],
        endpoint,
        max_packet,
        sampling_frequency_control: control,
    }))
}

/// Select the first supported playback alternate in descriptor order. Requires
/// the complete configuration and an actual full-speed port enumeration.
/// Unsupported formats or clock profiles return None.
pub fn select_full_speed(bytes: &[u8]) -> Result<Option<Playback>, Error> {
    if !(9..=CONFIG_BYTES).contains(&bytes.len())
        || bytes[..2] != [9, 2]
        || usize::from(u16::from_le_bytes([bytes[2], bytes[3]])) != bytes.len()
        || bytes[4] == 0
        || bytes[5] == 0
        || bytes[7] & 0x80 == 0
    {
        return Err(Error::Configuration);
    }
    let mut flags = [0; 256];
    let mut last_alternate = [0; 256];
    interfaces(&bytes[9..], |interface, group| {
        let number = usize::from(interface[2]);
        let alternate = interface[3];
        if number >= usize::from(bytes[4]) {
            return Err(Error::Interface);
        }
        let seen = flags[number] & DEFAULT != 0;
        if alternate == 0 {
            if seen {
                return Err(Error::Interface);
            }
            flags[number] |= DEFAULT;
            if interface[4..8] == [0, 1, 2, 0] {
                flags[number] |= IDLE_AUDIO;
            }
            if interface[5..8] == [1, 1, 0] {
                collect_uac1_members(group, bytes[4], &mut flags)?;
            }
        } else if !seen || alternate <= last_alternate[number] {
            // The supported subset describes each interface's alternate zero
            // first, then its alternate settings in increasing order.
            return Err(Error::Interface);
        }
        last_alternate[number] = alternate;
        Ok(())
    })?;
    if flags[..usize::from(bytes[4])]
        .iter()
        .any(|state| state & DEFAULT == 0)
    {
        return Err(Error::Interface);
    }
    let mut selected = None;
    interfaces(&bytes[9..], |interface, group| {
        let state = flags[usize::from(interface[2])];
        if selected.is_none()
            && state & (IDLE_AUDIO | UAC1_COLLECTION) == IDLE_AUDIO | UAC1_COLLECTION
            && interface[3] != 0
            && interface[4..8] == [1, 1, 2, 0]
        {
            selected = playback(interface, group, bytes[5])?;
        }
        Ok(())
    })?;
    Ok(selected)
}

/// Holds one validated foreground block and up to 47 frames from its
/// predecessor. The publisher must accept the whole packet prefix or none.
pub struct Packetizer {
    staged: [u8; Self::MAX_BLOCK + PACKET_BYTES as usize - Self::FRAME],
    tail: usize,
}

impl Packetizer {
    const MAX_BLOCK: usize = 1920;
    const FRAME: usize = 4;

    pub const fn new() -> Self {
        Self {
            staged: [0; Self::MAX_BLOCK + PACKET_BYTES as usize - Self::FRAME],
            tail: 0,
        }
    }

    pub fn submit(
        &mut self,
        bytes: &[u8],
        publish: impl FnOnce(&[u8]) -> Result<(), crate::pcm_output::Error>,
    ) -> Result<(), crate::pcm_output::Error> {
        if !(Self::FRAME..=Self::MAX_BLOCK).contains(&bytes.len())
            || !bytes.len().is_multiple_of(Self::FRAME)
        {
            return Err(crate::pcm_output::Error::Invalid);
        }
        let end = self.tail + bytes.len();
        let prefix = end / PACKET_BYTES as usize * PACKET_BYTES as usize;
        self.staged[self.tail..end].copy_from_slice(bytes);
        if prefix != 0 {
            publish(&self.staged[..prefix])?;
            self.staged.copy_within(prefix..end, 0);
        }
        self.tail = end - prefix;
        Ok(())
    }

    /// Discard any incomplete packet and return its frame count.
    pub fn discard(&mut self) -> usize {
        core::mem::take(&mut self.tail) / Self::FRAME
    }
}

impl Default for Packetizer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod revoke_test;
