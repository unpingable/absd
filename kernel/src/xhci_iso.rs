//! Transfer rules for one full-speed, 48 kHz stereo signed-16 OUT endpoint.

use crate::xhci_ring::{self as trb, Event, Producer, Slot, TRB_BYTES};

pub const PACKET_BYTES: usize = 192;
pub const DEPTH: usize = 64;
pub const PAYLOAD_PAGES: usize = 4;
const PACKETS_PER_PAGE: usize = DEPTH / PAYLOAD_PAGES;
pub const IOC_EVERY: usize = 8;

const MFINDEX_MASK: u16 = 0x3fff;
const FRAME_MASK: u16 = MFINDEX_MASK >> 3;
const SUCCESS: u8 = trb::COMPLETION_SUCCESS;
const RING_UNDERRUN: u8 = 14;
const MISSED_SERVICE: u8 = 23;

pub fn payload(index: usize) -> (usize, usize) {
    assert!(index < DEPTH);
    (
        index / PACKETS_PER_PAGE,
        (index % PACKETS_PER_PAGE) * PACKET_BYTES,
    )
}

#[derive(Clone, Copy, Debug)]
pub struct Endpoint {
    address: u8,
    max_packet: u16,
}

impl Endpoint {
    /// The caller has selected a full-speed OUT endpoint with bInterval=1
    /// and one transaction per frame.
    pub fn new(address: u8, max_packet: u16) -> Option<Self> {
        ((1..=15).contains(&address) && (PACKET_BYTES as u16..=1023).contains(&max_packet))
            .then_some(Self {
                address,
                max_packet,
            })
    }

    pub fn dci(self) -> u8 {
        self.address * 2
    }

    pub fn context(self, ring: u64) -> [u32; 5] {
        let max_packet = u32::from(self.max_packet) << 16;
        // ESIT=8 microframes, CErr=0, Isoch OUT, DCS=1. No streams,
        // multiple transactions, or bursts.
        [
            3 << 16,
            max_packet | (1 << 3),
            ring as u32 | 1,
            (ring >> 32) as u32,
            max_packet | PACKET_BYTES as u32,
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Start {
    Asap,
    Frame(u16),
}

pub fn trb(buffer: u64, start: Start, ioc: bool, cycle: bool) -> [u32; 4] {
    let timing = match start {
        Start::Asap => 1 << 31,
        Start::Frame(id) => u32::from(id & FRAME_MASK) << 20,
    };
    [
        buffer as u32,
        (buffer >> 32) as u32,
        PACKET_BYTES as u32,
        trb::control(5) | timing | (u32::from(ioc) * trb::TRB_IOC) | u32::from(cycle),
    ]
}

fn threshold(field: u8) -> u16 {
    u16::from(field & 7) * if field & 8 == 0 { 1 } else { 8 }
}

#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    contiguous: bool,
    threshold: u16,
    next_frame: Option<u16>,
}

impl Schedule {
    pub fn new(contiguous: bool, ist: u8) -> Self {
        Self {
            contiguous,
            threshold: threshold(ist),
            next_frame: None,
        }
    }

    pub fn restart(&mut self) {
        self.next_frame = None;
    }

    pub fn in_window(self, frame: u16, mfindex: u16) -> bool {
        let lead = (frame << 3).wrapping_sub(mfindex) & MFINDEX_MASK;
        // This transport queues at most 64 frames. Reserve 16 frames for
        // launch lead and reject a past frame misread as the next wrap.
        lead > self.threshold && lead <= (DEPTH as u16 + 16) * 8
    }

    pub fn next(&mut self, mfindex: u16) -> Option<Start> {
        // xHCI 1.0 controllers without CFC use SIA after the initial TD.
        if !self.contiguous {
            return Some(Start::Asap);
        }
        if let Some(frame) = self.next_frame {
            if !self.in_window(frame, mfindex) && !cfg!(absd_mutant_xhci_iso_ignore_ist) {
                return None;
            }
            self.next_frame = Some((frame + 1) & FRAME_MASK);
            return Some(Start::Frame(frame));
        }
        self.next_frame =
            Some(((mfindex & MFINDEX_MASK) + self.threshold + 8).div_ceil(8) & FRAME_MASK);
        Some(Start::Asap)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Identity,
    Endpoint,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Delivered(usize),
    Missed(usize),
    Underrun,
    Stopped,
    /// A Missed Service Error that names no TD. The next completion may
    /// cover TDs the controller skipped, including IOC TDs.
    Skipped,
}

#[derive(Clone, Copy, Debug)]
pub struct Queue {
    producer: Producer,
    head: usize,
    pending: usize,
    ioc: u64,
    restart: bool,
    skip: bool,
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    pub const fn new() -> Self {
        Self {
            producer: Producer::new(DEPTH + 1),
            head: 0,
            pending: 0,
            ioc: 0,
            restart: false,
            skip: false,
        }
    }

    pub fn pending(self) -> usize {
        self.pending
    }

    pub fn room(self) -> usize {
        if self.restart && self.pending != 0 {
            0
        } else {
            DEPTH - self.pending
        }
    }

    pub fn wait_for_restart(&mut self) {
        self.restart = true;
    }

    pub fn take_restart(&mut self) -> bool {
        self.pending == 0 && core::mem::take(&mut self.restart)
    }

    pub fn push(&mut self, ioc: bool) -> Option<Slot> {
        if self.room() == 0 {
            return None;
        }
        let position = self.producer.claim();
        self.pending += 1;
        self.ioc |= u64::from(ioc) << position.index;
        Some(position)
    }

    pub fn complete(
        &mut self,
        event: Event,
        ring: u64,
        slot: u8,
        dci: u8,
        retiring: bool,
    ) -> Result<Completion, Error> {
        let Event::Transfer {
            trb,
            code,
            residual,
            slot: actual_slot,
            endpoint,
            event_data: false,
        } = event
        else {
            return Err(Error::Identity);
        };
        if slot != actual_slot || dci != endpoint {
            return Err(Error::Identity);
        }
        let index = trb
            .checked_sub(ring)
            .filter(|offset| offset.is_multiple_of(TRB_BYTES))
            .map(|offset| offset / TRB_BYTES);
        if code == RING_UNDERRUN
            && residual == 0
            && (trb == 0 || index.is_some_and(|i| i <= DEPTH as u64))
        {
            if retiring {
                return Ok(Completion::Stopped);
            }
            self.wait_for_restart();
            if cfg!(absd_mutant_xhci_iso_underrun_reclaims) {
                *self = Self::new();
            }
            return Ok(Completion::Underrun);
        }
        if code == MISSED_SERVICE && trb == 0 {
            // xHCI permits a Missed Service Error with a zero TRB Pointer
            // when the missed interval matches no TD. Release nothing. The
            // next matching completion confirms the TDs the controller
            // skipped before it.
            if retiring {
                return Ok(Completion::Stopped);
            }
            self.skip = true;
            return Ok(Completion::Skipped);
        }
        let window = index
            .filter(|&i| i < DEPTH as u64)
            .map(|i| (i as usize, (i as usize + DEPTH - self.head) % DEPTH))
            .filter(|&(_, distance)| distance < self.pending);
        let Some((index, distance)) = window else {
            // After a Stop Endpoint the controller may report Stopped for
            // its dequeue pointer while no TD is pending, at the Link TRB,
            // or with no pointer (xHCI 1.2 4.6.9). That confirms the stop.
            // Release nothing: the command receipts govern payload reuse.
            if retiring
                && matches!(code, 26..=28)
                && (trb == 0 || index.is_some_and(|i| i <= DEPTH as u64))
            {
                return Ok(Completion::Stopped);
            }
            return Err(Error::Identity);
        };
        if retiring && matches!(code, 26..=28) {
            // A stopped indication names only the interrupted TD. Retain
            // all payload until the stop/disable command receipts.
            if cfg!(absd_mutant_xhci_iso_reclaim_on_stop) {
                self.pending = 0;
            }
            return Ok(Completion::Stopped);
        }
        match code {
            SUCCESS if residual == 0 && self.ioc & (1 << index) != 0 => {}
            MISSED_SERVICE if residual <= PACKET_BYTES as u32 => {}
            _ => return Err(Error::Endpoint),
        }
        let earlier = self.ioc.rotate_right(self.head as u32).trailing_zeros() as usize;
        let skipped = core::mem::take(&mut self.skip);
        if distance > earlier && !skipped && !cfg!(absd_mutant_xhci_iso_skip_completion) {
            return Err(Error::Identity);
        }
        let count = distance + 1;
        for i in 0..count {
            self.ioc &= !(1 << ((self.head + i) % DEPTH));
        }
        self.head = (index + 1) % DEPTH;
        self.pending -= count;
        if code == MISSED_SERVICE {
            self.wait_for_restart();
            Ok(Completion::Missed(count))
        } else {
            Ok(Completion::Delivered(count))
        }
    }
}

#[cfg(test)]
mod tests;
