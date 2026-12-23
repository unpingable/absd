//! Device report decoding for the local foreground pointer.
use super::PointerEvent;
use crate::ps2::{ENABLE_ATTEMPTS, SELF_TEST_POLLS, SERVICE_BYTES};

#[derive(Default)]
pub struct UsbReports {
    tablet_position: Option<(u64, i64, i64)>,
}

impl UsbReports {
    pub const fn new() -> Self {
        Self {
            tablet_position: None,
        }
    }

    pub fn mouse(&self, bytes: &[u8]) -> Option<PointerEvent> {
        let [buttons, dx, dy, tail @ ..] = bytes else {
            return None;
        };
        if tail.len() > 1 {
            return None;
        }
        Some(mouse_report([
            *buttons,
            *dx,
            *dy,
            tail.first().copied().unwrap_or(0),
        ]))
    }

    /// The QEMU tablet uses unsigned 15-bit coordinates and an 8-bit wheel.
    /// Convert absolute positions before differencing so tiny movements
    /// accumulate at the physical pixel boundary instead of rounding per report.
    pub fn tablet(
        &mut self,
        generation: u64,
        (width, height): (u32, u32),
        bytes: &[u8],
    ) -> Option<PointerEvent> {
        let &[buttons, xl, xh, yl, yh, wheel] = bytes else {
            return None;
        };
        let x = i16::from_le_bytes([xl, xh]);
        let y = i16::from_le_bytes([yl, yh]);
        if x < 0 || y < 0 {
            return None;
        }
        let x = i64::from(x) * i64::from(width) / 32768;
        let y = i64::from(y) * i64::from(height) / 32768;
        let wire_delta = |delta: i64| delta.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
        let (dx, dy) = match self.tablet_position.replace((generation, x, y)) {
            Some((prior, px, py)) if prior == generation => {
                (wire_delta(x - px), wire_delta(y - py))
            }
            _ => (0, 0),
        };
        Some(PointerEvent {
            dx,
            dy,
            wheel: i16::from(wheel as i8),
            buttons: buttons & 7,
        })
    }
}

pub struct AuxPackets {
    wheel: bool,
    at: usize,
    bytes: [u8; 4],
    discard: bool,
    last_byte: u64,
    framing: Framing,
    failed_at: [Option<u64>; ENABLE_ATTEMPTS as usize - 1],
    recovered_at: [Option<u64>; ENABLE_ATTEMPTS as usize - 1],
}

enum Framing {
    Aligned,
    Hunting { rejected: usize },
    Confirming { predecessor: bool },
    Fenced,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuxStep {
    Pending,
    Lost,
    Retry,
    Fenced,
    Packet(PointerEvent),
    Unconfirmed(PointerEvent),
    Resynced(Option<PointerEvent>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuxIdle {
    Pending,
    Lost,
    Reset,
    Fenced,
}

impl AuxPackets {
    /// The BSP timer runs at approximately 1 kHz. Allow one controller
    /// self-test interval for a cluster of failed recovery attempts.
    const RESYNC_WINDOW_TICKS: u64 = SELF_TEST_POLLS as u64;
    // A normal four-byte transmission takes about 4.4 ms at 10 kHz.
    // Wait for quiet before distinguishing BAT from an overflow header.
    const PARTIAL_IDLE_TICKS: u64 = 20;
    const BAT_OK: u8 = 0xaa;

    pub const fn new(wheel: bool) -> Self {
        Self {
            wheel,
            at: 0,
            bytes: [0; 4],
            discard: false,
            last_byte: 0,
            framing: Framing::Aligned,
            failed_at: [None; ENABLE_ATTEMPTS as usize - 1],
            recovered_at: [None; ENABLE_ATTEMPTS as usize - 1],
        }
    }

    pub fn discard_partial(&mut self) {
        self.discard = self.at != 0;
    }

    /// A streaming-enable transaction may have consumed a candidate's tail.
    pub fn restart_hunt(&mut self) {
        self.at = 0;
        self.discard = false;
        self.framing = Framing::Hunting { rejected: 0 };
    }

    /// F4's acknowledged enable establishes the initial packet boundary.
    /// Keep the recovery budget across the new device format.
    pub fn reset_format(&mut self, wheel: bool) {
        self.wheel = wheel;
        self.at = 0;
        self.discard = false;
        self.failed_at.fill(None);
        self.framing = Framing::Confirming { predecessor: false };
    }

    pub fn at_boundary(&self) -> bool {
        self.at == 0
    }

    /// Poll after draining the hardware and software input buffers.
    pub fn idle(&mut self, tick: u64) -> AuxIdle {
        if self.at == 0 || tick.wrapping_sub(self.last_byte) < Self::PARTIAL_IDLE_TICKS {
            return AuxIdle::Pending;
        }
        let bat = self.at == 2 && self.bytes[..2] == [Self::BAT_OK, 0];
        self.at = 0;
        self.discard = false;
        if bat {
            return if Self::limit_reached(&mut self.recovered_at, tick) {
                self.framing = Framing::Fenced;
                AuxIdle::Fenced
            } else {
                self.restart_hunt();
                AuxIdle::Reset
            };
        }
        if matches!(self.framing, Framing::Hunting { .. }) {
            return AuxIdle::Pending;
        }
        self.restart_hunt();
        AuxIdle::Lost
    }

    /// A missing byte denotes a known gap in the stream. At a known packet
    /// boundary an overflow is valid motion. During a hunt require a header
    /// without overflow, which also excludes command replies such as FA/FE.
    pub fn feed(&mut self, byte: Option<u8>, tick: u64) -> AuxStep {
        if matches!(self.framing, Framing::Fenced) {
            return AuxStep::Pending;
        }
        let Some(byte) = byte else {
            self.at = 0;
            self.discard = false;
            return match self.framing {
                Framing::Aligned | Framing::Confirming { .. } => {
                    self.framing = Framing::Hunting { rejected: 0 };
                    AuxStep::Lost
                }
                _ => self.failed_attempt(tick),
            };
        };
        let strict = !matches!(self.framing, Framing::Aligned);
        if self.at == 0 {
            let mask = if strict { 0xc8 } else { 8 };
            if byte & mask != 8 && byte != Self::BAT_OK {
                return self.reject_headers(1, tick);
            }
        } else if strict && self.bytes[0] == Self::BAT_OK && (self.at == 2 || byte != 0) {
            // While searching or confirming, a disproved BAT prefix and
            // its continuation cannot certify an overflow packet.
            let rejected = self.at + 1;
            self.at = 0;
            self.discard = false;
            return self.reject_headers(rejected, tick);
        }
        self.bytes[self.at] = byte;
        self.at += 1;
        self.last_byte = tick;
        if self.at != if self.wheel { 4 } else { 3 } {
            return AuxStep::Pending;
        }
        self.at = 0;
        let discard = core::mem::take(&mut self.discard);
        match self.framing {
            Framing::Hunting { .. } => {
                if Self::limit_reached(&mut self.recovered_at, tick) {
                    self.framing = Framing::Fenced;
                    return AuxStep::Fenced;
                }
                self.framing = Framing::Confirming { predecessor: false };
                self.failed_at.fill(None);
                AuxStep::Resynced((!discard).then(|| self.event(false)))
            }
            _ if discard => AuxStep::Pending,
            Framing::Confirming { predecessor: false } => {
                self.framing = Framing::Confirming { predecessor: true };
                AuxStep::Unconfirmed(self.event(false))
            }
            _ => {
                self.framing = Framing::Aligned;
                AuxStep::Packet(self.event(true))
            }
        }
    }

    fn reject_headers(&mut self, count: usize, tick: u64) -> AuxStep {
        let Framing::Hunting { rejected } = &mut self.framing else {
            self.framing = Framing::Hunting { rejected: count };
            return AuxStep::Lost;
        };
        *rejected += count;
        if *rejected >= SERVICE_BYTES {
            self.failed_attempt(tick)
        } else {
            AuxStep::Pending
        }
    }

    fn limit_reached(history: &mut [Option<u64>; ENABLE_ATTEMPTS as usize - 1], tick: u64) -> bool {
        if history[0].is_some_and(|first| tick.wrapping_sub(first) <= Self::RESYNC_WINDOW_TICKS) {
            return true;
        }
        history.rotate_left(1);
        *history.last_mut().unwrap() = Some(tick);
        false
    }

    fn failed_attempt(&mut self, tick: u64) -> AuxStep {
        if Self::limit_reached(&mut self.failed_at, tick) {
            self.framing = Framing::Fenced;
            AuxStep::Fenced
        } else {
            self.framing = Framing::Hunting { rejected: 0 };
            AuxStep::Retry
        }
    }

    fn event(&self, buttons_confirmed: bool) -> PointerEvent {
        let [flags, x, y, z] = self.bytes;
        // Preserve button transitions even when the device reports axis overflow.
        let axis = |byte: u8, sign: u8, overflow: u8| {
            if flags & overflow != 0 {
                if flags & sign != 0 { -256 } else { 255 }
            } else {
                i16::from(byte) - if flags & sign != 0 { 256 } else { 0 }
            }
        };
        PointerEvent {
            dx: axis(x, 0x10, 0x40),
            dy: -axis(y, 0x20, 0x80),
            wheel: if self.wheel { -i16::from(z as i8) } else { 0 },
            buttons: if buttons_confirmed { flags & 7 } else { 0 },
        }
    }
}

/// Translate the boot mouse's signed counts and optional wheel byte using the
/// display pointer wire convention. The caller zero-fills an absent wheel.
pub fn mouse_report([buttons, dx, dy, wheel]: [u8; 4]) -> PointerEvent {
    PointerEvent {
        dx: i16::from(dx as i8),
        dy: i16::from(dy as i8),
        wheel: i16::from(wheel as i8),
        buttons: buttons & 7,
    }
}
