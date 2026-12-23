//! Console HID report protocol. Offsets include constant padding and
//! non-keyboard fields, independently for each ID and direction.
use super::{Error, Event, ascii, completion};
use crate::xhci_ring::{COMPLETION_SHORT_PACKET, COMPLETION_SUCCESS};

pub fn input_length(
    mut event: Event,
    trb: u64,
    slot: u8,
    dci: u8,
    posted: u16,
) -> Result<usize, Error> {
    let mut length = u32::from(posted);
    if let Event::Transfer { code, residual, .. } = &mut event
        && *code == COMPLETION_SHORT_PACKET
    {
        if *residual == 0 {
            return Err(Error::CompletionResidual(0));
        }
        length = length
            .checked_sub(*residual)
            .ok_or(Error::CompletionResidual(*residual))?;
        *code = COMPLETION_SUCCESS;
        *residual = 0;
    }
    completion(event, trb, slot, dci)?;
    Ok(length as usize)
}

#[derive(Default, Clone, Copy)]
struct Global {
    page: u32,
    id: u8,
    size: u16,
    count: u16,
    min: u32,
    max: u32,
}
#[derive(Default, Clone, Copy)]
struct Field {
    id: u8,
    offset: u16,
    count: u16,
    first: u8,
    last: u8,
    array: bool,
}
#[derive(Default, Clone, Copy)]
struct Report {
    id: u8,
    input: u16,
    output: u16,
    held: [u64; 4],
}

#[derive(Default)]
pub struct Layout {
    reports: [Report; 16],
    fields: [Field; 24],
    used: usize,
    numbered: bool,
    leds: Option<(u8, u16)>,
    locks: u8,
    boot: bool,
}

pub struct Decoded {
    pub pressed: bool,
    pub leds: Option<(u8, [u8; 8], usize)>,
    bytes: [u8; 128],
    len: usize,
}
impl Decoded {
    pub fn text(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Layout {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Self::inspect(bytes).0
    }

    /// The Application usage is useful to the operator even when no
    /// keyboard layout was found. Only the layout can authorize input.
    pub fn inspect(bytes: &[u8]) -> (Option<Self>, Option<&'static str>) {
        let mut kind = None;
        let layout = Self::parse_items(bytes, &mut kind);
        (layout, kind)
    }

    fn parse_items(mut bytes: &[u8], kind: &mut Option<&'static str>) -> Option<Self> {
        let mut layout = Self::default();
        let mut g = Global::default();
        let mut stack = [g; 4];
        let (mut sp, mut depth, mut keyboard) = (0usize, 0usize, false);
        let (mut usage, mut lo, mut hi) = (None, None, None);
        let mut ids = 0;
        while let Some((&header, rest)) = bytes.split_first() {
            let n = [0, 1, 2, 4][(header & 3) as usize];
            let mut data = [0; 4];
            data[..n].copy_from_slice(rest.get(..n)?);
            let v = u32::from_le_bytes(data);
            bytes = &rest[n..];
            // HID 1.11 section 6.2.2.8. Short usages take the last
            // global page at the Main item. Extended usages override it.
            let local = ((n == 4).then_some(v >> 16), v & 65535);
            let resolve = |(page, id): (Option<u32>, u32)| (page.unwrap_or(g.page), id);
            match header & 0xfc {
                0x04 => g.page = v,
                0x14 => g.min = v,
                0x24 => g.max = v,
                0x34 | 0x44 | 0x54 | 0x64 | 0x38 | 0x48 | 0x58 | 0x78 | 0x88 | 0x98 => (),
                0x74 => g.size = v.try_into().ok()?,
                0x84 if v > 0 => {
                    g.id = v.try_into().ok()?;
                    layout.numbered = true
                }
                0x94 => g.count = v.try_into().ok()?,
                0xa4 => {
                    *stack.get_mut(sp)? = g;
                    sp += 1
                }
                0xb4 => {
                    sp = sp.checked_sub(1)?;
                    g = stack[sp]
                }
                0x08 => {
                    usage.get_or_insert(local);
                }
                0x18 => lo = Some(local),
                0x28 => hi = Some(local),
                0xa0 if n == 1 => {
                    if depth == 0 {
                        let application = usage.map(resolve).filter(|_| v == 1);
                        keyboard = application == Some((1, 6));
                        if let Some(pair) = application {
                            *kind = Some(match pair {
                                (1, 1 | 2) => "pointer",
                                (1, 6) => "unsupported keyboard report",
                                (0x84 | 0x85, _) => "power device",
                                (0xff00..=0xffff, _) => "vendor HID",
                                _ => "other HID",
                            });
                        }
                    } else if v == 1 {
                        return None;
                    }
                    depth += 1;
                }
                0xc0 if n == 0 => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        keyboard = false;
                    }
                }
                0xb0 if depth > 0 => (),
                kind @ (0x80 | 0x90) if depth > 0 && n != 0 && g.size > 0 && g.count > 0 => {
                    let idx = layout.reports[..ids]
                        .iter()
                        .position(|r| r.id == g.id)
                        .unwrap_or(ids);
                    let r = layout.reports.get_mut(idx)?;
                    r.id = g.id;
                    ids = ids.max(idx + 1);
                    let bits = if kind == 0x80 {
                        &mut r.input
                    } else {
                        &mut r.output
                    };
                    let offset = *bits;
                    *bits = offset.checked_add(g.size.checked_mul(g.count)?)?;
                    if keyboard && v & 5 == 0 {
                        match (kind, lo.map(resolve), hi.map(resolve)) {
                            (0x80, Some((7, a)), Some((7, b)))
                                if a <= b && b <= 255 && g.min == 0 =>
                            {
                                let array = v & 2 == 0;
                                if array && (g.size != 8 || a != 0 || g.max < b)
                                    || !array
                                        && (g.size != 1
                                            || g.max != 1
                                            || u32::from(g.count) > b - a + 1)
                                {
                                    return None;
                                }
                                *layout.fields.get_mut(layout.used)? = Field {
                                    id: g.id,
                                    offset,
                                    count: g.count,
                                    first: a as u8,
                                    last: b as u8,
                                    array,
                                };
                                layout.used += 1;
                            }
                            (0x90, Some((8, 1)), Some((8, 2..)))
                                if g.size == 1 && g.count >= 2 && v & 2 != 0 =>
                            {
                                layout.leds = Some((g.id, offset));
                            }
                            _ => (),
                        }
                    }
                }
                _ => return None,
            }
            if header & 12 == 0 {
                (usage, lo, hi) = (None, None, None);
            }
        }
        if depth != 0
            || sp != 0
            || layout.numbered && layout.reports[..ids].iter().any(|r| r.id == 0)
            || !layout.fields[..layout.used]
                .iter()
                .any(|f| f.first <= 0xa4 && f.last >= 4)
        {
            return None;
        }
        Some(layout)
    }

    /// Only after SET_PROTOCOL(boot) has completed.
    pub fn use_boot(&mut self) {
        *self = Self::default();
        self.boot = true;
        self.numbered = false;
        self.reports[0] = Report {
            id: 0,
            input: 64,
            output: 8,
            ..Report::default()
        };
        self.fields[0] = Field {
            id: 0,
            offset: 0,
            count: 8,
            first: 224,
            last: 231,
            array: false,
        };
        self.fields[1] = Field {
            id: 0,
            offset: 16,
            count: 6,
            first: 0,
            last: 255,
            array: true,
        };
        self.used = 2;
        self.leds = Some((0, 0));
    }

    pub fn length(&self) -> u16 {
        if self.boot {
            return 8;
        }
        self.reports
            .iter()
            .map(|r| r.input.div_ceil(8))
            .max()
            .unwrap_or(0)
            + u16::from(self.numbered)
    }

    fn output(&self) -> Option<(u8, [u8; 8], usize)> {
        let (id, offset) = self.leds?;
        let mut bytes = [0; 8];
        let start = usize::from(id != 0);
        let length =
            start + usize::from(self.reports.iter().find(|r| r.id == id)?.output.div_ceil(8));
        if length > bytes.len() {
            return None;
        }
        bytes[0] = id;
        for i in 0..2 {
            let bit = usize::from(offset) + i;
            bytes[start + bit / 8] |= ((self.locks >> i) & 1) << (bit % 8);
        }
        Some((id, bytes, length))
    }

    /// A single non-modifier usage across all report IDs, with Shift
    /// allowed. Never repeat commands, control chords or lock keys.
    pub fn held_text(&self) -> Option<(u8, u8)> {
        let mut bits = [0u64; 4];
        for r in &self.reports {
            for (dst, src) in bits.iter_mut().zip(r.held) {
                *dst |= src;
            }
        }
        let mods = (bits[3] >> 32) as u8;
        if mods & !0x22 != 0 {
            return None;
        }
        bits[3] &= !(0xffu64 << 32);
        if bits.iter().map(|b| b.count_ones()).sum::<u32>() != 1 {
            return None;
        }
        let (i, word) = bits.iter().enumerate().find(|(_, w)| **w != 0)?;
        let k = (64 * i) as u8 + word.trailing_zeros() as u8;
        let b = ascii(k, mods, self.locks & 2 != 0)?;
        (32..=127).contains(&b).then_some((k, b))
    }

    pub fn decode(&mut self, packet: &[u8]) -> Option<Decoded> {
        self.decode_with_modes(packet, None)
    }

    /// A setup prompt consumes plain text. A terminal can also consume
    /// cursor/function sequences in the modes active at the report edge.
    pub fn decode_with_modes(
        &mut self,
        packet: &[u8],
        modes: Option<(bool, bool)>,
    ) -> Option<Decoded> {
        let (id, payload) = if self.numbered {
            (*packet.first()?, &packet[1..])
        } else {
            (0, packet)
        };
        let r = self.reports.iter_mut().find(|r| r.id == id)?;
        if payload.len() != usize::from(r.input.div_ceil(8)) {
            return None;
        }
        let mut keys = [0u64; 4];
        let mut order = [0u8; 256];
        let mut count = 0;
        let mut matched = false;
        for f in self.fields[..self.used].iter().filter(|f| f.id == id) {
            matched = true;
            for i in 0..usize::from(f.count) {
                let at = usize::from(f.offset) + if f.array { i * 8 } else { i };
                let byte = payload[at / 8];
                let key = if f.array {
                    if at % 8 != 0 || byte > f.last {
                        return None;
                    }
                    byte
                } else {
                    if byte & (1 << (at % 8)) == 0 {
                        continue;
                    }
                    f.first + i as u8
                };
                if key == 0 {
                    continue;
                }
                if key < 4 {
                    return None;
                }
                let word = &mut keys[usize::from(key / 64)];
                let mask = 1u64 << (key % 64);
                if *word & mask == 0 {
                    order[count] = key;
                    count += 1;
                    *word |= mask;
                }
            }
        }
        if !matched {
            return None;
        }
        let previous = core::mem::replace(&mut r.held, keys);
        let mut out = Decoded {
            pressed: false,
            leds: None,
            bytes: [0; 128],
            len: 0,
        };
        let modifiers = self
            .reports
            .iter()
            .fold(0, |bits, r| bits | ((r.held[3] >> 32) as u8));
        for &k in &order[..count] {
            if previous[usize::from(k / 64)] & (1 << (k % 64)) != 0 {
                continue;
            }
            out.pressed = true;
            if k == 57 || k == 83 {
                self.locks ^= if k == 57 { 2 } else { 1 };
                out.leds = self.output();
            } else if let Some(b) = ascii(k, modifiers, self.locks & 2 != 0) {
                *out.bytes.get_mut(out.len)? = b;
                out.len += 1;
            } else if modifiers == 0
                && let Some((cursor, keypad)) = modes
                && let Some(seq) = super::terminal_key(k, cursor, keypad)
            {
                let end = out.len + seq.len();
                out.bytes.get_mut(out.len..end)?.copy_from_slice(seq);
                out.len = end;
            }
        }
        Some(out)
    }
}

#[test]
fn held_text_excludes_control_chords_actions_and_multiple_keys() {
    let mut layout = Layout::default();
    layout.use_boot();
    for (m, k, k2, want) in [
        (0, 4, 0, Some((4, b'a'))),
        (2, 4, 0, Some((4, b'A'))),
        (0, 42, 0, Some((42, 127))),
        (0, 40, 0, None),
        (1, 4, 0, None),
        (0, 4, 5, None),
        (0, 0, 0, None),
    ] {
        assert!(layout.decode(&[m, 0, k, k2, 0, 0, 0, 0]).is_some());
        assert_eq!(layout.held_text(), want);
    }
}

#[test]
fn navigation_is_terminal_only_and_uses_the_mode_at_each_press() {
    let mut layout = Layout::default();
    layout.use_boot();
    let mut key = |usage, modes| {
        let press = layout
            .decode_with_modes(&[0, 0, usage, 0, 0, 0, 0, 0], modes)
            .unwrap();
        let held = layout
            .decode_with_modes(&[0, 0, usage, 0, 0, 0, 0, 0], modes)
            .unwrap();
        assert!(held.text().is_empty());
        layout.decode(&[0; 8]).unwrap();
        press
    };
    assert!(key(0x52, None).text().is_empty());
    assert_eq!(key(0x52, Some((false, false))).text(), b"\x1b[A");
    assert_eq!(key(0x52, Some((true, false))).text(), b"\x1bOA");
    assert_eq!(key(0x50, Some((false, false))).text(), b"\x1b[D");
    assert_eq!(key(0x59, Some((false, true))).text(), b"\x1bOq");
}
