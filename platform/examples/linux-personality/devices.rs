use std::collections::VecDeque;

pub const EVENT_BYTES: usize = 24;
const MAX_INPUT: usize = 256;
#[cfg(any(test, feature = "session-pointer"))]
const MAX_POINTER_BYTES: usize = 2048;

pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Option<Self> {
        if width == 0 || height == 0 || width.checked_mul(height)?.checked_mul(4)? > 4 * 1024 * 1024
        {
            return None;
        }
        Some(Self { width, height })
    }

    pub fn bytes(&self) -> usize {
        (self.width * self.height * 4) as usize
    }

    pub fn variable_info(&self) -> [u8; 160] {
        let mut info = [0; 160];
        for (offset, value) in [
            (0, self.width),
            (4, self.height),
            (8, self.width),
            (12, self.height),
            (24, 32),
            (32, 16),
            (36, 8),
            (44, 8),
            (48, 8),
            (60, 8),
            (88, u32::MAX),
            (92, u32::MAX),
        ] {
            put(&mut info, offset, value);
        }
        info
    }

    pub fn fixed_info(&self) -> [u8; 80] {
        let mut info = [0; 80];
        info[..12].copy_from_slice(b"ABSD Session");
        put(&mut info, 24, self.bytes() as u32);
        put(&mut info, 36, 2); // FB_VISUAL_TRUECOLOR
        put(&mut info, 48, self.width * 4);
        info
    }
}

fn put(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub struct Console {
    graphics: bool,
    pub keyboard_mode: u32,
    pub terminal: [u8; 36],
    pub vt_mode: [u8; 8],
    events: VecDeque<[u8; EVENT_BYTES]>,
    tty: VecDeque<u8>,
}

impl Default for Console {
    fn default() -> Self {
        Self {
            graphics: false,
            keyboard_mode: 1, // K_XLATE
            terminal: [0; 36],
            vt_mode: [0; 8],
            events: VecDeque::new(),
            tty: VecDeque::new(),
        }
    }
}

impl Console {
    pub fn graphics(&self) -> bool {
        self.graphics
    }

    pub fn set_display_mode(&mut self, mode: u64) -> Result<(), i64> {
        match mode {
            0 | 1 => {
                self.graphics = mode == 1;
                if !self.graphics {
                    self.events.clear();
                    self.tty.clear();
                }
                Ok(())
            }
            _ => Err(-22),
        }
    }

    pub fn key(&mut self, usage: u16, pressed: bool, millis: u64) {
        let Some(code) = key_code(usage) else { return };
        if self.events.len() <= MAX_INPUT - 2 {
            self.events
                .push_back(event(millis, 1, code, u32::from(pressed)));
            self.events.push_back(event(millis, 0, 0, 0));
        }
        if self.tty.len() > MAX_INPUT - 2 {
            return;
        }
        let up = if pressed { 0 } else { 0x80 };
        match self.keyboard_mode {
            0 => {
                let raw = match code {
                    96 => Some(0x1c),
                    97 => Some(0x1d),
                    98 => Some(0x35),
                    100 => Some(0x38),
                    102 => Some(0x47),
                    103 => Some(0x48),
                    104 => Some(0x49),
                    105 => Some(0x4b),
                    106 => Some(0x4d),
                    107 => Some(0x4f),
                    108 => Some(0x50),
                    109 => Some(0x51),
                    110 => Some(0x52),
                    111 => Some(0x53),
                    _ => None,
                };
                if let Some(raw) = raw {
                    self.tty.extend([0xe0, raw | up]);
                } else if code <= 88 {
                    self.tty.push_back(code as u8 | up);
                }
            }
            2 => self.tty.push_back(code as u8 | up),
            1 if pressed => {
                const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
                let text = match usage {
                    4..=29 => Some(LETTERS[usize::from(usage - 4)]),
                    30..=39 => Some(b"1234567890"[usize::from(usage - 30)]),
                    40 => Some(b'\n'),
                    42 => Some(8),
                    43 => Some(b'\t'),
                    44 => Some(b' '),
                    _ => None,
                };
                self.tty.extend(text);
            }
            _ => {}
        }
    }

    pub fn events(&mut self) -> &mut VecDeque<[u8; EVENT_BYTES]> {
        &mut self.events
    }

    pub fn tty(&mut self) -> &mut VecDeque<u8> {
        &mut self.tty
    }
}

fn event(millis: u64, kind: u16, code: u16, value: u32) -> [u8; EVENT_BYTES] {
    let mut event = [0; EVENT_BYTES];
    event[..8].copy_from_slice(&(millis / 1000).to_le_bytes());
    event[8..16].copy_from_slice(&((millis % 1000) * 1000).to_le_bytes());
    event[16..18].copy_from_slice(&kind.to_le_bytes());
    event[18..20].copy_from_slice(&code.to_le_bytes());
    event[20..].copy_from_slice(&value.to_le_bytes());
    event
}

fn key_code(usage: u16) -> Option<u16> {
    const ORDINARY: &[u8] = &[
        30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17,
        45, 21, 44, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 28, 1, 14, 15, 57, 12, 13, 26, 27, 43, 86, 39,
        40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 87, 88, 99, 70, 119, 110,
        102, 104, 111, 107, 109, 106, 105, 108, 103, 69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76,
        77, 71, 72, 73, 82, 83,
    ];
    match usage {
        4..=99 => ORDINARY.get(usize::from(usage - 4)).copied().map(u16::from),
        224..=231 => Some([29, 42, 56, 125, 97, 54, 100, 126][usize::from(usage - 224)]),
        _ => None,
    }
}

pub fn key_bits(output: &mut [u8]) {
    for code in (4..=231).filter_map(key_code).map(usize::from) {
        if let Some(byte) = output.get_mut(code / 8) {
            *byte |= 1 << (code % 8);
        }
    }
}

#[derive(Default)]
pub struct Mouse {
    bytes: VecDeque<u8>,
}

impl Mouse {
    #[cfg(any(test, feature = "session-pointer"))]
    pub fn ready_for_sample(&self) -> bool {
        // One sample contains two signed i16 movements. Each packet can
        // represent at least 127 counts of movement on either axis.
        self.bytes.len() + 3 * 259 <= MAX_POINTER_BYTES
    }

    #[cfg(any(test, feature = "session-pointer"))]
    pub fn enqueue(&mut self, dx: i16, dy: i16, buttons: u8) -> bool {
        if !self.ready_for_sample() {
            return false;
        }
        let (mut x, mut y) = (i32::from(dx), -i32::from(dy));
        loop {
            let (px, py) = (x.clamp(-127, 127), y.clamp(-127, 127));
            let sign = (u8::from(px < 0) << 4) | (u8::from(py < 0) << 5);
            self.bytes
                .extend([0x08 | (buttons & 7) | sign, px as i8 as u8, py as i8 as u8]);
            x -= px;
            y -= py;
            if x == 0 && y == 0 {
                return true;
            }
        }
    }

    pub fn bytes(&mut self) -> &mut VecDeque<u8> {
        &mut self.bytes
    }
}

pub fn queue_read<T, const N: usize>(
    queue: &mut VecDeque<T>,
    count: usize,
    encode: impl Fn(&T) -> &[u8; N],
    copyout: impl FnOnce(&[u8]) -> Result<(), i64>,
) -> Result<u64, i64> {
    let count = count.min(queue.len());
    if count == 0 {
        return Err(-11);
    }
    let buffer: Vec<u8> = queue.iter().take(count).flat_map(encode).copied().collect();
    copyout(&buffer)?;
    queue.drain(..count);
    Ok(buffer.len() as u64)
}

#[cfg(test)]
#[path = "device_tests.rs"]
mod tests;
