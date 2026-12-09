//! Host model of the private display calls (`0x7fd0`..`0x7fd3`).
//!
//! The rules are a transcription of `src/display.rs` and
//! `src/syscalls/display.rs`: one writer generation at a time, a strictly
//! rising operation sequence, whole rectangles inside one fixed 1024x768
//! direct-colour frame, and a mask that returns the frame to the background.
//! It is a model, not the kernel's code. `examples/mwm_display_model.rs`
//! runs it beside the kernel's `DisplayState` and fails on any difference.
use absd_abi::syscall::{
    ERROR_AGAIN, ERROR_FAULT, ERROR_INVALID, ERROR_RIGHTS, ERROR_STALE, RIGHT_READ, RIGHT_WRITE,
};

pub const WIDTH: usize = 1024;
pub const HEIGHT: usize = 768;
pub const PITCH: usize = 4096;
pub const MAX_PAYLOAD: usize = 65_536;
/// What a cleared native frame shows, as B, G, R, X.
pub const BACKGROUND: [u8; 4] = [0x40, 0x20, 0x10, 0];
const FORMAT: u32 = 1 | (32 << 8);

pub struct Display {
    writers: u32,
    generation: u64,
    next_generation: u64,
    high_water: u64,
    active: bool,
    pixels: Vec<u8>,
}

impl Default for Display {
    fn default() -> Self {
        Self::new()
    }
}

impl Display {
    pub fn new() -> Self {
        Self::starting_at(1)
    }

    /// A display whose first open is issued generation `next`. The host
    /// starts at 1, as the kernel does; a test of the end of the generation
    /// numbers starts near it.
    pub fn starting_at(next: u64) -> Self {
        let mut display = Self {
            writers: 0,
            generation: 0,
            next_generation: next,
            high_water: 0,
            active: false,
            pixels: vec![0; PITCH * HEIGHT],
        };
        display.clear();
        display
    }

    fn clear(&mut self) {
        for pixel in self.pixels.as_chunks_mut::<4>().0 {
            *pixel = BACKGROUND;
        }
    }

    /// The generation a new handle is bound to. Only PID 1 may open; the
    /// caller enforces that, since no other process has the device at all.
    pub fn open(&mut self) -> Result<u64, i64> {
        if self.writers != 0 || self.next_generation == u64::MAX {
            return Err(ERROR_AGAIN);
        }
        self.generation = self.next_generation;
        self.next_generation += 1;
        self.high_water = 0;
        self.active = true;
        self.writers = 1;
        self.clear();
        Ok(self.generation)
    }

    pub fn retain(&mut self, rights: u64) {
        if rights & RIGHT_WRITE != 0 {
            self.writers += 1;
        }
    }

    pub fn release(&mut self, rights: u64) {
        if rights & RIGHT_WRITE != 0 {
            self.writers -= 1;
            if self.writers == 0 {
                self.active = false;
                self.clear();
            }
        }
    }

    fn check(&self, opened: u64, rights: u64, generation: u64, need: u64) -> Result<(), i64> {
        if !self.active || opened != generation || generation != self.generation {
            return Err(ERROR_STALE);
        }
        if rights & need == 0 {
            return Err(ERROR_RIGHTS);
        }
        Ok(())
    }

    pub fn info(&self, opened: u64, rights: u64) -> Result<[u8; 48], i64> {
        if !self.active || opened != self.generation {
            return Err(ERROR_STALE);
        }
        if rights & RIGHT_READ == 0 {
            return Err(ERROR_RIGHTS);
        }
        let mut record = [0u8; 48];
        record[0..4].copy_from_slice(&(WIDTH as u32).to_le_bytes());
        record[4..8].copy_from_slice(&(HEIGHT as u32).to_le_bytes());
        record[8..12].copy_from_slice(&(PITCH as u32).to_le_bytes());
        record[12] = 32;
        record[13] = 1;
        record[16..22].copy_from_slice(&[16, 8, 8, 8, 0, 8]);
        record[24..32].copy_from_slice(&self.generation.to_le_bytes());
        record[32..40].copy_from_slice(&self.high_water.to_le_bytes());
        record[40..48].copy_from_slice(&(MAX_PAYLOAD as u64).to_le_bytes());
        Ok(record)
    }

    fn sequence(&self, sequence: u64) -> Result<(), i64> {
        if sequence == 0 || sequence <= self.high_water || self.high_water == u64::MAX {
            return Err(ERROR_STALE);
        }
        Ok(())
    }

    /// `payload` is asked for only after the request has passed every check,
    /// as the kernel validates and copies the caller's bytes only then. `None`
    /// is a payload the caller's memory cannot supply: a fault, and the last
    /// refusal a request can get.
    pub fn present(
        &mut self,
        opened: u64,
        rights: u64,
        request: &[u8; 48],
        payload: impl FnOnce(usize) -> Option<Vec<u8>>,
    ) -> Result<(), i64> {
        let word = |at: usize| u32::from_le_bytes(request[at..at + 4].try_into().unwrap());
        let long = |at: usize| u64::from_le_bytes(request[at..at + 8].try_into().unwrap());
        let (x, y, width, height, pitch) = (word(8), word(12), word(16), word(20), word(24));
        self.check(opened, rights, long(40), RIGHT_WRITE)?;
        self.sequence(long(0))?;
        if word(28) != FORMAT {
            return Err(ERROR_INVALID);
        }
        let length = usize::try_from(long(32)).map_err(|_| ERROR_INVALID)?;
        if width == 0 || height == 0 || pitch == 0 || length == 0 {
            return Err(ERROR_INVALID);
        }
        let row = width.checked_mul(4).ok_or(ERROR_INVALID)?;
        if pitch < row
            || x.checked_add(width).is_none_or(|end| end > WIDTH as u32)
            || y.checked_add(height).is_none_or(|end| end > HEIGHT as u32)
        {
            return Err(ERROR_INVALID);
        }
        let expected = (pitch as usize)
            .checked_mul(height as usize)
            .ok_or(ERROR_INVALID)?;
        if expected != length || length > MAX_PAYLOAD {
            return Err(ERROR_INVALID);
        }
        let bytes = payload(length).ok_or(ERROR_FAULT)?;
        for line in 0..height as usize {
            let to = (y as usize + line) * PITCH + x as usize * 4;
            let from = line * pitch as usize;
            self.pixels[to..to + row as usize].copy_from_slice(&bytes[from..from + row as usize]);
        }
        self.high_water = long(0);
        Ok(())
    }

    pub fn mask(
        &mut self,
        opened: u64,
        rights: u64,
        sequence: u64,
        generation: u64,
    ) -> Result<(), i64> {
        self.check(opened, rights, generation, RIGHT_WRITE)?;
        self.sequence(sequence)?;
        self.clear();
        self.high_water = sequence;
        Ok(())
    }

    /// The frame as a binary PPM, the form a QEMU `screendump` writes.
    pub fn ppm(&self) -> Vec<u8> {
        let mut image = format!("P6\n{WIDTH} {HEIGHT}\n255\n").into_bytes();
        image.reserve(WIDTH * HEIGHT * 3);
        for line in 0..HEIGHT {
            let row = &self.pixels[line * PITCH..line * PITCH + WIDTH * 4];
            for pixel in row.as_chunks::<4>().0 {
                image.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
            }
        }
        image
    }

    /// The whole frame: `HEIGHT` rows of `PITCH` bytes, B, G, R, X.
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    pub fn pixel(&self, x: usize, y: usize) -> [u8; 4] {
        let at = y * PITCH + x * 4;
        self.pixels[at..at + 4].try_into().unwrap()
    }
}
