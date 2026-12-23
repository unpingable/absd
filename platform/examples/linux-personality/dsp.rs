//! Bounded Linux OSS playback for the Doom mixer.
use absd_user::linux_syscalls::{ChildMemory, read_child, write_child};

#[cfg(test)]
#[path = "dsp_tests.rs"]
mod tests;

const SPEED: u64 = 0xc004_5002;
const SETFMT: u64 = 0xc004_5005;
const CHANNELS: u64 = 0xc004_5006;
const SETFRAGMENT: u64 = 0xc004_500a;
const GETOSPACE: u64 = 0x8010_500c;
const S16_LE: u32 = 0x10;
const FRAME_BYTES: u64 = 4;
const MAX_WRITE: usize = 4096;
pub const PERIOD_BYTES: usize = 1920;

pub struct Dsp {
    fragments: u32,
    fragment_bytes: u32,
}

impl Default for Dsp {
    fn default() -> Self {
        Self {
            fragments: 2,
            fragment_bytes: 2048,
        }
    }
}

impl Dsp {
    fn window(&self) -> u32 {
        self.fragments * self.fragment_bytes
    }

    pub fn ioctl(
        &mut self,
        memory: &mut impl ChildMemory,
        command: u64,
        argument: u64,
    ) -> Result<u64, i64> {
        match command {
            GETOSPACE => {
                // The backend arbitrates queue space at submit time. This is
                // the bounded write window, with no private PCM queue.
                let mut info = [0; 16];
                for (field, value) in info.chunks_exact_mut(4).zip([
                    self.fragments,
                    self.fragments,
                    self.fragment_bytes,
                    self.window(),
                ]) {
                    field.copy_from_slice(&value.to_le_bytes());
                }
                write_child(memory, argument, &info)?;
            }
            SPEED | SETFMT | CHANNELS | SETFRAGMENT => {
                let mut value = [0; 4];
                read_child(memory, argument, &mut value)?;
                let requested = u32::from_le_bytes(value);
                let effective = match (command, requested) {
                    (SETFMT, 0 | S16_LE) => S16_LE,
                    (CHANNELS, 2) | (SPEED, 48_000) => requested,
                    (SETFRAGMENT, hint) => {
                        let count = hint >> 16;
                        let shift = hint & 0xffff;
                        if count == 0 || !(8..=12).contains(&shift) {
                            return Err(-22);
                        }
                        let bytes = 1 << shift;
                        if count * bytes > MAX_WRITE as u32 {
                            return Err(-22);
                        }
                        write_child(memory, argument, &hint.to_le_bytes())?;
                        self.fragments = count;
                        self.fragment_bytes = bytes;
                        return Ok(0);
                    }
                    _ => return Err(-22),
                };
                write_child(memory, argument, &effective.to_le_bytes())?;
            }
            _ => return Err(-25),
        }
        Ok(0)
    }

    pub fn write(
        &self,
        memory: &mut impl ChildMemory,
        address: u64,
        size: u64,
        mut submit: impl FnMut(&[u8]) -> Result<(), i64>,
    ) -> Result<u64, i64> {
        if size == 0 {
            return Ok(0);
        }
        if size > u64::from(self.window()) || !size.is_multiple_of(FRAME_BYTES) {
            return Err(-22);
        }
        let mut input = [0; MAX_WRITE];
        let input = &mut input[..size as usize];
        read_child(memory, address, input)?;
        let mut accepted = 0;
        for period in input.chunks(PERIOD_BYTES) {
            if let Err(error) = submit(period) {
                return if accepted > 0 {
                    Ok(accepted)
                } else {
                    Err(playback_errno(error))
                };
            }
            accepted += period.len() as u64;
        }
        Ok(accepted)
    }
}

pub fn playback_errno(error: i64) -> i64 {
    match error {
        -1 | -19 | -116 => -19,
        -11 | -22 => error,
        _ => -5,
    }
}
