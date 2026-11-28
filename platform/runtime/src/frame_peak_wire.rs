//! Separate allocator high-water observation. Unknown extension bytes are ignored.
use super::BYTES;

pub const QUERY: u64 = 258;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramePeak {
    pub ticks: u64,
    pub peak_frames: u64,
    pub frame_bytes: u64,
}

impl FramePeak {
    pub fn decode(record: &[u8; BYTES]) -> Result<Self, i64> {
        let word = |at: usize| {
            u64::from_le_bytes(record[at * 8..at * 8 + 8].try_into().expect("fixed frame"))
        };
        if word(0) != 1 || word(1) != 5 || word(4) != 4096 {
            return Err(-22);
        }
        Ok(Self {
            ticks: word(2),
            peak_frames: word(3),
            frame_bytes: word(4),
        })
    }
}
