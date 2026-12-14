//! PL011 UARTDR status accounting, independent of the software input FIFO.
#[derive(Clone, Copy)]
pub struct Errors {
    pub overruns: u64,
    pub corrupt: u64,
}

impl Errors {
    pub const fn new() -> Self {
        Self {
            overruns: 0,
            corrupt: 0,
        }
    }

    pub fn receive(&mut self, word: u32) -> Option<u8> {
        // OE indicates one or more lost *previous* bytes. The current byte
        // is usable unless break, parity or framing errors mark it invalid.
        if word & (1 << 11) != 0 {
            self.overruns = self.overruns.saturating_add(1);
        }
        if word & (0b111 << 8) != 0 {
            self.corrupt = self.corrupt.saturating_add(1);
            return None;
        }
        Some(word as u8)
    }
}

#[cfg(test)]
#[test]
fn uartdr_counts_overrun_events_separately_from_invalid_bytes() {
    let mut errors = Errors::new();
    for status in 0..16 {
        let byte = errors.receive(status << 8 | 0x61);
        assert_eq!(byte, matches!(status, 0 | 8).then_some(b'a'));
    }
    assert_eq!(errors.overruns, 8);
    assert_eq!(errors.corrupt, 14);
}
