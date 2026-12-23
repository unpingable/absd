//! Native wire addresses and deterministic scheduler input.

pub const OUR_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
pub const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub const OUR_IP: [u8; 4] = [198, 51, 100, 2];
pub const PEER_IP: [u8; 4] = [198, 51, 100, 1];

pub const GATEWAY_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
pub const GATEWAY_IP: [u8; 4] = [198, 51, 100, 254];
pub const REMOTE_IP: [u8; 4] = [203, 0, 113, 7];

/// Small deterministic generator for property tests (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

pub fn fix_ip(frame: &mut [u8]) {
    let header = (usize::from(frame[14] & 0x0f) * 4)
        .max(20)
        .min(frame.len() - 14);
    frame[24..26].fill(0);
    let check = crate::wire::checksum(&frame[14..14 + header]);
    frame[24..26].copy_from_slice(&check.to_be_bytes());
}
