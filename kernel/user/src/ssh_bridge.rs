//! Private init/served-owner relay. One reader and writer per direction,
//! fixed transfers small enough for a single pipe operation. Child data
//! is always wrapped by init and cannot encode a control message.
pub const SIZE: usize = 256;
pub const BODY: usize = SIZE - 40;
pub const OFFER: u8 = 1;
pub const DATA: u8 = 2;
pub const ROUTED: u8 = 3;
pub const PUBLISH: u8 = 4;
pub const CLOSE: u8 = 5;
pub const FENCED: u8 = 6;
pub const SEALED: u8 = 7;
pub const PROCESSES: u8 = 8;
pub const DISABLE: u8 = 9;
pub const END: u8 = 10;
pub const NOTICE: u8 = 11;
pub const CHECK: u8 = 12;
pub const ADMIT: u8 = 13;
pub const ACTIVE: u8 = 14;
/// The owner never opened this successor or sent Init. No sessions exist.
pub const UNADMITTED: u8 = 15;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Tag {
    pub generation: u64,
    pub handle: u64,
    pub pid: u64,
    pub issuer: u64,
}
impl Tag {
    pub fn encode(self, kind: u8, data: &[u8]) -> [u8; SIZE] {
        let mut b = [0; SIZE];
        b[..4].copy_from_slice(b"SRL1");
        b[4] = kind;
        b[5] = data.len() as u8;
        for (chunk, n) in b[8..40].as_chunks_mut::<8>().0.iter_mut().zip([
            self.generation,
            self.handle,
            self.pid,
            self.issuer,
        ]) {
            chunk.copy_from_slice(&n.to_le_bytes());
        }
        b[40..40 + data.len()].copy_from_slice(data);
        b
    }
    pub fn decode(b: &[u8; SIZE]) -> Option<(Self, u8, &[u8])> {
        let len = b[5] as usize;
        if &b[..4] != b"SRL1"
            || b[6..8] != [0, 0]
            || len > BODY
            || b[40 + len..].iter().any(|&v| v != 0)
        {
            return None;
        }
        let valid = match b[4] {
            OFFER | ROUTED | PUBLISH | CLOSE | SEALED | PROCESSES | DISABLE | END | ACTIVE
            | UNADMITTED => len == 0,
            FENCED | CHECK | ADMIT => len == 8,
            DATA | NOTICE => len > 0,
            _ => false,
        };
        let [generation, handle, pid, issuer] = core::array::from_fn(|i| {
            u64::from_le_bytes(b[8 + i * 8..16 + i * 8].try_into().unwrap())
        });
        (valid && ![generation, handle, pid, issuer].contains(&0)).then_some((
            Self {
                generation,
                handle,
                pid,
                issuer,
            },
            b[4],
            &b[40..40 + len],
        ))
    }
}
#[test]
fn private_relay_vector() {
    let tag = Tag {
        generation: 1,
        handle: 2,
        pid: 3,
        issuer: 4,
    };
    let mut wire = [0; SIZE];
    wire[..8].copy_from_slice(b"SRL1\x02\x01\0\0");
    for i in 1..=5 {
        wire[i * 8] = i as u8;
    }
    assert_eq!(tag.encode(DATA, &[5]), wire);
    assert_eq!(Tag::decode(&wire), Some((tag, DATA, &[5][..])));
    for (i, x) in [(3, 2), (4, 77), (5, 255), (6, 1), (16, 0), (255, 1)] {
        let mut bad = wire;
        bad[i] = x;
        assert!(Tag::decode(&bad).is_none());
    }
}
