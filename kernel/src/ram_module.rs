//! Admission of an optional end record on a RAM-module image.

use core::fmt;

const SECTOR: u64 = 512;
const MARKER: &[u8; 8] = b"ABSDRAM1";

/// One admission decision, formatted as one early KLOG/serial record.
#[derive(Clone, Copy, Debug)]
pub struct Observation {
    pub refusal: Option<&'static str>,
    declared: Option<u64>,
    delivered: u64,
    marked: bool,
    tail: &'static str,
}

impl Observation {
    /// Logical device extent: the end record is never block-addressable.
    pub fn payload_bytes(self) -> Option<u64> {
        if self.refusal.is_some() {
            None
        } else if self.marked {
            self.declared
        } else {
            Some(self.delivered)
        }
    }
}

impl fmt::Display for Observation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(reason) = self.refusal {
            write!(f, "BLOCK MODULE REFUSED reason={reason} integrity=tail-v1 ")?;
        } else {
            write!(
                f,
                "BLOCK MODULE ACCEPTED integrity={} ",
                if self.marked {
                    "tail-verified"
                } else {
                    "unverified"
                }
            )?;
        }
        write!(f, "declared_bytes=")?;
        match self.declared {
            Some(bytes) => write!(f, "{bytes}")?,
            None => write!(f, "unknown")?,
        }
        write!(
            f,
            " module_bytes={} tail={} outcome={}",
            self.delivered,
            self.tail,
            if self.refusal.is_some() {
                "halt"
            } else {
                "admitted"
            }
        )
    }
}

fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

/// Inspect only sector zero and, for opted-in images, the required trailer.
/// `read_sector` is called only after proving [offset, offset+512) is inside
/// the delivered extent. Caller has already admitted/mapped that extent.
/// This detects length/tail loss, not corruption elsewhere or hostile edits.
pub fn inspect(
    delivered: u64,
    header: &[u8; 512],
    mut read_sector: impl FnMut(u64) -> [u8; 512],
) -> Observation {
    let declared = if &header[..8] == b"ABSDLAY1" {
        word(&header[16..24]).checked_mul(SECTOR)
    } else {
        None
    };
    let mut o = Observation {
        refusal: None,
        declared,
        delivered,
        marked: &header[48..56] == MARKER,
        tail: "absent",
    };
    if !o.marked {
        return o;
    }
    o.tail = "unread";
    if &header[..8] != b"ABSDLAY1"
        || header[8..12] != 3u32.to_le_bytes()
        || header[12..16] != 9u32.to_le_bytes()
        || word(&header[504..]) != checksum(&header[..504])
        || declared.is_none_or(|bytes| bytes < SECTOR || bytes.checked_add(SECTOR).is_none())
    {
        o.refusal = Some("invalid-layout");
        return o;
    }
    let bytes = declared.unwrap();
    let expected = bytes + SECTOR; // checked above
    if delivered != expected {
        o.refusal = Some(if delivered < expected {
            "truncated"
        } else {
            "length-mismatch"
        });
        return o;
    }
    let tail = read_sector(bytes);
    if &tail[..8] != b"ABSDEND1"
        || word(&tail[8..16]) != bytes
        || word(&tail[16..24]) != !bytes
        || tail[24..].iter().any(|b| *b != 0)
    {
        o.refusal = Some("content-mismatch");
        o.tail = if tail.iter().all(|b| *b == 0) {
            "zero"
        } else {
            "mismatch"
        };
    } else {
        o.tail = "match";
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn header(bytes: u64, marked: bool) -> [u8; 512] {
        let mut h = [0; 512];
        h[..8].copy_from_slice(b"ABSDLAY1");
        h[8..12].copy_from_slice(&3u32.to_le_bytes());
        h[12..16].copy_from_slice(&9u32.to_le_bytes());
        h[16..24].copy_from_slice(&(bytes / 512).to_le_bytes());
        if marked {
            h[48..56].copy_from_slice(b"ABSDRAM1");
        }
        let sum = checksum(&h[..504]);
        h[504..].copy_from_slice(&sum.to_le_bytes());
        h
    }

    fn tail(bytes: u64) -> [u8; 512] {
        let mut t = [0; 512];
        t[..8].copy_from_slice(b"ABSDEND1");
        t[8..16].copy_from_slice(&bytes.to_le_bytes());
        t[16..24].copy_from_slice(&(!bytes).to_le_bytes());
        t
    }

    fn observe(delivered: u64, declared: u64, last: [u8; 512]) -> Observation {
        inspect(delivered, &header(declared, true), |offset| {
            assert_eq!(offset, declared);
            last
        })
    }

    #[test]
    fn refuses_a_2g_image_truncated_at_1g_without_reading_tail() {
        let o = inspect(1 << 30, &header(2 << 30, true), |_| {
            panic!("out-of-range read")
        });
        assert_eq!(o.refusal, Some("truncated"));
        assert_eq!(o.payload_bytes(), None);
        assert!(
            o.to_string()
                .starts_with("BLOCK MODULE REFUSED reason=truncated ")
        );
        assert!(
            o.to_string()
                .contains("declared_bytes=2147483648 module_bytes=1073741824")
        );
        assert!(o.to_string().ends_with("tail=unread outcome=halt"));
    }

    #[test]
    fn refuses_a_full_size_module_with_zero_tail() {
        let o = observe((2 << 30) + 512, 2 << 30, [0; 512]);
        assert_eq!(o.refusal, Some("content-mismatch"));
        assert!(o.to_string().ends_with("tail=zero outcome=halt"));
    }

    #[test]
    fn refuses_wrong_sentinel_and_length_and_padding() {
        for at in [0, 8, 16, 24, 511] {
            let mut t = tail(2 << 30);
            t[at] ^= 1;
            let o = observe((2 << 30) + 512, 2 << 30, t);
            assert_eq!(o.refusal, Some("content-mismatch"), "byte {at}");
            assert_eq!(o.payload_bytes(), None);
            assert!(o.to_string().ends_with("tail=mismatch outcome=halt"));
        }
    }

    #[test]
    fn accepts_128m_and_2g_and_hides_the_trailer() {
        for bytes in [128 << 20, 2 << 30] {
            let o = observe(bytes + 512, bytes, tail(bytes));
            assert_eq!(o.payload_bytes(), Some(bytes));
            assert!(
                o.to_string()
                    .starts_with("BLOCK MODULE ACCEPTED integrity=tail-verified ")
            );
            assert!(o.to_string().ends_with("tail=match outcome=admitted"));
            assert!(o.to_string().len() < 256);
        }
    }

    #[test]
    fn accepts_legacy_without_tail_read_and_reports_unverified() {
        for h in [header(2 << 30, false), [0; 512]] {
            let o = inspect(2 << 30, &h, |_| panic!("legacy tail read"));
            assert_eq!(o.payload_bytes(), Some(2 << 30));
            assert!(
                o.to_string()
                    .starts_with("BLOCK MODULE ACCEPTED integrity=unverified ")
            );
            assert!(o.to_string().ends_with("tail=absent outcome=admitted"));
        }
    }

    #[test]
    fn refuses_damaged_marked_header_before_reading_tail() {
        for at in [0, 8, 12, 16, 504] {
            let mut h = header(2 << 30, true);
            h[at] ^= 1;
            if matches!(at, 0 | 8 | 12) {
                // Isolate schema checks from the descriptor checksum.
                let sum = checksum(&h[..504]);
                h[504..].copy_from_slice(&sum.to_le_bytes());
            }
            assert_eq!(
                inspect((2 << 30) + 512, &h, |_| panic!("bad header tail read")).refusal,
                Some("invalid-layout")
            );
        }
        for bytes in [0, u64::MAX - 511] {
            assert_eq!(
                inspect(1024, &header(bytes, true), |_| panic!("overflow tail read")).refusal,
                Some("invalid-layout")
            );
        }
    }

    #[test]
    fn refuses_extra_bytes_or_missing_trailer() {
        assert_eq!(
            observe((2 << 30) + 1024, 2 << 30, tail(2 << 30)).refusal,
            Some("length-mismatch")
        );
        let o = inspect(2 << 30, &header(2 << 30, true), |_| {
            panic!("missing tail read")
        });
        assert_eq!(o.refusal, Some("truncated"));
    }
}
