use super::*;

const ID: Identity = Identity {
    seat: 1,
    attachment: 2,
    lease: 3,
};
const BASE: Baseline = Baseline {
    modifiers: 2,
    keys: [4, 0x4f, 0, 0, 0, 0],
    key_count: 2,
};

fn literal(text: &str) -> [u8; 64] {
    let mut bytes = [0; 64];
    let mut index = 0;
    for word in text.split_whitespace() {
        for chunk in word.as_bytes().as_chunks::<2>().0 {
            let digit = |b: u8| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("hex"),
            };
            bytes[index] = digit(chunk[0]) * 16 + digit(chunk[1]);
            index += 1;
        }
    }
    assert_eq!(index, 64);
    bytes
}

#[test]
fn literal_vectors_cover_every_record_kind() {
    let cases = [
        (Event::Press {
            usage: 0xe1,
            modifiers: 2,
        },),
        (Event::Release {
            usage: 4,
            modifiers: 0,
        },),
        (Event::Sync(BASE),),
        (Event::Lost {
            baseline: None,
            reason: LossReason::Malformed,
            omitted: 0,
        },),
        (Event::Lost {
            baseline: Some(BASE),
            reason: LossReason::Overflow,
            omitted: u32::MAX,
        },),
    ];
    let vectors = include_str!("../keyboard-v1.vectors")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty());
    assert_eq!(vectors.clone().count(), cases.len());
    for ((event,), expected) in cases.into_iter().zip(vectors) {
        let bytes = literal(expected.split_once(' ').unwrap().1);
        let record = Record::new(ID, 4, 5, event).unwrap();
        assert_eq!(record.to_bytes(), bytes);
        assert_eq!(Record::from_bytes(bytes), Ok(record));
        assert_eq!(
            (
                record.identity(),
                record.sequence(),
                record.ticks(),
                record.event()
            ),
            (ID, 4, 5, event)
        );
    }
}

#[test]
fn reserved_fields_and_unknown_versions_never_decode() {
    let edge = Record::new(
        ID,
        4,
        5,
        Event::Press {
            usage: 4,
            modifiers: 0,
        },
    )
    .unwrap()
    .to_bytes();
    for offset in [0, 1, 3, 4, 5, 6, 7, 51, 52, 63] {
        let mut bad = edge;
        bad[offset] ^= 0x80;
        assert!(Record::from_bytes(bad).is_err(), "offset {offset}");
    }
    let sync = Record::new(ID, 4, 5, Event::Sync(BASE)).unwrap().to_bytes();
    for offset in [56, 57, 58, 59, 60, 61, 62, 63] {
        let mut bad = sync;
        bad[offset] = 1;
        assert!(Record::from_bytes(bad).is_err(), "offset {offset}");
    }
    let mut bad = sync;
    bad[4] = 0;
    assert!(Record::from_bytes(bad).is_err());
}

#[test]
fn canonical_baselines_and_usage_domain_are_enforced() {
    for usage in [0, 1, 2, 3, 0xa5, 0xdf, 0xe8, 0xffff] {
        assert!(
            Record::new(
                ID,
                1,
                1,
                Event::Press {
                    usage,
                    modifiers: 0
                }
            )
            .is_err()
        );
    }
    for usage in [4, 0x4f, 0xa4, 0xe0, 0xe7] {
        assert!(
            Record::new(
                ID,
                1,
                1,
                Event::Release {
                    usage,
                    modifiers: 0
                }
            )
            .is_ok()
        );
    }
    for baseline in [
        Baseline {
            key_count: 7,
            ..BASE
        },
        Baseline {
            keys: [4, 4, 0, 0, 0, 0],
            ..BASE
        },
        Baseline {
            keys: [0x4f, 4, 0, 0, 0, 0],
            ..BASE
        },
        Baseline {
            keys: [4, 0xe1, 0, 0, 0, 0],
            ..BASE
        },
        Baseline {
            keys: [4, 0x4f, 5, 0, 0, 0],
            ..BASE
        },
        Baseline {
            keys: [0, 0x4f, 0, 0, 0, 0],
            ..BASE
        },
    ] {
        assert!(Record::new(ID, 1, 1, Event::Sync(baseline)).is_err());
    }
}

#[test]
fn unknown_baseline_and_loss_reason_are_honest() {
    let record = Record::new(
        ID,
        1,
        1,
        Event::Lost {
            baseline: None,
            reason: LossReason::Rollover,
            omitted: 17,
        },
    )
    .unwrap();
    let bytes = record.to_bytes();
    assert_eq!(&bytes[48..56], &[0; 8]);
    for offset in 48..56 {
        let mut bad = bytes;
        bad[offset] = 1;
        assert!(Record::from_bytes(bad).is_err());
    }
    for reason in [0, 5, 0xff] {
        let mut bad = bytes;
        bad[56] = reason;
        assert!(Record::from_bytes(bad).is_err());
    }
    for reason in [
        LossReason::Malformed,
        LossReason::Rollover,
        LossReason::Unsupported,
        LossReason::Overflow,
    ] {
        let record = Record::new(
            ID,
            u64::MAX,
            u64::MAX,
            Event::Lost {
                baseline: None,
                reason,
                omitted: u32::MAX,
            },
        )
        .unwrap();
        assert_eq!(Record::from_bytes(record.to_bytes()), Ok(record));
    }
}
