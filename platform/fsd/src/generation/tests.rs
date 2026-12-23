use super::*;
fn sample(message: Message) -> Frame {
    Frame {
        request: Request {
            generation: Generation {
                boot: *b"0123456789abcdef0123456789abcdef",
                service: 1,
                number: 2,
            },
            id: 3,
        },
        peer: Peer {
            endpoint: 4,
            handle: 5,
            pid: 6,
            issuer: [7, 8],
        },
        message,
    }
}
fn member() -> Member {
    Member {
        start: 9,
        constructor: [10, 11],
        account: [0, 12],
        root: 13,
        process: 14,
        reference: Reservation::from_words([15, 16]).unwrap(),
    }
}
#[test]
fn golden_and_strict_framing() {
    let messages = [
        Message::Reserve,
        Message::Commit,
        Message::Cancel,
        Message::Fence,
        Message::Retired(member()),
        Message::Sealed(1),
        Message::Ready,
        Message::Notice {
            reason: 2,
            count: 3,
        },
        Message::Started(member()),
        Message::Released {
            start: 9,
            slot: 1,
            incarnation: 11,
        },
        Message::Sealed(0),
    ];
    let lines = include_str!("../../../tests/fixtures/generation-v1.hex").lines();
    assert_eq!(lines.clone().count(), messages.len());
    for (line, message) in lines.zip(messages) {
        let frame = sample(message);
        let bytes: std::vec::Vec<_> = line
            .split_whitespace()
            .map(|s| u8::from_str_radix(s, 16).unwrap())
            .collect();
        assert_eq!(frame.encode().as_slice(), bytes);
        assert_eq!(Frame::decode(&bytes), Some(frame));
        for end in 0..SIZE {
            assert_eq!(Frame::decode(&bytes[..end]), None);
        }
        let mut wrong = bytes.clone();
        wrong.push(0);
        assert_eq!(Frame::decode(&wrong), None);
        for at in [0, 4, 5, 6, 7] {
            let mut wrong = bytes.clone();
            wrong[at] = 255;
            assert_eq!(Frame::decode(&wrong), None);
        }
    }
}
#[test]
fn exact_reply_once_even_after_slot_reuse() {
    let frame = sample(Message::Started(member()));
    let mut pending = Expected::new(frame);
    for at in (8..SIZE).step_by(8) {
        let mut wrong = frame.encode();
        wrong[at] ^= 1;
        assert!(!pending.accept(&wrong));
    }
    assert!(!pending.accept(&sample(Message::Retired(member())).encode()));
    assert!(pending.accept(&frame.encode()));
    assert!(!pending.accept(&frame.encode()));
    let mut delayed = Expected::new(frame);
    delayed.fence();
    assert!(!delayed.accept(&frame.encode()));
}
#[test]
fn identities_exhaust_without_reuse() {
    let mut counter = Counter(u64::MAX - 1);
    assert_eq!(counter.issue(), Some(u64::MAX));
    assert_eq!(counter.issue(), None);
    assert_eq!(counter.issue(), None);
}
