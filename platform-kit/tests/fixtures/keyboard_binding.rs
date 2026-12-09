//! Exercise the production module through a kernel transport fixture, never host int80.
#[path = "../../runtime/src/keyboard.rs"]
mod keyboard;

use std::sync::Mutex;
const SYS_READ: u64 = 15;
const SYS_KEYBOARD_CONTROL: u64 = 0x7fa9;
static TRANSPORT: Mutex<(Vec<(u64, u64, u64, u64)>, i64)> = Mutex::new((Vec::new(), -38));

unsafe fn syscall3(number: u64, a: u64, b: u64, c: u64) -> i64 {
    let mut state = TRANSPORT.lock().unwrap();
    state.0.push((number, a, b, c));
    state.1
}

// One test owns the shared transport, so parallel test scheduling cannot alter results.
#[test]
fn controls_and_whole_record_reads() {
    use keyboard::*;
    let calls = || TRANSPORT.lock().unwrap().0.clone();
    let reply = |value| TRANSPORT.lock().unwrap().1 = value;
    // Unsupported kernels receive even invalid raw operation and reserved arguments.
    assert_eq!(keyboard_control(9, u64::MAX, 7), Err(-38));
    assert_eq!(calls().last(), Some(&(0x7fa9, 9, u64::MAX, 7)));
    // Removed operation 2 is still sent raw; Invalid is the kernel's result.
    reply(-22);
    let before = calls().len();
    assert_eq!(keyboard_control(91, 2, 37), Err(-22));
    assert_eq!(calls().len(), before + 1);
    assert_eq!(calls().last(), Some(&(0x7fa9, 91, 2, 37)));
    for error in [-38, -1, -9, -11, -22, -24] {
        reply(error);
        assert_eq!(keyboard_admin_open(), Err(error));
        assert_eq!(keyboard_designate_self(91), Err(error));
        assert_eq!(keyboard_claim(93), Err(error));
        assert_eq!(keyboard_revoke(91), Err(error));
    }
    // Typed helpers reject impossible success shapes without changing raw ABI.
    reply(0);
    assert_eq!(keyboard_control(0, KEYBOARD_OPEN_ADMIN, 0), Ok(0));
    assert_eq!(keyboard_admin_open(), Err(-22));
    assert_eq!(keyboard_designate_self(91), Err(-22));
    assert_eq!(keyboard_claim(93), Err(-22));
    reply(94);
    assert_eq!(keyboard_control(91, KEYBOARD_REVOKE, 0), Ok(94));
    assert_eq!(keyboard_revoke(91), Err(-22));
    reply(94);
    assert_eq!(keyboard_admin_open(), Ok(94));
    assert_eq!(keyboard_designate_self(91), Ok(94));
    assert_eq!(keyboard_claim(93), Ok(94));
    reply(0);
    assert_eq!(keyboard_revoke(91), Ok(()));
    let expected = [
        (0x7fa9, 0, 0, 0),
        (0x7fa9, 91, 1, 0),
        (0x7fa9, 93, 3, 0),
        (0x7fa9, 91, 4, 0),
    ];
    assert_eq!(&calls()[calls().len() - 4..], &expected);

    let mut reader = KeyboardReader::borrow(95);
    assert_eq!(reader.handle(), 95);
    let mut records = [[0u8; 64]; 5];
    let before = calls().len();
    assert_eq!(reader.read_records(&mut records[..0]), Err(-22));
    assert_eq!(reader.read_records(&mut records), Err(-22));
    assert_eq!(
        calls().len(),
        before,
        "bad shape must never enter the kernel"
    );
    for count in 1..=4 {
        let address = records.as_mut_ptr() as u64;
        reply(count as i64 * 64);
        assert_eq!(reader.read_records(&mut records[..count]), Ok(count));
        assert_eq!(calls().last(), Some(&(15, 95, address, count as u64 * 64)));
    }
    reply(64);
    assert_eq!(reader.read_records(&mut records[..4]), Ok(1));
    for invalid in [0, 1, 63, 65, 127, 129, 193, 255, 257, i64::MAX] {
        reply(invalid);
        assert_eq!(reader.read_records(&mut records[..4]), Err(-22));
    }
    reply(128);
    assert_eq!(reader.read_records(&mut records[..1]), Err(-22));
    for error in [-1, -9, -11, -22, -38, -110] {
        reply(error);
        assert_eq!(reader.read_records(&mut records[..1]), Err(error));
    }
    let before = calls().len();
    drop(reader);
    assert_eq!(
        calls().len(),
        before,
        "a borrowed reader cannot close the owner's handle"
    );
}

#[test]
fn shared_literal_records_have_the_documented_offsets() {
    use keyboard::*;
    let mut names = Vec::new();
    for line in include_str!("keyboard-v1.vectors")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let (name, hex) = line.split_once(' ').unwrap();
        let mut record = [0u8; RECORD_BYTES];
        assert_eq!(hex.len(), RECORD_BYTES * 2);
        for (index, byte) in record.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        let u16_at = |offset| u16::from_le_bytes(record[offset..offset + 2].try_into().unwrap());
        let u32_at = |offset| u32::from_le_bytes(record[offset..offset + 4].try_into().unwrap());
        let u64_at = |offset| u64::from_le_bytes(record[offset..offset + 8].try_into().unwrap());
        assert_eq!(u16_at(VERSION_OFFSET), VERSION);
        assert_eq!(
            [
                u64_at(SEAT_OFFSET),
                u64_at(ATTACHMENT_OFFSET),
                u64_at(LEASE_OFFSET),
                u64_at(SEQUENCE_OFFSET),
                u64_at(TICKS_OFFSET)
            ],
            [1, 2, 3, 4, 5]
        );
        match name {
            "press-modifier" | "release-key" => {
                assert_eq!(
                    u16_at(KIND_OFFSET),
                    if name == "press-modifier" {
                        PRESS
                    } else {
                        RELEASE
                    }
                );
                assert_eq!(u32_at(FLAGS_OFFSET), 0);
                assert_eq!(
                    u16_at(USAGE_OFFSET),
                    if name == "press-modifier" { 0xe1 } else { 4 }
                );
                assert_eq!(
                    record[EDGE_MODIFIERS_OFFSET],
                    if name == "press-modifier" { 2 } else { 0 }
                );
                assert!(record[51..].iter().all(|v| *v == 0));
            }
            "sync-held" | "lost-overflow" => {
                assert_eq!(
                    u16_at(KIND_OFFSET),
                    if name == "sync-held" { SYNC } else { LOST }
                );
                assert_eq!(u32_at(FLAGS_OFFSET), BASELINE_VALID);
                assert_eq!(record[BASELINE_MODIFIERS_OFFSET], 2);
                assert_eq!(record[KEY_COUNT_OFFSET], 2);
                assert_eq!(
                    &record[KEYS_OFFSET..KEYS_OFFSET + 6],
                    &[4, 0x4f, 0, 0, 0, 0]
                );
                assert_eq!(
                    u16_at(REASON_OFFSET),
                    if name == "sync-held" {
                        0
                    } else {
                        LOSS_OVERFLOW
                    }
                );
                assert_eq!(&record[58..60], &[0, 0]);
                assert_eq!(
                    u32_at(OMITTED_OFFSET),
                    if name == "sync-held" { 0 } else { u32::MAX }
                );
            }
            "lost-unknown" => {
                assert_eq!(u16_at(KIND_OFFSET), LOST);
                assert_eq!(u32_at(FLAGS_OFFSET), 0);
                assert_eq!(&record[48..56], &[0; 8]);
                assert_eq!(u16_at(REASON_OFFSET), LOSS_MALFORMED);
                assert_eq!(&record[58..64], &[0; 6]);
            }
            _ => panic!("unknown vector {name}"),
        }
        names.push(name);
    }
    assert_eq!(names.len(), 5);
    assert_eq!((LOSS_ROLLOVER, LOSS_UNSUPPORTED), (2, 3));
}
