// Exercise the real runtime client with only its kernel transfers replaced.
extern crate alloc;

#[allow(dead_code)]
#[path = "../../runtime/src/fsd.rs"]
mod fsd;
#[allow(dead_code)]
#[path = "../../runtime/src/fsd_escrow.rs"]
mod fsd_escrow;
#[allow(dead_code)]
#[path = "../../runtime/src/wire_kind.rs"]
mod wire_kind;

use absd_fsd::{
    proto::{self, Frame, op},
    version,
};
use std::{cell::RefCell, hint::black_box, time::Instant};

const HANDLE: u64 = 23;
const OFFSET: u64 = 514;
const DATA: [u8; 4096] = [0x5a; 4096];

#[derive(Default)]
struct Wire {
    seq: u64,
    code: u8,
    capture: Option<Vec<u8>>,
}

thread_local! {
    static WIRE: RefCell<Wire> = RefCell::default();
}

fn ticks() -> u64 {
    1
}

unsafe fn syscall3(number: u64, handle: u64, record: u64, direction: u64) -> i64 {
    if number == 4 {
        return 7;
    }
    assert_eq!(number, 21);
    let [address, length, budget] = unsafe { *(record as *const [u64; 3]) };
    let length = length as usize;
    assert!(length > 0 && length <= 1024 && budget > 0);
    WIRE.with_borrow_mut(|wire| match direction {
        1 => {
            assert_eq!(handle, 17);
            let bytes =
                black_box(unsafe { std::slice::from_raw_parts(address as *const u8, length) });
            if wire.seq == 0 {
                wire.seq = proto::parse_header(bytes).unwrap().1;
                wire.code = bytes[proto::HEADER];
            }
            if let Some(capture) = &mut wire.capture {
                capture.extend_from_slice(bytes);
            }
            length as i64
        }
        0 => {
            assert_eq!(handle, 18);
            let seq = std::mem::take(&mut wire.seq);
            let reply = match wire.code {
                op::VERSION => Frame::reply(0).bytes(&version::encode(&version::compiled())),
                op::WRITE_AT => Frame::reply(DATA.len() as i64),
                other => panic!("unexpected op {other}"),
            }
            .finish_seq(seq);
            let bytes = unsafe { std::slice::from_raw_parts_mut(address as *mut u8, length) };
            bytes[..reply.len()].copy_from_slice(&reply);
            reply.len() as i64
        }
        other => panic!("unexpected direction {other}"),
    })
}

unsafe fn __absd_std_stderr_write(_: *const u8, _: usize) -> i64 {
    panic!("unexpected FSD stderr")
}
fn __absd_std_exit(_: i32) -> ! {
    panic!("unexpected exit")
}

#[test]
fn write_at_preserves_the_full_wire_request() {
    for private in [false, true] {
        fsd::reset_for_tests();
        fsd::install(&[(17, 18)]);
        if private {
            fsd::enable_private_channel().unwrap();
        }
        fsd::check_server(0, false).unwrap();
        WIRE.with_borrow_mut(|wire| wire.capture = Some(Vec::new()));
        assert_eq!(fsd::write_at(HANDLE, OFFSET, &DATA), DATA.len() as isize);

        let wire = WIRE.with_borrow_mut(|wire| wire.capture.take().unwrap());
        let mut expected = b"FSD3".to_vec();
        expected.extend_from_slice(&(17u32 + DATA.len() as u32).to_le_bytes());
        expected.extend_from_slice(&0x0000_0007_0000_0002u64.to_le_bytes());
        expected.push(op::WRITE_AT);
        expected.extend_from_slice(&HANDLE.to_le_bytes());
        expected.extend_from_slice(&OFFSET.to_le_bytes());
        expected.extend_from_slice(&DATA);
        // FNV-1a over the base request above, including the final sequence.
        expected.extend_from_slice(&0x142bbdc7d9390176u64.to_le_bytes());
        assert!(
            wire == expected,
            "WRITE_AT wire bytes changed (private={private})"
        );

        if let Ok(value) = std::env::var("FSD_WRITE_BENCH_ITERS") {
            let iterations: usize = value.parse().unwrap();
            for _ in 0..1000 {
                assert_eq!(
                    fsd::write_at(HANDLE, OFFSET, black_box(&DATA)),
                    DATA.len() as isize
                );
            }
            for round in 0..7 {
                let start = Instant::now();
                for _ in 0..iterations {
                    assert_eq!(
                        fsd::write_at(HANDLE, OFFSET, black_box(&DATA)),
                        DATA.len() as isize
                    );
                }
                let ns = start.elapsed().as_nanos() as f64 / iterations as f64;
                eprintln!("WRITE_AT 4096 private={private} round={round} ns/op={ns:.1}");
            }
        }
    }
}
