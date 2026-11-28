extern crate alloc;

#[allow(dead_code)]
#[path = "../../runtime/src/fsd.rs"]
mod transport;
#[allow(dead_code)]
#[path = "../../runtime/src/fsd_escrow.rs"]
mod fsd_escrow;

#[allow(dead_code)]
#[path = "../../runtime/src/wire_kind.rs"]
mod wire_kind;

use std::sync::{Mutex, OnceLock};

fn transfers() -> &'static Mutex<Vec<(bool, u64, u64)>> {
    static VALUE: OnceLock<Mutex<Vec<(bool, u64, u64)>>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(Vec::new()))
}
fn sequence() -> &'static Mutex<u64> {
    static VALUE: OnceLock<Mutex<u64>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(0))
}
fn version_reply() -> &'static Mutex<bool> {
    static VALUE: OnceLock<Mutex<bool>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(true))
}
fn partial_write() -> &'static Mutex<bool> {
    static VALUE: OnceLock<Mutex<bool>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(false))
}
fn written() -> &'static Mutex<Vec<u8>> {
    static VALUE: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(Vec::new()))
}
fn timeout_reads() -> &'static Mutex<bool> {
    static VALUE: OnceLock<Mutex<bool>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(false))
}
fn ticks() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NOW: AtomicU64 = AtomicU64::new(10);
    NOW.fetch_add(1, Ordering::Relaxed)
}

fn reply() -> Vec<u8> {
    use absd_fsd::{proto::Frame, version};
    let seq = {
        let mut current = sequence().lock().unwrap();
        std::mem::replace(&mut *current, 0)
    };
    if *version_reply().lock().unwrap() {
        let mut reply = Frame::reply(0);
        reply.0.extend(version::encode(&version::compiled()));
        reply.finish_seq(seq)
    } else {
        Frame::reply(0).u64(0).finish_seq(seq)
    }
}

fn note_request(bytes: &[u8]) {
    let mut seq = sequence().lock().unwrap();
    if *seq == 0 && bytes.len() >= 16 {
        *seq = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    }
}

#[allow(dead_code)]
fn write_within(_handle: u64, bytes: &[u8], _budget: u64) -> Result<usize, i64> {
    note_request(bytes);
    Ok(bytes.len().min(256))
}

#[allow(dead_code)]
fn read_within(_handle: u64, bytes: &mut [u8], _budget: u64) -> Result<usize, i64> {
    let reply = reply();
    bytes[..reply.len()].copy_from_slice(&reply);
    Ok(reply.len())
}

unsafe fn __absd_std_stderr_write(_bytes: *const u8, _length: usize) -> i64 {
    panic!("not a refusal test")
}
fn __absd_std_exit(_status: i32) -> ! {
    panic!("not an exit test")
}

unsafe fn syscall3(number: u64, _handle: u64, record: u64, direction: u64) -> i64 {
    if number == 4 {
        return 7;
    }
    assert_eq!(number, 21, "bounded FSD I/O must use SYS_TRANSFER");
    let [address, length, budget]: [u64; 3] = unsafe { core::ptr::read(record as *const [u64; 3]) };
    assert!((1..=60000).contains(&budget));
    transfers()
        .lock()
        .unwrap()
        .push((direction == 1, length, budget));
    if direction == 1 {
        let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) };
        note_request(bytes);
        let accepted = if *partial_write().lock().unwrap() {
            *partial_write().lock().unwrap() = false;
            124
        } else {
            length
        };
        written()
            .lock()
            .unwrap()
            .extend_from_slice(&bytes[..accepted as usize]);
        accepted as i64
    } else {
        if *timeout_reads().lock().unwrap() {
            return -110;
        }
        let reply = reply();
        assert!(reply.len() <= length as usize);
        unsafe { core::ptr::copy_nonoverlapping(reply.as_ptr(), address as *mut u8, reply.len()) };
        reply.len() as i64
    }
}

#[test]
fn bounded_exchange_uses_fsd_sized_transfers_and_preserves_partial_progress() {
    use absd_fsd::proto::{op, Frame};
    transport::install(&[(17, 18)]);
    transport::check_server(0, false).unwrap();
    transfers().lock().unwrap().clear();
    *version_reply().lock().unwrap() = false;
    *partial_write().lock().unwrap() = true;
    written().lock().unwrap().clear();
    let payload: Vec<u8> = (0..1500)
        .map(|index| ((index * 37 + index / 251) % 256) as u8)
        .collect();
    let request = Frame::request(op::NOTICE).bytes(&payload).finish();
    let mut expected = request.clone();
    absd_fsd::proto::stamp_seq(&mut expected, 0x0000_0007_0000_0002);
    assert_eq!(
        transport::request_on_within(0, request, 77),
        Ok((0, vec![0; 8]))
    );
    assert_eq!(*written().lock().unwrap(), expected);
    let calls = transfers().lock().unwrap().clone();
    let writes: Vec<_> = calls.iter().filter(|(write, _, _)| *write).collect();
    let reads: Vec<_> = calls.iter().filter(|(write, _, _)| !*write).collect();
    assert!(
        writes.len() >= 3,
        "partial write must be retried: {calls:?}"
    );
    assert_eq!(writes[0].1, 1_024);
    assert_eq!(writes[1].1, 1_024);
    assert_eq!(reads[0].1, 1_024);
    assert!(calls.iter().all(|(_, _, budget)| (1..=77).contains(budget)));

    transfers().lock().unwrap().clear();
    *timeout_reads().lock().unwrap() = true;
    let request = Frame::request(op::NOTICE).bytes(b"deadline").finish();
    assert_eq!(transport::request_on_within(0, request, 77), Err(-110));
    assert!(transfers()
        .lock()
        .unwrap()
        .iter()
        .all(|(_, _, budget)| (1..=77).contains(budget)));
}
