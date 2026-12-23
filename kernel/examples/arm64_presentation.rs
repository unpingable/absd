//! Host exercise of the actual ARM UART backend; no emulated hardware claim.
use absd_kernel::{
    console_presentation::RequestError,
    handle::{HandleTable, Object, RIGHT_WRITE},
    serial_tx::{CAPACITY, ORDERLY_POLLS},
};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[allow(dead_code)]
#[path = "../src/arch/aarch64/serial.rs"]
mod serial;
mod sched {
    pub fn now() -> u64 {
        42
    }
}
mod cpu {
    pub fn id() -> u8 {
        0
    }
    pub fn is_bootstrap_processor() -> bool {
        true
    }
}
mod kernel_lock {
    pub fn owner() -> Option<u8> {
        None
    }
    pub fn active() -> bool {
        false
    }
}
static UART: Mutex<Vec<u8>> = Mutex::new(Vec::new());
/// The console's status: false is a stalled consumer (PL011 FR.TXFF set).
static READY: AtomicBool = AtomicBool::new(true);
static READS: AtomicU64 = AtomicU64::new(0);
fn uart_ready() -> bool {
    READS.fetch_add(1, Ordering::Relaxed);
    READY.load(Ordering::Relaxed)
}
fn uart_write(byte: u8) {
    assert!(
        READY.load(Ordering::Relaxed),
        "byte written while the UART was full"
    );
    UART.lock().unwrap().push(byte);
}
fn number(value: u64) {
    serial::write(&value.to_string());
}
fn reads() -> u64 {
    READS.load(Ordering::Relaxed)
}
fn main() {
    let mut handles = HandleTable::new(1);
    let console = handles.insert(Object::Console, RIGHT_WRITE).unwrap();
    let init = absd_abi::program::INIT as usize;
    let parent = absd_kernel::process::KERNEL_PARENT;
    assert_eq!(
        serial::presentation_request(1, parent, init, &handles, console, 1, 0),
        Err(RequestError::Unsupported)
    );
    assert_eq!(
        serial::presentation_request(1, parent, init, &handles, console, 0, 0),
        Err(RequestError::Unsupported)
    );
    assert_eq!(
        serial::presentation_request(2, parent, init, &handles, console, 1, 0),
        Err(RequestError::Rights)
    );
    for mode in [2, 3] {
        assert_eq!(
            serial::presentation_request(1, parent, init, &handles, console, mode, 0),
            Err(RequestError::Unsupported)
        );
    }
    assert_eq!(
        serial::presentation_request(1, parent, init, &handles, console, 4, 0),
        Err(RequestError::Invalid)
    );
    assert!(matches!(
        serial::presentation_request(1, parent, init, &handles, 0, 1, 0),
        Err(RequestError::Handle(_))
    ));
    serial::write("before");
    serial::presenter_ended(1, parent, init);
    serial::write(" after\n");
    assert_eq!(*UART.lock().unwrap(), b"before after\n");
    UART.lock().unwrap().clear();

    // A stalled consumer: each byte costs at most two status reads, never a
    // spin; the bounded queue keeps the first CAPACITY bytes and counts the rest.
    READY.store(false, Ordering::Relaxed);
    let flood = 20_000;
    let before = reads();
    serial::write(&"x".repeat(flood));
    assert!(
        reads() - before <= 2 * flood as u64,
        "{} reads",
        reads() - before
    );
    assert_eq!(serial::tx_dropped(), (flood - CAPACITY) as u64);
    assert!(UART.lock().unwrap().is_empty());
    // Recovery: the scheduler pump drains the queue in order without new output.
    READY.store(true, Ordering::Relaxed);
    serial::pump();
    assert_eq!(*UART.lock().unwrap(), vec![b'x'; CAPACITY]);
    UART.lock().unwrap().clear();
    serial::finish_output();
    assert_eq!(
        serial::tx_dropped(),
        (flood - CAPACITY) as u64,
        "an ordinary flush loses nothing"
    );

    // An orderly end with the consumer stalled again spends only the orderly
    // budget, counts what it abandons, and its loss line is lost too.
    READY.store(false, Ordering::Relaxed);
    serial::write("tail\n");
    let before = reads();
    serial::end_output();
    let spent = reads() - before;
    assert!(
        (ORDERLY_POLLS as u64..ORDERLY_POLLS as u64 + 200).contains(&spent),
        "{spent} reads"
    );
    let lost = (flood - CAPACITY + 5) as u64;
    let line = format!("ARM SERIAL TX LOST bytes={lost}\n");
    assert_eq!(serial::tx_dropped(), lost + line.len() as u64);
    assert!(UART.lock().unwrap().is_empty());
    println!(
        "ARM presentation: valid requests refuse; authority/argument checks and UART output retained; \
         stalled UART bounded, loss counted, orderly end within its budget"
    );
}
