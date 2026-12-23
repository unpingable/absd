use std::cell::{Cell, RefCell};
use std::fmt::{Arguments, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};

struct Serial;
impl Write for Serial {
    fn write_str(&mut self, _: &str) -> std::fmt::Result {
        Ok(())
    }
}
fn fence() {}

fn refuse(stage: &str, reason: Arguments<'_>) -> ! {
    panic!("{stage} {reason}");
}

struct Edu {
    calls: Cell<usize>,
    fail_at: usize,
    buffer: RefCell<[u8; 64]>,
    target: u64,
    source: u64,
    snapshot: Cell<Option<([u8; 64], [u8; 64])>>,
}

impl Edu {
    fn dma(&self, address: u64, bytes: usize, to_ram: bool) -> bool {
        assert_eq!(bytes, 64);
        let call = self.calls.get() + 1;
        self.calls.set(call);
        assert!(call <= self.fail_at, "issued another EDU command after timeout");
        if call == self.fail_at {
            let source = unsafe { (self.source as *const [u8; 64]).read() };
            let target = unsafe { (self.target as *const [u8; 64]).read() };
            self.snapshot.set(Some((source, target)));
            return false;
        }
        if !to_ram {
            *self.buffer.borrow_mut() = unsafe { (address as *const [u8; 64]).read() };
        } else if address == self.target {
            unsafe { (address as *mut [u8; 64]).write(*self.buffer.borrow()) };
        }
        true
    }
}

fn selfcheck(edu: &Edu, source: u64, target_page: u64, canary: u64) -> bool {
    // SELFCHECK
    ok
}

fn lifetime_commands(edu: &Edu, source: u64, target: u64, old_target: u64) -> (bool, bool) {
    let pattern = |seed: u8| -> [u8; 64] { core::array::from_fn(|i| seed ^ (i as u8)) };
    let set2_ok;
    let old_intact;
    // LIFETIME
    (set2_ok, old_intact)
}

#[test]
fn lifetime_check_refuses_before_another_dma_after_expiry() {
    for fail_at in 1..=4 {
        let mut source: [u8; 64] = core::array::from_fn(|i| 0x3c ^ i as u8);
        let mut target = [0u8; 64];
        let mut old = [0x77u8; 64];
        let source_address = source.as_mut_ptr() as u64;
        let target_address = target.as_mut_ptr() as u64;
        let old_address = old.as_mut_ptr() as u64;
        let edu = Edu {
            calls: Cell::new(0),
            fail_at,
            buffer: RefCell::new([0; 64]),
            source: source_address,
            target: target_address,
            snapshot: Cell::new(None),
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            lifetime_commands(&edu, source_address, target_address, old_address)
        }));
        if fail_at == 4 {
            assert_eq!(result.unwrap(), (true, true));
            continue;
        }
        let error = result.expect_err("qualification continued after lifetime DMA expired");
        let reason = error.downcast_ref::<String>().expect("expected a device refusal");
        assert!(
            reason.contains("reason=edu-dma-timeout phase=lifetime"),
            "unexpected outcome at command {fail_at}: {reason}"
        );
        assert_eq!(edu.calls.get(), fail_at);
        assert_eq!(edu.snapshot.get().unwrap(), (source, target));
        assert_eq!(old, [0x77; 64]);
    }
}

#[test]
fn timeout_stops_the_sequence_and_preserves_the_buffers() {
    for fail_at in 1..=7 {
        let mut source = [0u8; 64];
        let mut target = [0u8; 64];
        let mut canary = [0u8; 64];
        let source_address = source.as_mut_ptr() as u64;
        let target_page = target.as_mut_ptr() as u64;
        let edu = Edu {
            calls: Cell::new(0),
            fail_at,
            buffer: RefCell::new([0; 64]),
            source: source_address,
            target: target_page,
            snapshot: Cell::new(None),
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            selfcheck(&edu, source_address, target_page, canary.as_mut_ptr() as u64)
        }));
        if fail_at == 7 {
            assert!(result.unwrap());
            assert_eq!(edu.calls.get(), 6);
            continue;
        }
        let error = result.expect_err("timeout did not terminate the EDU self-check");
        let reason = error.downcast_ref::<String>().expect("expected a device refusal");
        assert!(
            reason.starts_with("device reason=edu-dma-timeout"),
            "unexpected outcome at command {fail_at}: {reason}"
        );
        assert_eq!(edu.calls.get(), fail_at);
        assert_eq!(edu.snapshot.get().unwrap(), (source, target));
        assert_eq!(canary, [0xcc; 64]);
    }
}
