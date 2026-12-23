// test host diagnostic source, installed only in the two measurement images.
const CLOSE: usize = 6;
const PREFIX: usize = 7;
const MINIMUM: usize = 16;
const OPEN_BODY_START: usize = 19;
const OPEN_FIRST_BEFORE: usize = 20;
const OPEN_FIRST_AFTER: usize = 21;
const OPEN_LAST_BEFORE: usize = 22;
const OPEN_LAST_AFTER: usize = 23;
const OPEN_BODY_END: usize = 24;
const IRQ_OFF: usize = 25;

#[unsafe(no_mangle)]
static mut MWM_TIMING: [[u64; 2]; 28] = [[0; 2]; 28];

struct Window {
    operation: usize,
    previous_before: u64,
    previous_after: u64,
    pulses: u64,
}
static mut WINDOW: Option<Window> = None;

pub fn tsc() -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        core::arch::asm!("lfence", "rdtsc", "lfence",
            out("eax") low, out("edx") high, options(nostack, preserves_flags));
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn assert_irq_off() {
    let flags: u64;
    unsafe {
        core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags));
    }
    assert_eq!(flags & (1 << 9), 0, "MWM timing boundary has IF set");
}

fn row(slot: usize) -> *mut [u64; 2] {
    unsafe { (&raw mut MWM_TIMING).cast::<[u64; 2]>().add(slot) }
}

fn record(slot: usize, cycles: u64) {
    unsafe {
        let [count, max] = row(slot).read_volatile();
        row(slot).write_volatile([count + 1, max.max(cycles)]);
    }
}

fn stamp(slot: usize, tsc: u64) {
    unsafe { row(slot).write_volatile([1, tsc]) };
}

// The native BSP trap frame has fifteen GPRs before RIP, CS and RFLAGS.
pub fn open_trap(frame: *const u64) {
    assert_eq!(
        crate::cpu::id(),
        crate::kernel_lock::BSP,
        "MWM open ran off BSP"
    );
    // The admitted desktop pins every user task to the BSP. Reject AP
    // modes outside that scheduler domain before accepting the TSC pair.
    assert!(
        crate::ap::online_aps_flushable(),
        "MWM timing needs BSP-only userspace"
    );
    let (cs, flags) = unsafe { (frame.add(16).read(), frame.add(17).read()) };
    assert!(
        cs & 3 == 3 && flags & (1 << 9) != 0,
        "MWM open needs ring-3 IF set"
    );
}

fn operation(slot: usize) -> Option<usize> {
    match slot {
        0 => Some(0),
        3 => Some(1),
        CLOSE => Some(2),
        _ => None,
    }
}

pub fn begin(slot: usize) -> u64 {
    assert_irq_off();
    let start = tsc();
    if let Some(operation) = operation(slot) {
        let window = &raw mut WINDOW;
        let window = unsafe { &mut *window };
        assert!(window.is_none());
        *window = Some(Window {
            operation,
            previous_before: start,
            previous_after: start,
            pulses: 0,
        });
    }
    if slot == 0 {
        stamp(OPEN_BODY_START, start);
    }
    start
}

// Each elapsed bound spans both adjacent STI/CLI boundaries. This
// includes recorder time between pulses and may include IRQ service.
#[allow(dead_code)]
pub fn pulse(before: u64, after: u64) {
    assert_irq_off();
    let window = &raw mut WINDOW;
    let window = unsafe { &mut *window };
    let window = window.as_mut().expect("display pulse outside a timed call");
    let bucket = PREFIX + window.operation * 3 + usize::from(window.pulses != 0);
    record(bucket, after - window.previous_before);
    // From the preceding post-CLI stamp (or body start) to this pre-STI
    // stamp, the display path keeps IF clear throughout.
    record(IRQ_OFF + window.operation, before - window.previous_after);
    if window.operation == 0 {
        if window.pulses == 0 {
            stamp(OPEN_FIRST_BEFORE, before);
            stamp(OPEN_FIRST_AFTER, after);
        }
        stamp(OPEN_LAST_BEFORE, before);
        stamp(OPEN_LAST_AFTER, after);
    }
    window.previous_before = before;
    window.previous_after = after;
    window.pulses += 1;
}

pub fn end(slot: usize, start: u64) {
    let end = tsc();
    assert_irq_off();
    let elapsed = end - start;
    record(slot, elapsed);
    if slot == 0 {
        stamp(OPEN_BODY_END, end);
    }
    if let Some(operation) = operation(slot) {
        let window = &raw mut WINDOW;
        let window = unsafe { (&mut *window).take().expect("missing display window") };
        assert_eq!(window.operation, operation);
        let bucket = PREFIX + operation * 3 + if window.pulses == 0 { 0 } else { 2 };
        record(bucket, end - window.previous_before);
        record(IRQ_OFF + operation, end - window.previous_after);
        unsafe {
            let minimum = row(MINIMUM + operation);
            let [count, min] = minimum.read_volatile();
            minimum.write_volatile([
                count + 1,
                if count == 0 {
                    elapsed
                } else {
                    min.min(elapsed)
                },
            ]);
        }
    }
}

pub fn clear(fill: impl FnOnce()) {
    let start = begin(5);
    fill();
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    end(5, start);
}

pub fn begin_close() -> u64 {
    begin(CLOSE)
}

pub fn end_close(start: u64) {
    end(CLOSE, start);
}
