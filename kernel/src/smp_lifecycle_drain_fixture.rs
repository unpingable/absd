//! Lifecycle post-drain qualification observer; explicit test-init only.
use super::{
    DRAINED, EXPECTED_PID, EXPECTED_SLOT, MAX_STOP_FENCE_TICKS, STOP_ACK_BASE, STOP_OBSERVED_BASE,
    STOP_REQUEST_EPOCH, STOP_REQUEST_PID, STOP_REQUEST_SLOT, STOP_REQUEST_TICK, STOP_TRACE_COUNT,
    mapping_pin,
};
use crate::{ap, kernel_lock, sched, serial};
use core::sync::atomic::Ordering;

/// Called under BSP serialization after exact ACK and terminal drain, before
/// AP fixture state is reusable.  No process slot reference survives drain.
pub(crate) fn on_drain(token: ap::StopToken) {
    kernel_lock::assert_held(kernel_lock::BSP);
    assert_eq!(EXPECTED_PID.load(Ordering::Acquire), token.pid);
    assert_eq!(EXPECTED_SLOT.load(Ordering::Relaxed), token.slot);
    assert!(!mapping_pin(), "mapping continuation survived departure");
    assert_eq!(STOP_REQUEST_PID.load(Ordering::Acquire), token.pid);
    assert_eq!(STOP_REQUEST_SLOT.load(Ordering::Relaxed), token.slot);
    assert_eq!(
        STOP_REQUEST_EPOCH.load(Ordering::Relaxed),
        token.claim.epoch
    );
    assert_eq!(
        ap::observed_count(),
        STOP_OBSERVED_BASE.load(Ordering::Relaxed) + 1,
        "AP stop was not observed exactly once"
    );
    assert_eq!(
        ap::ack_count(),
        STOP_ACK_BASE.load(Ordering::Relaxed) + 1,
        "AP departure was not acknowledged exactly once"
    );
    let requested = STOP_REQUEST_TICK.load(Ordering::Relaxed);
    let fence = sched::now();
    let latency = fence.checked_sub(requested).expect("stop tick reversed");
    MAX_STOP_FENCE_TICKS.fetch_max(latency, Ordering::AcqRel);
    serial::write("SMP STOP phase=departed-drained pid=");
    serial::decimal(token.pid);
    serial::write(" slot=");
    serial::decimal(token.slot as u64);
    serial::write(" epoch=");
    serial::decimal(token.claim.epoch);
    serial::write(" request_tick=");
    serial::decimal(requested);
    serial::write(" fence_tick=");
    serial::decimal(fence);
    serial::write(" latency_ticks=");
    serial::decimal(latency);
    serial::write(" observed=1 ack=1 drain=1\n");
    STOP_REQUEST_PID.store(0, Ordering::Release);
    EXPECTED_PID.store(0, Ordering::Release);
    EXPECTED_SLOT.store(usize::MAX, Ordering::Relaxed);
    DRAINED.fetch_add(1, Ordering::AcqRel);
    STOP_TRACE_COUNT.fetch_add(1, Ordering::AcqRel);
}
