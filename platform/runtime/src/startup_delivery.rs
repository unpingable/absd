//! Finite post-publication startup delivery. Failure never unpublishes a child.
const DELIVERY_TICKS: u64 = 5_000;
const MAX_TRANSFER: usize = 256;
const TIMEOUT: i64 = -110;

pub(crate) fn write(handle: u64, mut bytes: &[u8]) -> i64 {
    let Some(deadline) = crate::ticks().checked_add(DELIVERY_TICKS) else {
        return TIMEOUT;
    };
    while !bytes.is_empty() {
        let now = crate::ticks();
        if now >= deadline {
            return TIMEOUT;
        }
        let count = bytes.len().min(MAX_TRANSFER);
        let request = [bytes.as_ptr() as u64, count as u64, deadline - now];
        let written = unsafe { crate::syscall3(21, handle, request.as_ptr() as u64, 1) };
        if written < 0 {
            return written;
        }
        if written == 0 || written as u64 > count as u64 {
            return -5;
        }
        bytes = &bytes[written as usize..];
    }
    if crate::ticks() > deadline {
        TIMEOUT
    } else {
        0
    }
}
