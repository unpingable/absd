//! Single atomic pipe attempts for a shared service loop. No wait or retry.
/// The kernel's largest pipe transfer (`MAX_TRANSFER`); a caller that wants
/// smaller attempts passes a shorter slice.
pub const MAX_BYTES: usize = 1_024;
const SYS_TRANSFER: u64 = 21;

/// Refuse kernels that cannot provide the non-waiting transfer contract.
pub fn require() -> Result<(), i64> {
    match unsafe { crate::syscall3(SYS_TRANSFER, 0, 0, 4) } {
        0x504f4c4c0001 => Ok(()),
        error if error < 0 => Err(error),
        _ => Err(-38),
    }
}
fn finish(result: i64, length: usize) -> Result<usize, i64> {
    if result < 0 {
        Err(result)
    } else if result as u64 > length as u64 {
        Err(-5)
    } else {
        Ok(result as usize)
    }
}
/// Read available bytes, EOF, or EAGAIN; perform exactly one pipe poll.
pub fn read(handle: u64, bytes: &mut [u8]) -> Result<usize, i64> {
    let length = bytes.len().min(MAX_BYTES);
    if length == 0 {
        return Err(-22);
    }
    let record = [bytes.as_mut_ptr() as u64, length as u64, 0];
    finish(
        unsafe { crate::syscall3(SYS_TRANSFER, handle, record.as_ptr() as u64, 2) },
        length,
    )
}
/// Write available space, EPIPE, or EAGAIN; perform exactly one pipe poll.
pub fn write(handle: u64, bytes: &[u8]) -> Result<usize, i64> {
    let length = bytes.len().min(MAX_BYTES);
    if length == 0 {
        return Err(-22);
    }
    let record = [bytes.as_ptr() as u64, length as u64, 0];
    finish(
        unsafe { crate::syscall3(SYS_TRANSFER, handle, record.as_ptr() as u64, 3) },
        length,
    )
}
