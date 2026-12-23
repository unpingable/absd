//! Fallible bridge to the source-pinned getrandom RDRAND mechanism.
use core::fmt::{self, Write};
use core::mem::MaybeUninit;

struct Diagnostic;
impl Write for Diagnostic {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut bytes = text.as_bytes();
        while !bytes.is_empty() {
            let n = unsafe { crate::__absd_std_stderr_write(bytes.as_ptr(), bytes.len()) };
            if n <= 0 || n as usize > bytes.len() {
                return Err(fmt::Error);
            }
            bytes = &bytes[n as usize..];
        }
        Ok(())
    }
}

/// Zero means the entire request was filled; nonzero means failure, even if
/// part of the buffer was written. Only std's infallible adapter terminates.
///
/// # Safety
/// For nonzero length, bytes must name a valid, uniquely borrowed writable
/// buffer of length bytes. Zero length does not dereference the pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_random_fill(bytes: *mut u8, length: usize) -> i32 {
    let status = unsafe { __absd_random_fill(bytes, length) };
    if status != 0 {
        let error = Error(status as u16);
        let _ = writeln!(
            Diagnostic,
            "ABSD std random: {error}; aborting calling process"
        );
        return -1;
    }
    0
}

/// Returns zero only when every byte was initialized. On failure, callers
/// must discard the destination, which may have been partially written.
///
/// # Safety
/// A nonempty destination must be valid for writes and uniquely borrowed
/// for the duration of the call. Its bytes may be uninitialized.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn __absd_random_fill(bytes: *mut u8, length: usize) -> i32 {
    if length == 0 {
        return 0;
    }
    // SAFETY: the caller supplies the writable buffer. Using MaybeUninit
    // permits C destinations and getrandom::fill_uninit.
    let dest = unsafe { core::slice::from_raw_parts_mut(bytes.cast::<MaybeUninit<u8>>(), length) };
    backend::fill_inner(dest).map_or_else(|error| i32::from(error.0), |()| 0)
}

// Only module paths and cfg_if expansion differ from upstream; source
// correspondence is checked by test-std-random.py against the crate archive.
#[allow(dead_code)]
#[path = "../../vendor/getrandom-rdrand/backends/rdrand.rs"]
mod backend;

#[derive(Debug)]
pub(crate) struct Error(u16);
impl Error {
    const fn new_internal(code: u16) -> Self {
        Self(code)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            10 => "RDRAND output retries exhausted",
            11 => "RDRAND unavailable or initialization self-test failed",
            _ => "unexpected RDRAND backend error",
        })
    }
}

pub(crate) fn fill(bytes: &mut [u8]) -> Result<(), Error> {
    let status = unsafe { __absd_random_fill(bytes.as_mut_ptr(), bytes.len()) };
    if status == 0 {
        Ok(())
    } else {
        Err(Error(status as u16))
    }
}

mod util {
    use core::{mem::MaybeUninit, ptr};
    // The two helpers below are verbatim getrandom 0.4.3 util.rs functions.
    #[inline(always)]
    pub fn slice_as_uninit<T>(slice: &[T]) -> &[MaybeUninit<T>] {
        let ptr = ptr::from_ref(slice) as *const [MaybeUninit<T>];
        // SAFETY: `MaybeUninit<T>` is guaranteed to be layout-compatible with `T`.
        unsafe { &*ptr }
    }
    /// Truncates `u64` and returns the lower 32 bits as `u32`
    pub(crate) fn truncate(val: u64) -> u32 {
        u32::try_from(val & u64::from(u32::MAX)).expect("The higher 32 bits are masked")
    }
}
