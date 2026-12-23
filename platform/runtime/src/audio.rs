//! Playback through an active foreground graphical lease.
const SUBMIT: u64 = 0x7fe1;
const READY: u64 = 0x7fe2;
pub const FRAME_BYTES: usize = 4;
pub const MAX_BYTES: usize = 1920;

/// The hardware and custody are checked by the kernel on every call.
/// This value uses the writer selected by the graphical Session.
pub struct Playback {
    writer: u64,
}

impl Playback {
    /// Call after `graphics::Session::connect()` succeeds.
    pub fn current() -> Result<Self, i64> {
        let writer = crate::graphics::session_writer();
        if writer == 0 {
            return Err(-1);
        }
        let result = unsafe { crate::syscall3(READY, writer, 0, 0) };
        if result < 0 {
            return Err(result);
        }
        Ok(Self { writer })
    }

    /// Submit whole S16_LE stereo frames at 48 kHz. A full queue returns -11.
    pub fn submit(&self, pcm: &[u8]) -> Result<(), i64> {
        let result = self.submit_address(pcm.as_ptr() as u64, pcm.len());
        if result < 0 { Err(result) } else { Ok(()) }
    }

    fn submit_address(&self, address: u64, bytes: usize) -> i64 {
        if !(FRAME_BYTES..=MAX_BYTES).contains(&bytes) || !bytes.is_multiple_of(FRAME_BYTES) {
            return -22;
        }
        if self.writer != crate::graphics::session_writer() {
            return -116;
        }
        let result = unsafe { crate::syscall3(SUBMIT, self.writer, address, bytes as u64) };
        if result == bytes as i64 {
            0
        } else if result < 0 {
            result
        } else {
            -5
        }
    }
}

/// Inspect the device from a shell that has the foreground issuance permit.
#[doc(hidden)]
pub fn supervisor_device() -> Result<(), i64> {
    supervisor_query(1).map(|_| ())
}

/// Read the boot's HDA underrun count with the foreground issuance permit.
#[doc(hidden)]
pub fn supervisor_underruns() -> Result<u64, i64> {
    supervisor_query(2)
}

fn supervisor_query(selector: u64) -> Result<u64, i64> {
    let permit = crate::graphics::startup_handle();
    if permit == 0 {
        return Err(-1);
    }
    let result = unsafe { crate::syscall3(READY, permit, 0, selector) };
    if result < 0 { Err(result) } else { Ok(result as u64) }
}

#[unsafe(no_mangle)]
pub extern "C" fn absd_audio_available() -> i32 {
    i32::from(Playback::current().is_ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn absd_audio_submit(pcm: *const core::ffi::c_void, bytes: usize) -> i32 {
    // Pass the address through. The kernel validates and copies the full span
    // before publishing a TX descriptor, so Rust never dereferences it.
    let writer = crate::graphics::session_writer();
    if writer == 0 {
        return -1;
    }
    Playback { writer }.submit_address(pcm as u64, bytes) as i32
}
