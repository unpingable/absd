//! Foreground PCM shares the display writer and its revocation boundary.
use super::*;
#[cfg(feature = "native-pcm-experiment")]
use crate::virtio_sound as fixture;
use absd_kernel::handle::HandleTable;
use absd_kernel::pcm_output::{Error, FOREGROUND};
use absd_kernel::syscall::{
    ERROR_AGAIN, ERROR_NO_DEVICE, ERROR_STALE, SYS_PCM_READY, SYS_PCM_SUBMIT,
};
#[cfg(feature = "native-pcm-experiment")]
static mut OPENED: bool = false;
#[cfg(feature = "native-pcm-experiment")]
static mut WRITERS: usize = 0;
#[cfg(feature = "native-pcm-experiment")]
pub(super) unsafe fn retain(rights: u32) {
    if rights & RIGHT_WRITE != 0 {
        unsafe {
            WRITERS += 1;
        }
    }
}
#[cfg(feature = "native-pcm-experiment")]
pub(super) unsafe fn release(rights: u32) {
    if rights & RIGHT_WRITE != 0 {
        unsafe {
            assert!(WRITERS > 0);
            WRITERS -= 1;
            if WRITERS == 0 {
                fixture::cancel();
            }
        }
    }
}
fn error(e: Error) -> i64 {
    match e {
        Error::Full => ERROR_AGAIN,
        Error::Invalid => ERROR_INVALID,
        Error::Absent => ERROR_NO_DEVICE,
        Error::Retired => ERROR_STALE,
        _ => ERROR_IO,
    }
}
pub(super) unsafe fn call(
    current: usize,
    number: u64,
    writer: u64,
    address: u64,
    bytes: u64,
) -> i64 {
    let process = &unsafe { table() }.entries[current];
    #[cfg(feature = "native-pcm-experiment")]
    if matches!(number, 0x7fe0 | 0x7fe3)
        || process
            .handles
            .lookup(writer)
            .is_ok_and(|entry| entry.object == Object::Playback)
    {
        return unsafe { fixture_call(current, number, writer, address, bytes) };
    }

    // The supervisor can inspect the device with its permit. This branch
    // cannot start the stream and never authorizes a data submission.
    if number == SYS_PCM_READY && address == 0 && matches!(bytes, 1 | 2) {
        let entry = match process.handles.lookup(writer) {
            Ok(entry) => entry,
            Err(code) => return unsafe { handle_error(code) },
        };
        if entry.object != Object::DisplayPermit {
            return ERROR_BAD_HANDLE;
        }
        if let Err(code) = entry.require(RIGHT_WRITE) {
            return unsafe { handle_error(code) };
        }
        return if bytes == 1 {
            FOREGROUND.ready().map_or_else(error, |()| 0)
        } else {
            FOREGROUND
                .underruns()
                .map_or(ERROR_NOT_IMPLEMENTED, |count| {
                    count.min(i64::MAX as u64) as i64
                })
        };
    }

    match number {
        SYS_PCM_READY if address == 0 && bytes == 0 => {
            match unsafe { display::state() }.playback_generation(&process.handles, writer) {
                Ok(_) => FOREGROUND.ready().map_or_else(error, |()| 0),
                Err(code) => code,
            }
        }
        SYS_PCM_SUBMIT if bytes <= 1920 => unsafe {
            submit_foreground(&process.handles, writer, bytes as usize, |pcm| {
                copy_from_user(&process.address_space, address, pcm).map_err(|_| ERROR_FAULT)
            })
        },
        _ => ERROR_INVALID,
    }
}

/// Common native and foreign-personality effect boundary. The writer belongs
/// to the current foreground job. The callback copies or converts one complete
/// period into kernel staging and reports failure before anything is queued.
///
/// The caller must hold the kernel lock on the BSP throughout this operation.
pub(crate) unsafe fn submit_foreground(
    handles: &HandleTable,
    writer: u64,
    bytes: usize,
    stage: impl FnOnce(&mut [u8]) -> Result<(), i64>,
) -> i64 {
    let generation = match unsafe { display::state() }.playback_generation(handles, writer) {
        Ok(generation) => generation,
        Err(code) => return code,
    };
    if !(4..=1920).contains(&bytes) || !bytes.is_multiple_of(4) {
        return ERROR_INVALID;
    }
    let mut staging = [0u8; 1920];
    let pcm = &mut staging[..bytes];
    if let Err(code) = stage(pcm) {
        return code;
    }
    FOREGROUND
        .submit_foreground(generation, pcm)
        .map_or_else(error, |()| bytes as i64)
}

#[cfg(feature = "native-pcm-experiment")]
unsafe fn fixture_call(current: usize, number: u64, a: u64, b: u64, c: u64) -> i64 {
    if number == 0x7fe0 {
        if a != 0 || b != 0 || c != 0 {
            return ERROR_INVALID;
        }
        if unsafe { table() }.entries[current].pid != 1 {
            return ERROR_RIGHTS;
        }
        if unsafe { OPENED } {
            return ERROR_AGAIN;
        }
        if let Err(e) = fixture::status() {
            return error(e);
        }
        match unsafe { table() }.entries[current]
            .handles
            .insert(Object::Playback, RIGHT_READ | RIGHT_WRITE)
        {
            Ok(h) => {
                unsafe {
                    OPENED = true;
                    retain(RIGHT_WRITE);
                }
                h as i64
            }
            Err(e) => unsafe { handle_error(e) },
        }
    } else {
        let found = match unsafe { table() }.entries[current].handles.lookup(a) {
            Ok(h) => h,
            Err(e) => return unsafe { handle_error(e) },
        };
        if found.object != Object::Playback {
            return unsafe { handle_error(HandleError::Invalid) };
        }
        if let Err(e) = found.require(if number == 0x7fe2 {
            RIGHT_READ
        } else {
            RIGHT_WRITE
        }) {
            return unsafe { handle_error(e) };
        }
        let space = unsafe { table() }.entries[current].address_space;
        match number {
            0x7fe1 => {
                if c == 0 || c > 1920 || !c.is_multiple_of(4) {
                    return ERROR_INVALID;
                }
                let mut bytes = [0u8; 1920];
                if unsafe { copy_from_user(&space, b, &mut bytes[..c as usize]) }.is_err() {
                    return ERROR_FAULT;
                }
                match fixture::submit(&bytes[..c as usize]) {
                    Ok(()) => c as i64,
                    Err(e) => error(e),
                }
            }
            0x7fe2 => {
                if c != 48 {
                    return ERROR_INVALID;
                }
                // Validate before polling or changing device-visible state.
                if unsafe { absd_kernel::user_memory::check_user_range(&space, b, 48, true) }
                    .is_err()
                {
                    return ERROR_FAULT;
                }
                let s = match fixture::status() {
                    Ok(s) => s,
                    Err(e) => return error(e),
                };
                let words = [
                    1u64,
                    48000 | (2 << 32) | (16 << 40),
                    s.submitted_frames,
                    s.completed_frames,
                    s.pending as u64,
                    s.latency_bytes as u64 | ((s.running as u64) << 32) | ((s.failed as u64) << 33),
                ];
                let mut bytes = [0u8; 48];
                for (i, w) in words.iter().enumerate() {
                    bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
                }
                if unsafe { copy_to_user(&space, b, &bytes) }.is_err() {
                    ERROR_FAULT
                } else {
                    0
                }
            }
            0x7fe3 => {
                if b != 0 || c != 0 {
                    return ERROR_INVALID;
                }
                match fixture::stop() {
                    Ok(()) => 0,
                    Err(e) => error(e),
                }
            }
            _ => ERROR_INVALID,
        }
    }
}
