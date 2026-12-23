//! Private, single-threaded DOSBox bridge to the managed graphics client.
use alloc::boxed::Box;
use core::ptr;
use core::slice;

use absd_runtime::{fsd, graphics::Session};

#[repr(C)]
struct Display {
    session: *mut Session,
    width: u32,
    height: u32,
}

#[repr(C)]
struct Key {
    usage: u16,
    pressed: u8,
    modifiers: u8,
}

#[unsafe(no_mangle)]
extern "C" fn absd_dos_storage_ready() -> i32 {
    if !absd_runtime::dosbox_startup_allowed() {
        return -1;
    }
    match fsd::mounts() {
        Ok(mounts) => i32::from(matches!(
            mounts.as_slice(),
            [mount] if mount.path == b"/home/operator/doom-dos" && mount.writable
        )),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
extern "C" fn absd_dos_refusal_text() -> *const u8 {
    absd_runtime::dosbox_startup_roles()
}

// C++ passes a writable, aligned Display, then retains its unique Session
// pointer until SDL video shuts down. It never calls the session concurrently.
#[unsafe(no_mangle)]
unsafe extern "C" fn absd_dos_graphics_open(out: *mut Display) -> i32 {
    match Session::connect() {
        Ok(session) => {
            let (width, height) = session.size();
            unsafe {
                out.write(Display {
                    session: Box::into_raw(Box::new(session)),
                    width,
                    height,
                });
            }
            0
        }
        Err(stop) => stop.status(),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn absd_dos_graphics_close(session: *mut Session) {
    unsafe { drop(Box::from_raw(session)) };
}

#[unsafe(no_mangle)]
unsafe extern "C" fn absd_dos_graphics_present(
    session: *mut Session,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    pixels: *const u32,
) -> i32 {
    let len = u64::from(width) * u64::from(height);
    if !(1..=16_384).contains(&len) || pixels.is_null() {
        return 2;
    }
    // SDL fills this many aligned u32s in its separate presentation buffer.
    let pixels = unsafe { slice::from_raw_parts(pixels, len as usize) };
    match unsafe { &mut *session }.present(x, y, width, height, pixels) {
        Ok(()) => 0,
        Err(stop) => stop.status(),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn absd_dos_graphics_try_key(session: *mut Session, out: *mut Key) -> i32 {
    match unsafe { &mut *session }.try_key() {
        Ok(None) => 0,
        Ok(Some(key)) => {
            unsafe {
                ptr::write(
                    out,
                    Key {
                        usage: key.usage,
                        pressed: u8::from(key.pressed),
                        modifiers: key.modifiers,
                    },
                );
            }
            1
        }
        Err(stop) => -stop.status(),
    }
}
