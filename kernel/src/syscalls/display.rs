use super::*;
use absd_kernel::display::DisplayState;
#[cfg(feature = "mwm-experiment")]
use absd_kernel::display::default_geometry;
use absd_kernel::user_memory::{check_user_range, copy_from_user, copy_to_user};

static mut STATE: DisplayState = DisplayState::new_const();
#[cfg(feature = "mwm-experiment")]
static mut FAULT_ALLOWED: bool = false;

pub(super) unsafe fn state() -> &'static mut DisplayState {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

pub(super) unsafe fn retire(generation: u64, forced: bool) {
    let Some(clear) = unsafe { state() }.retire(generation) else {
        return;
    };
    #[cfg(target_arch = "x86_64")]
    absd_kernel::pcm_output::FOREGROUND.retire_foreground(generation, forced);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = forced;
    if clear {
        crate::framebuffer::clear_display();
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn pointer_generation() -> u64 {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    unsafe { state().pointer_generation() }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn pointer_report(generation: u64, event: absd_kernel::display::PointerEvent) {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    unsafe { state().pointer_report(generation, event) };
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn pointer_motion(generation: u64, event: absd_kernel::display::PointerEvent) {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    unsafe { state().pointer_motion(generation, event) };
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn pointer_lost() {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    unsafe { state().pointer_lost() };
}

#[cfg(feature = "mwm-experiment")]
pub fn set_fault_allowed(allowed: bool) {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(FAULT_ALLOWED), allowed);
    }
}

#[cfg(feature = "mwm-experiment")]
fn fault_allowed() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(FAULT_ALLOWED)) }
}

fn pointer_sources() -> i64 {
    #[cfg(target_arch = "x86_64")]
    return i64::from(crate::ps2_keyboard::pointer_status())
        | (i64::from(crate::xhci::pointer_status()) << 1);
    #[cfg(not(target_arch = "x86_64"))]
    0
}

fn effect_result(result: Result<(), i64>) -> i64 {
    match result {
        Ok(()) => 0,
        Err(error) => error,
    }
}

pub(super) unsafe fn call(current: usize, number: u64, a: u64, b: u64, c: u64) -> i64 {
    let table = unsafe { table() };
    let space = table.entries[current].address_space;
    match number {
        #[cfg(feature = "mwm-experiment")]
        0x7fd0 => {
            if a != 0 || b != 0 || c != 0 {
                return ERROR_INVALID;
            }
            let ready = crate::framebuffer::summary()
                .is_some_and(|summary| summary.geometry == default_geometry());
            match unsafe {
                state().open(
                    &mut table.entries[current].handles,
                    table.entries[current].pid,
                    ready,
                )
            } {
                Ok(handle) => {
                    crate::framebuffer::clear_display();
                    handle as i64
                }
                Err(error) => error,
            }
        }
        0x7fd1 => {
            if c != 0 {
                return ERROR_INVALID;
            }
            let record = match unsafe { state().info(&table.entries[current].handles, a) } {
                Ok(record) => record,
                Err(error) => return error,
            };
            if unsafe { copy_to_user(&space, b, &record) }.is_err() {
                return ERROR_FAULT;
            }
            0
        }
        0x7fd2 => {
            let mut snapshot = [0u8; 48];
            if unsafe { copy_from_user(&space, b, &mut snapshot) }.is_err() {
                return ERROR_FAULT;
            }
            let request = match absd_kernel::display::request_snapshot(&snapshot) {
                Ok(request) => request,
                Err(error) => return error,
            };
            effect_result(unsafe {
                state().present(
                    &table.entries[current].handles,
                    a,
                    request,
                    crate::framebuffer::write_rect,
                    |length| check_user_range(&space, c, length, false),
                    |destination| copy_from_user(&space, c, destination),
                )
            })
        }
        #[cfg(feature = "mwm-experiment")]
        0x7fd3 => {
            let result = unsafe { state().mask(&table.entries[current].handles, a, b, c) };
            if result.is_ok() {
                crate::framebuffer::clear_display();
            }
            effect_result(result)
        }
        #[cfg(feature = "mwm-experiment")]
        0x7fd4 => effect_result(unsafe {
            state().console_restore(&table.entries[current].handles, a, b, c)
        }),
        #[cfg(feature = "mwm-experiment")]
        0x7fdf => {
            if c != 0 {
                return ERROR_INVALID;
            }
            if let Err(error) = unsafe {
                state().fault_fixture(
                    &table.entries[current].handles,
                    a,
                    b,
                    fault_allowed(),
                    !crate::framebuffer::drawing_active(),
                )
            } {
                return error;
            }
            unsafe { crate::trigger_page_fault() };
            0
        }
        0x7fd6 if c == 0 => match unsafe {
            state().try_pointer(
                &table.entries[current].handles,
                a,
                table.entries[current].pid,
                pointer_sources() != 0,
                |event| copy_to_user(&space, b, event).is_ok(),
            )
        } {
            Ok(poll) => poll as i64,
            Err(error) => error,
        },
        0x7fd6 if a == 0 && b == 0 && c == 1 => pointer_sources(),
        #[cfg(target_arch = "x86_64")]
        0x7fd6 if a == 0 && b == 0 && c == 2 => {
            crate::ps2_keyboard::pointer_resyncs().unwrap_or(absd_kernel::syscall::ERROR_NOT_FOUND)
        }
        0x7fd5 if b == 3 && c != 0 => {
            let parent = &table.entries[current];
            let Some(child) = table.slot_of(c).map(|slot| &table.entries[slot]) else {
                return ERROR_RIGHTS;
            };
            if child.parent != parent.pid
                || !matches!(
                    child.state,
                    ProcessState::Runnable | ProcessState::Running | ProcessState::Waiting
                )
            {
                return ERROR_RIGHTS;
            }
            let generation = match unsafe { state().control(&parent.handles, a) } {
                Ok(generation) => generation,
                Err(error) => return error,
            };
            if !child
                .handles
                .holds_with(Object::Display(generation), RIGHT_READ | RIGHT_WRITE)
            {
                return ERROR_RIGHTS;
            }
            if unsafe { state().active } {
                return absd_kernel::syscall::ERROR_AGAIN;
            }
            #[cfg(target_arch = "x86_64")]
            if let Err(error) = crate::ps2_keyboard::pointer_boundary() {
                return error;
            }
            let result = unsafe { state().activate_for(&parent.handles, a, c) };
            if result.is_ok() {
                crate::framebuffer::clear_display();
            }
            effect_result(result)
        }
        // ABI v1: public read-only cell geometry, columns then rows.
        absd_kernel::syscall::SYS_CONSOLE_CELL_SIZE if a == 1 && b == 0 && c == 0 => {
            crate::framebuffer::terminal_size().map_or(-19, |(columns, rows)| {
                i64::from(u32::from(columns) | (u32::from(rows) << 16))
            })
        }
        absd_kernel::syscall::SYS_CONSOLE_CELL_SIZE => ERROR_INVALID,
        0x7fd5 if c == 0 => {
            let process = &mut table.entries[current];
            let result = match b {
                0 if a == 0
                    && absd_kernel::kernel_log::root_init_role(
                        process.pid,
                        process.parent,
                        process.program,
                    ) =>
                {
                    process
                        .handles
                        .insert(Object::DisplayPermit, RIGHT_WRITE)
                        .map_err(|error| unsafe { handle_error(error) })
                }
                0 => Err(ERROR_RIGHTS),
                1 => unsafe {
                    state().reserve(
                        &mut process.handles,
                        a,
                        crate::framebuffer::summary().map(|screen| screen.geometry),
                    )
                },
                2 => unsafe { state().grant_writer(&mut process.handles, a) },
                3 => match unsafe { state().activate(&process.handles, a) } {
                    Ok(()) => {
                        crate::framebuffer::clear_display();
                        Ok(0)
                    }
                    Err(error) => Err(error),
                },
                _ => Err(ERROR_INVALID),
            };
            result.map_or_else(|error| error, |handle| handle as i64)
        }
        0x7fd5 if b == 4 => {
            let handles = &table.entries[current].handles;
            let generation = match unsafe { state() }.control(handles, a) {
                Ok(generation) => generation,
                Err(error) => return error,
            };
            let events = match handles.lookup(c) {
                Ok(events) => events,
                Err(error) => return unsafe { handle_error(error) },
            };
            let Object::Pipe(id) = events.object else {
                return ERROR_BAD_HANDLE;
            };
            if events.rights != RIGHT_WRITE || !unsafe { pipes() }.discard_foreground_input(id) {
                return ERROR_RIGHTS;
            }
            // Both handles were checked under the kernel lock. No pipe
            // read or display present can interleave with these closes.
            unsafe { retire(generation, true) };
            let retired = unsafe { syscall_close(current, a) };
            let closed = unsafe { syscall_close(current, c) };
            if retired == 0 && closed == 0 && option_env!("ABSD_FOREGROUND_GRAPHICS") == Some("1") {
                serial::record_only(|| serial::write("FOREGROUND DISPLAY AND INPUT REVOKED\n"));
            }
            if retired != 0 { retired } else { closed }
        }
        0x7fd5 => ERROR_INVALID,
        _ => ERROR_NOT_IMPLEMENTED,
    }
}
