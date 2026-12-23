//! C byte-stream adapter for the session foreground lease.
use absd_runtime::foreground::{
    self, Client, Error, InputKind, Refusal, TerminalInput, TransportError,
};
use absd_runtime::keyboard_wire::{KEY_BUDGET, TerminalMode};
use core::cell::RefCell;

struct State {
    client: Option<Client>,
    mode: Option<TerminalMode>,
    keys: [u8; KEY_BUDGET],
    queued: usize,
    ended: bool,
}

struct SingleThread(RefCell<State>);
// The C runtime has one thread. Only this module accesses this process state.
unsafe impl Sync for SingleThread {}
static STATE: SingleThread = SingleThread(RefCell::new(State {
    client: None,
    mode: None,
    keys: [0; KEY_BUDGET],
    queued: 0,
    ended: false,
}));

fn error_code(error: Error) -> i64 {
    match error {
        Error::Unavailable => -38,
        Error::Refused(Refusal::PendingInput | Refusal::Busy) => -16,
        Error::Refused(Refusal::NonTerminal) => -25,
        Error::Refused(Refusal::Unavailable) => -38,
        Error::Refused(Refusal::Stale) => -116,
        Error::Refused(_) => -1,
        Error::Unknown(TransportError::Io(code)) => code,
        Error::Unknown(TransportError::Closed) => -32,
        Error::Unknown(TransportError::Timeout) => -110,
        Error::Unknown(TransportError::Protocol(_)) => -74,
    }
}

fn run(operation: impl FnOnce(&mut State) -> Result<i64, Error>) -> i64 {
    let mut state = STATE.0.borrow_mut();
    match operation(&mut state) {
        Ok(result) => result,
        Err(error) => {
            if matches!(error, Error::Unknown(_)) {
                state.client.take();
                state.queued = 0;
                // Do not fall back to cooked input after an unknown cut.
                state.ended = true;
            }
            error_code(error)
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __absd_c_terminal_roles() -> u32 {
    foreground::provenance().ok().flatten().map_or(0, |p| {
        u32::from(p.stdin == InputKind::Terminal)
            | (u32::from(p.stdout_terminal) << 1)
            | (u32::from(p.stderr_terminal) << 2)
    })
}

// -1 restores cooked input; other values are the validated terminal wire flags.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_c_terminal_mode(flags: i32) -> i64 {
    let requested = match flags {
        -1 => None,
        0..=15 => TerminalMode::decode(flags as u8).ok(),
        _ => return -22,
    };
    run(|state| {
        if state.ended {
            return Err(Error::Unknown(TransportError::Closed));
        }
        if state.mode == requested {
            return Ok(0);
        }
        if let Some(mode) = requested {
            let client = match state.client.as_mut() {
                Some(client) => client,
                None => state.client.insert(Client::connect()?),
            };
            if state.mode.is_some() {
                let keys = &mut state.keys;
                let queued = &mut state.queued;
                // The wire budget fits in the cache when it starts empty.
                // Refuse repeated reconfiguration until cached keys are read.
                if *queued != 0 {
                    return Err(Error::Refused(Refusal::Busy));
                }
                client.configure_terminal(mode, |key| {
                    let end = *queued + key.length;
                    let Some(slot) = keys.get_mut(*queued..end) else {
                        return false;
                    };
                    slot.copy_from_slice(key.as_bytes());
                    *queued = end;
                    true
                })?;
            } else {
                client.acquire_terminal(mode)?;
            }
        } else {
            state.client.as_mut().ok_or(Error::Unavailable)?.release()?;
            state.queued = 0;
        }
        state.mode = requested;
        Ok(0)
    })
}

// Positive is readable data, 0 is an empty live stream, 2 is terminal EOF.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_c_wait_input(timeout: u64) -> i64 {
    run(|state| {
        if state.queued != 0 {
            return Ok(1);
        }
        if state.ended {
            return Ok(2);
        }
        if state.mode.is_none() {
            let (input, _) = absd_runtime::standard_stream_handles();
            if input == 0 {
                return Ok(2);
            }
            return match absd_runtime::wait_readable(&[input], timeout) {
                Ok(ready) => Ok(i64::from(ready != 0)),
                Err(-110) => Ok(0),
                Err(code) => Ok(code),
            };
        }
        let client = state.client.as_mut().ok_or(Error::Unavailable)?;
        match client.terminal_key_within(timeout, |handle, remaining| {
            absd_runtime::wait_readable(&[handle], remaining)
        })? {
            TerminalInput::Idle => Ok(0),
            TerminalInput::End => {
                state.ended = true;
                Ok(2)
            }
            TerminalInput::Key(key) => {
                state.keys[..key.length].copy_from_slice(key.as_bytes());
                state.queued = key.length;
                Ok(1)
            }
        }
    })
}

/// Copy buffered terminal input; the C adapter has already waited for a key.
/// # Safety
/// The caller supplies a valid output buffer of length `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_c_take_terminal(out: *mut u8, len: usize) -> usize {
    let mut state = STATE.0.borrow_mut();
    let count = len.min(state.queued);
    if count != 0 {
        unsafe { core::ptr::copy_nonoverlapping(state.keys.as_ptr(), out, count) };
        let queued = state.queued;
        state.keys.copy_within(count..queued, 0);
        state.keys[queued - count..queued].fill(0);
        state.queued = queued - count;
    }
    count
}
