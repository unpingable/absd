//! C consumer of the existing supervised foreground key endpoint.
use crate::foreground::{Client, DataIntent, Error, InputKind, Refusal, TransportError};
use crate::keyboard_wire::MAX_KEY_BYTES;
use core::cell::RefCell;

struct State(RefCell<Option<Client>>);
// The C kit has one process thread and one claimable foreground endpoint.
unsafe impl Sync for State {}
static STATE: State = State(RefCell::new(None));

fn operation(run: impl FnOnce(&mut Option<Client>) -> Result<i64, Error>) -> i64 {
    let mut state = STATE.0.borrow_mut();
    match run(&mut state) {
        Ok(result) => result,
        Err(Error::Unavailable) => -38,
        Err(Error::Refused(reason)) => match reason {
            Refusal::PendingInput | Refusal::Busy => -16,
            Refusal::NonTerminal => -95,
            Refusal::Unavailable => -38,
            Refusal::Stale => -116,
            Refusal::DataInput | Refusal::IntentUnresolved | Refusal::Ineligible => -1,
        },
        Err(Error::Unknown(error)) => {
            // Unknown transitions cannot be retried as though the same
            // mode still held. Endpoint closure leaves recovery to the owner.
            state.take();
            match error {
                TransportError::Io(code) => code,
                TransportError::Closed => -32,
                TransportError::Timeout => -110,
                TransportError::Protocol(_) => -74,
            }
        }
    }
}

fn active(state: &mut Option<Client>) -> Result<&mut Client, Error> {
    state
        .as_mut()
        .filter(|client| client.lease().is_some())
        .ok_or(Error::Unavailable)
}

/// Enter only for owner-attested terminal stdin and stdout. Once admitted,
/// this C program has declared that it will not read data from terminal stdin.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_foreground_enter() -> i64 {
    operation(|state| {
        let client = match state {
            Some(client) => client,
            None => {
                let client = Client::connect()?;
                let origin = client.provenance();
                if origin.stdin != InputKind::Terminal || !origin.stdout_terminal {
                    return Err(Error::Refused(Refusal::NonTerminal));
                }
                state.insert(client)
            }
        };
        client.acquire(DataIntent::Unused)?;
        Ok(0)
    })
}

/// Wait for one complete foreground key payload.
///
/// # Safety
/// A non-null `bytes` must be writable for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_foreground_read(bytes: *mut u8, capacity: usize) -> i64 {
    if bytes.is_null() {
        return -14;
    }
    if capacity < MAX_KEY_BYTES {
        return -22;
    }
    operation(|state| {
        let key = active(state)?
            .next_key()?
            .ok_or(Error::Unknown(TransportError::Closed))?;
        let bytes_read = key.as_bytes();
        unsafe { core::ptr::copy_nonoverlapping(bytes_read.as_ptr(), bytes, bytes_read.len()) };
        Ok(bytes_read.len() as i64)
    })
}

/// Report success only after the original supervisor acknowledges restoration.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_foreground_restore() -> i64 {
    operation(|state| {
        active(state)?.release()?;
        Ok(0)
    })
}
