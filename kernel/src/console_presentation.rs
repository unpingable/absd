//! Private physical-presentation ownership, separate from diagnostic retention.
use crate::handle::{HandleError, HandleTable, RIGHT_WRITE};

/// The producer chooses the audience independently of the text it writes.
#[derive(Clone, Copy)]
pub enum Output {
    User,
    Diagnostic,
}

impl Output {
    pub fn visible(self, console_diag: bool) -> bool {
        matches!(self, Self::User) || console_diag
    }
}

pub const DIAGNOSTIC_WORD: &[u8] = b"console-diag";

pub const SYS_PRESENTATION: u64 = absd_abi::syscall::SYS_CONSOLE_PRESENTATION;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    Rights,
    Handle(HandleError),
    Invalid,
    Unsupported,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Managed(bool),
    Foreground(bool),
}

/// The real syscall's authority and argument checks, before changing state.
pub fn request(
    pid: u64,
    parent: u64,
    program: usize,
    handles: &HandleTable,
    console: u64,
    mode: u64,
    reserved: u64,
) -> Result<Request, RequestError> {
    if !crate::kernel_log::root_init_role(pid, parent, program) {
        return Err(RequestError::Rights);
    }
    handles
        .console(console, RIGHT_WRITE)
        .map_err(RequestError::Handle)?;
    if reserved != 0 {
        return Err(RequestError::Invalid);
    }
    match mode {
        0 | 1 => Ok(Request::Managed(mode == 1)),
        2 | 3 => Ok(Request::Foreground(mode == 3)),
        _ => Err(RequestError::Invalid),
    }
}

/// Init publishes these bounded receipts as a single console write.
/// Unexpected text and split/error notices stay visible.
pub fn receipt(bytes: &[u8]) -> bool {
    if bytes == b"EXTERNAL OUTPUT BEGIN encoding=hex\n" {
        return true;
    }
    let Some(line) = bytes.strip_suffix(b"\n") else {
        return false;
    };
    let hex = |b: &[u8]| b.iter().all(u8::is_ascii_hexdigit);
    if let Some(rest) = line.strip_prefix(b"EXTERNAL OUTPUT CHUNK offset=") {
        return rest.len() > 22
            && hex(&rest[..16])
            && rest[16..].starts_with(b" data=")
            && rest.len().is_multiple_of(2)
            && hex(&rest[22..]);
    }
    if let Some(rest) = line.strip_prefix(b"EXTERNAL OUTPUT END bytes=") {
        let Some(n) = rest.iter().position(|b| *b == b' ') else {
            return false;
        };
        return n > 0
            && rest[..n].iter().all(u8::is_ascii_digit)
            && rest[n..].starts_with(b" digest=")
            && rest.len() == n + 16
            && hex(&rest[n + 8..]);
    }
    false
}

#[cfg(test)]
#[test]
fn receipts_leave_failures_and_mixed_lines_visible() {
    assert!(receipt(
        b"EXTERNAL OUTPUT CHUNK offset=0000000000000000 data=61ff\n"
    ));
    assert!(receipt(b"EXTERNAL OUTPUT END bytes=12 digest=ab123456\n"));
    assert!(!receipt(b"EXTERNAL OUTPUT SPLIT reason=error\n"));
    assert!(!receipt(
        b"EXTERNAL OUTPUT CHUNK offset=0000000000000000 data=61\nFAULT\n"
    ));
}
