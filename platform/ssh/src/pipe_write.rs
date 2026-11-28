//! An events writer owns its only write end. A current readiness observation
//! therefore remains a lower bound on free space until its immediate write:
//! the child can only read, and there is no concurrent writer. A session
//! child's stdin (`to_child`) only needs to know that it is full.
use std::io;
pub(crate) fn write(
    bytes: &[u8],
    info: impl FnOnce() -> Result<[u64; 4], i64>,
    transfer: impl FnOnce(&[u8]) -> Result<usize, i64>,
) -> io::Result<Option<usize>> {
    if bytes.is_empty() {
        return Ok(Some(0));
    }
    let [_, free, readers, writers] =
        info().map_err(|code| io::Error::other(format!("events readiness {code}")))?;
    if readers == 0 {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    if writers != 1 {
        return Err(io::Error::other("events writer is not exclusive"));
    }
    let count = bytes.len().min(free as usize).min(256);
    if count == 0 {
        return Ok(None);
    }
    match transfer(&bytes[..count]) {
        Ok(n) if n <= count => Ok(Some(n)),
        Ok(_) => Err(io::Error::other("events write exceeded readiness")),
        Err(-110) => Ok(None),
        Err(code) => Err(io::Error::other(format!("events write {code}"))),
    }
}
/// One write to a session child's stdin. A child that stops reading stdin
/// while it writes output waits on sshd to drain that output, so while
/// `output` waits (bytes in its output pipes, or output read since the last
/// write) sshd does not wait on a full stdin: the kernel's timed write takes
/// what fits at once and waits only when there is no room, so a full pipe
/// that still has a reader is "not now" without a transfer (absd-coord
/// #227). Otherwise the timed write stays: it ends as soon as the child
/// reads, which a bulk upload depends on. An unknown observation, or a pipe
/// whose reader is gone (refused at once), keeps the timed write too.
pub(crate) fn to_child(
    bytes: &[u8],
    output: bool,
    info: impl FnOnce() -> Result<[u64; 4], i64>,
    transfer: impl FnOnce(&[u8]) -> Result<usize, i64>,
) -> io::Result<Option<usize>> {
    if output && matches!(info(), Ok([_, 0, readers, _]) if readers > 0) {
        return Ok(None);
    }
    match transfer(bytes) {
        Ok(n) => Ok(Some(n)),
        Err(-110) => Ok(None),
        Err(code) => Err(io::Error::other(format!("pipe write {code}"))),
    }
}
/// Whether an output pipe may hold bytes: an unknown observation counts.
pub(crate) fn holds(info: Result<[u64; 4], i64>) -> bool {
    !matches!(info, Ok([0, _, _, _]))
}
/// A stdin write for a session child whose output may wait on sshd.
/// `moved`: output read since stdin last took bytes. It stays set while the
/// child takes nothing, which is when it is busy writing a reply, so a
/// drained-but-refilling output pipe still counts as waiting output.
pub(crate) fn stdin(
    moved: &mut bool,
    piped: impl FnOnce() -> bool,
    bytes: &[u8],
    info: impl FnOnce() -> Result<[u64; 4], i64>,
    transfer: impl FnOnce(&[u8]) -> Result<usize, i64>,
) -> io::Result<Option<usize>> {
    let output = *moved || piped();
    let got = to_child(bytes, output, info, transfer);
    if matches!(got, Ok(Some(n)) if n > 0) {
        *moved = false;
    }
    got
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_unknown_and_shared_writer_never_transfer() {
        for info in [Ok([0, 0, 1, 1]), Err(-9), Ok([0, 100, 1, 2])] {
            let result = write(b"keys", || info, |_| panic!("must not wait"));
            if info == Ok([0, 0, 1, 1]) {
                assert_eq!(result.unwrap(), None);
            } else {
                assert!(result.is_err());
            }
        }
    }
    #[test]
    fn real_ready_count_caps_the_immediate_transfer_and_preserves_suffix() {
        assert_eq!(
            write(
                b"abcdef",
                || Ok([0, 3, 1, 1]),
                |bytes| {
                    assert_eq!(bytes, b"abc");
                    Ok(2)
                }
            )
            .unwrap(),
            Some(2)
        );
        assert!(write(b"abc", || Ok([0, 3, 0, 1]), |_| panic!()).is_err());
    }
    #[test]
    fn full_child_stdin_with_a_reader_never_waits() {
        let got = to_child(
            b"req",
            true,
            || Ok([1024, 0, 1, 1]),
            |_| panic!("full stdin must not wait"),
        );
        assert_eq!(got.unwrap(), None);
    }
    #[test]
    fn child_stdin_with_room_unknown_or_closed_keeps_the_timed_write() {
        assert_eq!(
            to_child(b"abc", true, || Ok([1022, 2, 1, 1]), |b| Ok(b.len().min(2))).unwrap(),
            Some(2)
        );
        assert_eq!(
            to_child(b"abc", true, || Err(-9), |_| Ok(3)).unwrap(),
            Some(3)
        );
        assert_eq!(
            to_child(b"abc", true, || Err(-9), |_| Err(-110)).unwrap(),
            None
        );
        let closed = to_child(b"abc", true, || Ok([0, 0, 0, 1]), |_| Err(-32)).unwrap_err();
        assert_eq!(closed.to_string(), "pipe write -32");
    }
    #[test]
    fn full_child_stdin_without_waiting_output_keeps_the_wakeable_write() {
        // An upload: the child reads stdin and nothing waits on sshd, so the
        // timed write (ended by the child's read) is the right wait.
        let mut waited = false;
        let got = to_child(
            b"data",
            false,
            || panic!("no readiness query without waiting output"),
            |_| {
                waited = true;
                Err(-110)
            },
        );
        assert_eq!(got.unwrap(), None);
        assert!(waited);
    }
    #[test]
    fn output_counts_until_stdin_takes_bytes_and_unknown_counts() {
        assert!(holds(Ok([1, 1023, 1, 1])));
        assert!(holds(Err(-9)));
        assert!(!holds(Ok([0, 1024, 1, 1])));
        let full = || Ok([1024, 0, 1, 1]);
        let mut moved = true;
        // Refused while full: the reply is still being written.
        let got = stdin(
            &mut moved,
            || false,
            b"r",
            full,
            |_| panic!("must not wait"),
        );
        assert_eq!(got.unwrap(), None);
        assert!(moved);
        // Stdin took bytes: the child is reading again.
        let got = stdin(
            &mut moved,
            || false,
            b"r",
            || Ok([0, 1024, 1, 1]),
            |b| Ok(b.len()),
        );
        assert_eq!(got.unwrap(), Some(1));
        assert!(!moved);
        // Nothing moved, nothing piped: the wakeable timed write.
        let mut waited = false;
        let got = stdin(
            &mut moved,
            || false,
            b"r",
            full,
            |_| {
                waited = true;
                Err(-110)
            },
        );
        assert_eq!(got.unwrap(), None);
        assert!(waited);
        // Bytes piped (stdout or stderr) gate it without a moved flag.
        let got = stdin(&mut moved, || true, b"r", full, |_| panic!("must not wait"));
        assert_eq!(got.unwrap(), None);
    }
}
