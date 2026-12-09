//! An events writer owns its only write end. A current readiness observation
//! therefore remains a lower bound on free space until its immediate write:
//! the child can only read, and there is no concurrent writer.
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
}
