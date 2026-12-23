//! The shell side of the prompt completion exchange. The caller supplies
//! only the control-pipe write operation; results never go to standard input.

use super::{completion, control, path_completion};
use std::io;

pub(super) fn reply(
    payload: &[u8],
    cwd: &str,
    home: &str,
    search_path: &str,
    mut write: impl FnMut(&[u8]) -> io::Result<usize>,
) -> io::Result<()> {
    let Some(query) = completion::Query::decode(payload) else {
        return Ok(());
    };
    let answer = path_completion::answer(query, cwd, home, search_path);
    let frame = control::encode(control::PATH_ANSWER, &answer.encode())
        .map_err(|_| io::Error::other("invalid shell completion answer"))?;
    let mut remaining = frame.as_slice();
    while !remaining.is_empty() {
        let count = write(remaining)?;
        if count == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        remaining = &remaining[count..];
    }
    Ok(())
}
