#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! Print the last lines or bytes of files and streams.

#[path = "../file_slice.rs"]
mod file_slice;

use file_slice::{Count, Options};
use std::collections::VecDeque;
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};

const CHUNK: u64 = 4096;

/// Where the last `n` lines of `file` (of `length` bytes) begin.
fn lines_start(file: &mut std::fs::File, length: u64, n: u64) -> std::io::Result<u64> {
    if n == 0 {
        return Ok(length);
    }
    let mut end = length;
    let mut newlines = 0;
    let mut buffer = vec![0u8; CHUNK as usize];
    while end > 0 {
        let start = end.saturating_sub(CHUNK);
        let chunk = &mut buffer[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(chunk)?;
        for (i, byte) in chunk.iter().enumerate().rev() {
            if *byte == b'\n' {
                // A closing newline does not start a new line.
                if start + i as u64 == length - 1 {
                    continue;
                }
                newlines += 1;
                if newlines == n {
                    return Ok(start + i as u64 + 1);
                }
            }
        }
        end = start;
    }
    Ok(0)
}

/// Where line `n` of `file`, counted from 1, begins; its end if it has fewer lines.
fn line_offset(file: &mut std::fs::File, n: u64) -> std::io::Result<u64> {
    let mut remaining = n.saturating_sub(1);
    let mut offset = 0;
    let mut buffer = vec![0u8; CHUNK as usize];
    file.rewind()?;
    while remaining > 0 {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        for (i, byte) in buffer[..read].iter().enumerate() {
            if *byte == b'\n' {
                remaining -= 1;
                if remaining == 0 {
                    return Ok(offset + i as u64 + 1);
                }
            }
        }
        offset += read as u64;
    }
    Ok(offset)
}

fn tail_file(
    path: &str,
    options: &Options,
    header: &str,
    mut out: &mut dyn Write,
) -> io::Result<()> {
    out.write_all(header.as_bytes())?;
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if options.follow && !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "follow requires a regular file",
        ));
    }
    let length = metadata.len();
    let start = match options.count {
        Count::Bytes(n) => length.saturating_sub(n),
        Count::Lines(n) => lines_start(&mut file, length, n)?,
        Count::BytesFrom(n) => n.saturating_sub(1).min(length),
        Count::LinesFrom(n) => line_offset(&mut file, n)?,
    };
    file.seek(SeekFrom::Start(start))?;
    io::copy(&mut file, &mut out)?;
    if options.follow {
        follow(&mut file, out)?;
    }
    Ok(())
}

fn follow(file: &mut std::fs::File, mut out: &mut dyn Write) -> io::Result<()> {
    loop {
        out.flush()?;
        #[cfg(target_os = "absd")]
        absd_runtime::sleep_ticks(251);
        #[cfg(not(target_os = "absd"))]
        std::thread::sleep(std::time::Duration::from_millis(250));
        let length = file.metadata()?.len();
        let position = file.stream_position()?;
        if length < position {
            file.rewind()?;
        }
        if length != position {
            io::copy(file, &mut out)?;
        }
    }
}

fn tail_stream(input: &mut dyn BufRead, count: &Count, out: &mut dyn Write) -> io::Result<()> {
    match *count {
        Count::Bytes(n) => {
            let limit = usize::try_from(n).unwrap_or(usize::MAX);
            let mut tail = VecDeque::new();
            loop {
                let bytes = input.fill_buf()?;
                if bytes.is_empty() {
                    break;
                }
                let keep = bytes.len().min(limit);
                let discard = tail.len().saturating_sub(limit - keep);
                tail.drain(..discard);
                tail.extend(&bytes[bytes.len() - keep..]);
                let consumed = bytes.len();
                input.consume(consumed);
            }
            let (first, second) = tail.as_slices();
            out.write_all(first)?;
            out.write_all(second)
        }
        Count::BytesFrom(n) => {
            io::copy(
                &mut (&mut *input).take(n.saturating_sub(1)),
                &mut io::sink(),
            )?;
            io::copy(&mut &mut *input, &mut &mut *out).map(|_| ())
        }
        Count::LinesFrom(n) => {
            for _ in 1..n {
                if input.skip_until(b'\n')? == 0 {
                    break;
                }
            }
            io::copy(&mut &mut *input, &mut &mut *out).map(|_| ())
        }
        Count::Lines(0) => io::copy(&mut &mut *input, &mut io::sink()).map(|_| ()),
        Count::Lines(n) => {
            let mut lines = VecDeque::<Vec<u8>>::new();
            while !input.fill_buf()?.is_empty() {
                if lines.len() as u64 == n {
                    lines.pop_front();
                }
                let mut line = Vec::new();
                input.read_until(b'\n', &mut line)?;
                lines.push_back(line);
            }
            for line in lines {
                out.write_all(&line)?;
            }
            Ok(())
        }
    }
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    std::process::exit(file_slice::run("tail", true, tail_file, tail_stream));
}
