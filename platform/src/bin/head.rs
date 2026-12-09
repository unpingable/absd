#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! Print the first lines or bytes of files and streams.

#[path = "../file_slice.rs"]
mod file_slice;

use file_slice::Count;
use std::io::{self, BufRead, BufReader, Read, Write};

fn head(input: &mut dyn BufRead, count: &Count, mut out: &mut dyn Write) -> io::Result<()> {
    // A plus-prefixed count means the same as a plain one for head.
    match *count {
        Count::Bytes(n) | Count::BytesFrom(n) => {
            io::copy(&mut input.take(n), &mut out)?;
        }
        Count::Lines(mut remaining) | Count::LinesFrom(mut remaining) => {
            while remaining > 0 {
                let bytes = input.fill_buf()?;
                if bytes.is_empty() {
                    break;
                }
                let mut length = bytes.len();
                for (index, byte) in bytes.iter().enumerate() {
                    if *byte == b'\n' {
                        remaining -= 1;
                        if remaining == 0 {
                            length = index + 1;
                            break;
                        }
                    }
                }
                out.write_all(&bytes[..length])?;
                input.consume(length);
            }
        }
    }
    Ok(())
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    std::process::exit(file_slice::run(
        "head",
        false,
        |path, options, header, out| {
            let file = std::fs::File::open(path)?;
            out.write_all(header.as_bytes())?;
            head(
                &mut BufReader::with_capacity(4096, file),
                &options.count,
                out,
            )
        },
        head,
    ));
}
