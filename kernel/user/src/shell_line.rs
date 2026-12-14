//! Byte-oriented shell input. Only raw serial input needs editing and echo.
//! Keep parser state across reads, including between CR and LF.
#[derive(Default)]
enum Escape {
    #[default]
    None,
    Start,
    Sequence,
}

pub enum Edit<'a> {
    Ignore,
    Echo(u8),
    Erase,
    Submit(&'a [u8]),
}

pub struct Line {
    bytes: [u8; 96],
    len: usize,
    escape: Escape,
    previous_cr: bool,
    raw: bool,
}

impl Line {
    pub fn new(raw: bool) -> Self {
        Self {
            bytes: [0; 96],
            len: 0,
            escape: Escape::None,
            previous_cr: false,
            raw,
        }
    }

    pub fn push(&mut self, byte: u8) -> Edit<'_> {
        if self.raw {
            let crlf = self.previous_cr && byte == b'\n';
            self.previous_cr = byte == b'\r';
            if crlf {
                return Edit::Ignore;
            }
            // Newlines recover from incomplete sequences. CSI and SS3 end
            // at their first final byte, including after numeric modifiers.
            match byte {
                b'\r' | b'\n' => self.escape = Escape::None,
                0x1b => {
                    self.escape = Escape::Start;
                    return Edit::Ignore;
                }
                b'[' | b'O' if matches!(self.escape, Escape::Start) => {
                    self.escape = Escape::Sequence;
                    return Edit::Ignore;
                }
                0x20..=0x3f if matches!(self.escape, Escape::Sequence) => return Edit::Ignore,
                _ if !matches!(self.escape, Escape::None) => {
                    self.escape = Escape::None;
                    return Edit::Ignore;
                }
                8 | 127 if self.len > 0 => {
                    self.len -= 1;
                    return Edit::Erase;
                }
                b' '..=b'~' => {}
                _ => return Edit::Ignore,
            }
        }
        if matches!(byte, b'\r' | b'\n') {
            let len = core::mem::take(&mut self.len);
            return Edit::Submit(&self.bytes[..len]);
        }
        if self.len == self.bytes.len() {
            return Edit::Ignore;
        }
        self.bytes[self.len] = byte;
        self.len += 1;
        if self.raw {
            Edit::Echo(byte)
        } else {
            Edit::Ignore
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn raw_echo_and_commands_are_independent_of_read_boundaries() {
        let input = b"\x7f\x1b[Aex\x1b[1;5Dit8\x08\x1bOA7\r\n\nhelp\x1b[\r\r";
        for split in 0..=input.len() {
            let mut line = Line::new(true);
            let mut echo = Vec::new();
            let mut commands = Vec::new();
            for chunk in [&input[..split], &input[split..]] {
                for &byte in chunk {
                    match line.push(byte) {
                        Edit::Echo(b) => echo.push(b),
                        Edit::Erase => echo.extend_from_slice(b"\x08 \x08"),
                        Edit::Submit(cmd) => commands.push(cmd.to_vec()),
                        Edit::Ignore => {}
                    }
                }
            }
            assert_eq!(echo, b"exit8\x08 \x087help");
            assert_eq!(commands, [b"exit7".as_slice(), b"", b"help", b""]);
        }
    }

    #[test]
    fn full_line_can_still_be_edited() {
        let mut line = Line::new(true);
        for _ in 0..96 {
            assert!(matches!(line.push(b'x'), Edit::Echo(b'x')));
        }
        assert!(matches!(line.push(b'y'), Edit::Ignore));
        assert!(matches!(line.push(127), Edit::Erase));
        assert!(matches!(line.push(b'z'), Edit::Echo(b'z')));
        assert!(matches!(line.push(b'\n'), Edit::Submit(cmd) if cmd.len()==96 && cmd[95]==b'z'));
    }

    #[test]
    fn cooked_console_keeps_bytes_without_echo() {
        let mut line = Line::new(false);
        for &byte in b"ab\x08" {
            assert!(matches!(line.push(byte), Edit::Ignore));
        }
        assert!(matches!(line.push(b'\r'), Edit::Submit(b"ab\x08")));
        assert!(matches!(line.push(b'\n'), Edit::Submit(b"")));
    }

    #[test]
    fn raw_editor_randomized_streams_hold_chunk_and_bound_invariants() {
        let mut state = 0x5eed_54e1_1001u64;
        let mut next = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let alphabet = [
            b'a', b'b', b' ', b'7', b'|', b'&', b'\r', b'\n', 8, 127, 0x1b, b'[', b'O', b'1', b';',
            b'5', b'A', b'D', b'~', 0x00, 0x03, 0x04, 0x7e, 0x80, 0xff,
        ];

        for seed in 0..120usize {
            let len = 1 + (next() as usize % 260);
            let mut stream = Vec::with_capacity(len);
            for _ in 0..len {
                stream.push(alphabet[next() as usize % alphabet.len()]);
            }

            let run = |chunks: &[&[u8]]| {
                let mut editor = Line::new(true);
                let mut visible_len = 0usize;
                let mut echo = Vec::new();
                let mut submitted = Vec::new();
                for chunk in chunks {
                    for &byte in *chunk {
                        match editor.push(byte) {
                            Edit::Ignore => {}
                            Edit::Echo(b) => {
                                assert!((b' '..=b'~').contains(&b), "seed {seed}: non-ASCII echo");
                                visible_len += 1;
                                assert!(visible_len <= 96, "seed {seed}: echo past capacity");
                                echo.push(b);
                            }
                            Edit::Erase => {
                                assert!(visible_len > 0, "seed {seed}: erase underflow");
                                visible_len -= 1;
                                echo.extend_from_slice(b"\x08 \x08");
                            }
                            Edit::Submit(cmd) => {
                                assert_eq!(cmd.len(), visible_len, "seed {seed}: len mismatch");
                                assert!(cmd.len() <= 96, "seed {seed}: submit past capacity");
                                assert!(
                                    cmd.iter().all(|b| (b' '..=b'~').contains(b)),
                                    "seed {seed}: non-printable byte in submitted command"
                                );
                                submitted.push(cmd.to_vec());
                                visible_len = 0;
                            }
                        }
                    }
                }
                (echo, submitted)
            };

            let baseline = run(&[stream.as_slice()]);
            let mut chunks = Vec::new();
            let mut pos = 0;
            while pos < stream.len() {
                let step = 1 + (next() as usize % 11);
                let end = (pos + step).min(stream.len());
                chunks.push(&stream[pos..end]);
                pos = end;
            }
            assert_eq!(run(&chunks), baseline, "seed {seed}: chunk split diverged");
        }
    }
}
