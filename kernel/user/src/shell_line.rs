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
}
