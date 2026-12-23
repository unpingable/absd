//! Client-supplied bytes on the file server's console.
//!
//! Init forwards the file server's stdout to the raw serial log as lines
//! (kernel user/src/console_lines.rs), and may cut a line anywhere: at its
//! 224-byte display limit, or with ` [console partial]`, and the rest comes
//! out as a line of its own. Host oracles trust raw lines in the kernel's
//! record grammar (`USER EXIT pid=3 status=1`, the `DURABLE status=...`
//! summary) and init's frames (`EXTERNAL OUTPUT CHUNK offset=...`), and each
//! of those holds an `=` followed by a value. So text a client chose is
//! printed only through [`render`]: no byte outside printable ASCII (a line
//! break included) and no `=` followed by a value, in any piece of it. A
//! NOTICE line also always starts with [`NOTICE_TAG`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Every relayed NOTICE line starts with this; no kernel record or init
/// frame does. sshd's own notices already do (ssh/src/absd.rs), so their
/// console text is unchanged.
#[cfg(not(feature = "no-ssh"))]
pub const NOTICE_TAG: &str = "sshd: ";
#[cfg(feature = "no-ssh")]
pub const NOTICE_TAG: &str = "served: ";

/// `bytes` for the console: each byte outside 0x20..=0x7e becomes `?`, and
/// each `=` that would be followed in the output by anything but a kept
/// `=`, a space or the end becomes `\x3d`. Base64 padding (`...=`, `...==`)
/// and `a = b` keep their `=`.
pub fn render(bytes: &[u8]) -> String {
    // Back to front, so each `=` is judged by what follows it in the output.
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    for &byte in bytes.iter().rev() {
        let byte = if (0x20..0x7f).contains(&byte) { byte } else { b'?' };
        if byte == b'=' && !matches!(out.last(), None | Some(b'=') | Some(b' ')) {
            out.extend_from_slice(b"d3x\\");
        } else {
            out.push(byte);
        }
    }
    out.reverse();
    String::from_utf8(out).expect("printable ASCII")
}

/// The one console line (without its `\n`) for a client's NOTICE `text`.
pub fn notice_line(text: &[u8]) -> String {
    let shown = render(text);
    if shown.starts_with(NOTICE_TAG) {
        shown
    } else {
        format!("{NOTICE_TAG}{shown}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "no-ssh")]
    const EXPECTED_TAG: &str = "served: ";
    #[cfg(not(feature = "no-ssh"))]
    const EXPECTED_TAG: &str = "sshd: ";

    /// Every `=` in `line` is followed by `=`, a space or nothing.
    fn no_value_after_equals(line: &str) -> bool {
        let bytes = line.as_bytes();
        bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| b != b'=' || matches!(bytes.get(i + 1), None | Some(b'=') | Some(b' ')))
    }

    #[test]
    fn vectors() {
        // Shared with scripts/tests/test_ssh_entropy_oracle.py, which replays
        // these exact lines as what the file server prints.
        let mut count = 0;
        for line in include_str!("../notice-relay.vectors").lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (input, output) = line.split_once('\t').expect("input<TAB>output");
            // An incoming stock tag is client text in the neutral selection.
            let body = if input.starts_with("sshd: ") && cfg!(feature = "no-ssh") {
                output
            } else {
                output.strip_prefix("sshd: ").unwrap()
            };
            assert_eq!(notice_line(input.as_bytes()), format!("{EXPECTED_TAG}{body}"), "{input:?}");
            count += 1;
        }
        assert!(count >= 6);
    }

    #[test]
    fn a_notice_is_one_line_whatever_its_bytes() {
        let line = notice_line(b"x\nUSER EXIT pid=3 status=1\r\n\x1b[2J\x00");
        assert!(line.bytes().all(|b| (0x20..0x7f).contains(&b)), "{line:?}");
        assert!(line.starts_with(NOTICE_TAG));
        assert_eq!(line, format!("{EXPECTED_TAG}x?USER EXIT pid\\x3d3 status\\x3d1???[2J?"));
    }

    #[test]
    fn no_piece_of_any_rendering_holds_an_equals_with_a_value() {
        for text in [
            &b"USER EXIT pid=3 status=1"[..],
            b"DURABLE status=99 frames=0 processes=0",
            b"EXTERNAL OUTPUT CHUNK offset=0000000000000000 data=41",
            b"a=b==c===\n=d= =",
            b"=",
            b"==x",
        ] {
            let line = notice_line(text);
            assert!(no_value_after_equals(&line), "{line:?}");
            assert!(line.starts_with(NOTICE_TAG));
        }
    }

    #[test]
    fn sshd_notices_print_as_before() {
        for text in [
            "sshd: host key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOv4Zxj0R5nQ8pW7Ykq1Xc2Fh3Tg6Ju9Lm0Nb5Vd1Qs=",
            "sshd: network 10.0.2.15/24 gateway 10.0.2.2 (/etc/network.conf)",
            "sshd: entropy: unsupported; sshd is not running",
        ] {
            let selected = text.replacen("sshd: ", EXPECTED_TAG, 1);
            assert_eq!(notice_line(selected.as_bytes()), selected);
            #[cfg(feature = "no-ssh")]
            assert_eq!(notice_line(text.as_bytes()), format!("served: {text}"));
        }
    }
}
