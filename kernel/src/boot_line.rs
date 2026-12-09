//! Multiboot2 command-line discovery and the no-option startup decision.
//!
//! GRUB's `multiboot2 PATH WORDS...` passes only WORDS in the command-line
//! tag (type 1): the image path is not part of it, so the first word is the
//! startup mode. A loader that prefixed the path would present an unknown
//! first word, which a production kernel refuses rather than reading as an
//! empty line.

/// What the boot information says about the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootLine<'a> {
    /// The tag list ended without a command-line tag.
    Absent,
    /// The tag list or the command-line tag is not well formed: a truncated
    /// or oversized tag, a list with no end tag, an end tag that is not
    /// exactly eight bytes ending the structure, a duplicate command-line
    /// tag, a missing terminating NUL, or an interior NUL.
    Malformed,
    /// A well-formed tag holding exactly the empty string.
    Empty,
    /// A well-formed tag holding at least one byte before its NUL.
    Text(&'a [u8]),
}

impl<'a> BootLine<'a> {
    /// The bytes callers parse words from; empty for an empty line and
    /// `None` when there is no trustworthy command line at all.
    pub fn bytes(self) -> Option<&'a [u8]> {
        match self {
            BootLine::Text(bytes) => Some(bytes),
            BootLine::Empty => Some(&[]),
            BootLine::Absent | BootLine::Malformed => None,
        }
    }
}

/// Finds the command-line tag in a Multiboot2 information structure, given
/// as exactly the bytes its header's total size covers.
pub fn find(info: &[u8]) -> BootLine<'_> {
    // The whole list must be well formed through its end tag before the
    // command line is trusted: a structure cut after an intact command-line
    // tag is still a truncated structure.
    let total = info.len();
    let mut found = BootLine::Absent;
    let mut offset = 8usize;
    while offset.checked_add(8).is_some_and(|end| end <= total) {
        let kind = u32::from_le_bytes(info[offset..offset + 4].try_into().unwrap());
        let size = u32::from_le_bytes(info[offset + 4..offset + 8].try_into().unwrap()) as usize;
        let Some(end) = offset.checked_add(size) else {
            return BootLine::Malformed;
        };
        if size < 8 || end > total {
            return BootLine::Malformed;
        }
        if kind == 0 {
            // The end tag is exactly eight bytes and ends the structure;
            // anything after it, or a larger end tag, is not trusted.
            if size != 8 || end != total {
                return BootLine::Malformed;
            }
            return found;
        }
        if kind == 1 {
            if found != BootLine::Absent {
                return BootLine::Malformed;
            }
            let body = &info[offset + 8..end];
            found = match body.split_last() {
                Some((0, text)) if !text.contains(&0) => {
                    if text.is_empty() {
                        BootLine::Empty
                    } else {
                        BootLine::Text(text)
                    }
                }
                _ => return BootLine::Malformed,
            };
        }
        offset = match end.checked_add(7) {
            Some(padded) => padded & !7,
            None => return BootLine::Malformed,
        };
    }
    BootLine::Malformed
}

/// Whether an exact word appears after the command line's startup mode.
pub fn has_option(line: &[u8], name: &[u8]) -> bool {
    line.split(|byte| *byte == b' ')
        .filter(|word| !word.is_empty())
        .skip(1)
        .any(|word| word == name)
}

/// What a boot with no recognized startup-mode word starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultStart {
    /// The qualification suite: test-init kernels only.
    Suite,
    /// The authority-free console shell: production, empty line only.
    Shell,
    /// Production refusal of an unknown, fall-through, explicit `suite`,
    /// absent or malformed command line.
    Refuse,
}

/// The decision for a boot that reached no explicit startup mode. A test-init
/// kernel keeps the suite for every such line, including explicit `suite`
/// and fall-through kernel options. A production kernel starts the shell only
/// for a well-formed, exactly empty command line and refuses everything else.
pub fn default_start(line: BootLine<'_>, test_profile: bool) -> DefaultStart {
    match (test_profile, line) {
        (true, _) => DefaultStart::Suite,
        (false, BootLine::Empty) => DefaultStart::Shell,
        (false, _) => DefaultStart::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn tag(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&kind.to_le_bytes());
        bytes.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        bytes.extend_from_slice(body);
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        bytes
    }

    fn info(tags: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = std::vec![0u8; 8];
        for t in tags {
            bytes.extend_from_slice(t);
        }
        let total = bytes.len() as u32;
        bytes[..4].copy_from_slice(&total.to_le_bytes());
        bytes
    }

    fn end() -> Vec<u8> {
        tag(0, &[])
    }

    #[test]
    fn grub_empty_line_is_empty() {
        let mbi = info(&[tag(1, b"\0"), end()]);
        assert_eq!(find(&mbi), BootLine::Empty);
        assert_eq!(default_start(find(&mbi), false), DefaultStart::Shell);
        assert_eq!(default_start(find(&mbi), true), DefaultStart::Suite);
    }

    #[test]
    fn words_are_text_and_refused_by_production_default() {
        for line in [
            &b"suite\0"[..],
            b"suite halt-on-exit\0",
            b"xhci-probe\0",
            b"whole-ram-test\0",
            b"fault-test\0",
            b"tsc-calibration-stall\0",
            b"shel\0",
            b"default acpi\0",
            b"/boot/absd-kernel\0",
            b" \0",
            b"  shell\0",
        ] {
            let mbi = info(&[tag(1, line), end()]);
            let found = find(&mbi);
            assert_eq!(found, BootLine::Text(&line[..line.len() - 1]), "{line:?}");
            assert_eq!(
                default_start(found, false),
                DefaultStart::Refuse,
                "{line:?}"
            );
            assert_eq!(default_start(found, true), DefaultStart::Suite, "{line:?}");
        }
    }

    #[test]
    fn tag_after_other_tags_is_found() {
        let mbi = info(&[
            tag(2, b"GRUB 2.12\0"),
            tag(1, b"shell usb-keyboard\0"),
            end(),
        ]);
        assert_eq!(find(&mbi), BootLine::Text(b"shell usb-keyboard"));
    }

    #[test]
    fn missing_tag_is_absent_and_refused() {
        for mbi in [info(&[end()]), info(&[tag(2, b"GRUB\0"), end()])] {
            assert_eq!(find(&mbi), BootLine::Absent);
            assert_eq!(find(&mbi).bytes(), None);
            assert_eq!(default_start(find(&mbi), false), DefaultStart::Refuse);
        }
    }

    #[test]
    fn missing_or_interior_nul_is_malformed_never_empty() {
        for body in [
            &b""[..],
            b"shell",
            b"\0\0",
            b"\0shell\0",
            b"sh\0ell\0",
            b"x",
        ] {
            let mbi = info(&[tag(1, body), end()]);
            assert_eq!(find(&mbi), BootLine::Malformed, "{body:?}");
            assert_eq!(
                default_start(find(&mbi), false),
                DefaultStart::Refuse,
                "{body:?}"
            );
        }
    }

    #[test]
    fn truncated_structures_are_malformed_never_empty() {
        let whole = info(&[tag(1, b"\0"), end()]);
        // Every truncation of a valid empty-line structure, by the caller's
        // total size, cuts the tag or the list: none may read as Empty.
        for cut in 0..whole.len() {
            let found = find(&whole[..cut]);
            assert_ne!(found, BootLine::Empty, "cut {cut}");
            assert_eq!(
                default_start(found, false),
                DefaultStart::Refuse,
                "cut {cut}"
            );
        }
        // A tag size that claims bytes beyond the structure.
        let mut long = info(&[tag(1, b"\0"), end()]);
        long[12..16].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(find(&long), BootLine::Malformed);
        // A size below the header and an overflowing size.
        let mut short = info(&[tag(1, b"\0"), end()]);
        short[12..16].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(find(&short), BootLine::Malformed);
        let mut huge = info(&[tag(1, b"\0"), end()]);
        huge[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(find(&huge), BootLine::Malformed);
    }

    #[test]
    fn truncated_text_line_never_becomes_empty() {
        // A line cut inside its words keeps no NUL: malformed, not empty.
        let full = tag(1, b"durable=0 net fsd served\0");
        for keep in 9..full.len() {
            let mut cut = full[..keep].to_vec();
            cut[4..8].copy_from_slice(&(keep as u32).to_le_bytes());
            let mbi = info(&[cut, end()]);
            let found = find(&mbi);
            assert_ne!(found, BootLine::Empty, "keep {keep}");
        }
    }

    #[test]
    fn end_tag_must_be_size_eight_and_last() {
        // An oversized end tag after a valid empty line.
        let mut oversized = info(&[tag(1, b"\0"), tag(0, &[0; 8])]);
        assert_eq!(oversized.len(), 8 + 16 + 16);
        assert_eq!(find(&oversized), BootLine::Malformed);
        assert_eq!(default_start(find(&oversized), false), DefaultStart::Refuse);
        // An early end tag followed by trailing data (well-formed or not).
        for trailing in [tag(2, b"GRUB\0"), std::vec![0xffu8; 8], end()] {
            oversized = info(&[tag(1, b"\0"), end(), trailing]);
            assert_eq!(find(&oversized), BootLine::Malformed);
            assert_eq!(default_start(find(&oversized), false), DefaultStart::Refuse);
        }
        // The same without a command line stays refused, never Absent-as-ok.
        let early = info(&[end(), tag(1, b"\0")]);
        assert_eq!(find(&early), BootLine::Malformed);
    }

    #[test]
    fn duplicate_command_line_tags_are_malformed() {
        let mbi = info(&[tag(1, b"\0"), tag(1, b"shell\0"), end()]);
        assert_eq!(find(&mbi), BootLine::Malformed);
    }

    #[test]
    fn full_external_line_arms_an_option_but_not_a_mode_only_word() {
        let line = b"external durable=0 net fsd served smp-operator=2 runtime-memory-missing-ack";
        assert!(has_option(line, b"runtime-memory-missing-ack"));
        assert!(!has_option(
            b"runtime-memory-missing-ack durable=0",
            b"runtime-memory-missing-ack"
        ));
        assert!(!has_option(line, b"runtime-memory-missing"));
    }

    #[test]
    fn bytes_preserve_existing_word_parsing_input() {
        let mbi = info(&[tag(1, b"\0"), end()]);
        assert_eq!(find(&mbi).bytes(), Some(&b""[..]));
        let mbi = info(&[tag(1, b"durable=0 net\0"), end()]);
        assert_eq!(find(&mbi).bytes(), Some(&b"durable=0 net"[..]));
    }
}
