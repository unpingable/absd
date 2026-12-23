#[path = "../src/pager.rs"]
mod pager;
use pager::{Keys, Pager, stream};
use std::collections::VecDeque;
use std::io::{self, Write};

struct FakeKeys {
    keys: VecDeque<Vec<u8>>,
    current: Option<Vec<u8>>,
    released: usize,
    fail_next: bool,
}
impl FakeKeys {
    fn new(keys: &[&[u8]]) -> Self {
        Self {
            keys: keys.iter().map(|key| key.to_vec()).collect(),
            current: None,
            released: 0,
            fail_next: false,
        }
    }
}
impl Keys for FakeKeys {
    type Error = String;
    fn next_key(&mut self) -> Result<Option<&[u8]>, Self::Error> {
        if self.fail_next {
            self.fail_next = false;
            return Err("injected key failure".into());
        }
        self.current = self.keys.pop_front();
        Ok(self.current.as_deref())
    }
    fn release(&mut self) -> Result<(), Self::Error> {
        self.released += 1;
        Ok(())
    }
}

#[test]
fn noninteractive_stream_preserves_every_byte_without_keys() {
    let input = [0, 1, 9, 10, 127, 128, 255, b'x'];
    let mut output = Vec::new();
    stream(&mut input.as_slice(), &mut output).unwrap();
    assert_eq!(output, input);
}

#[test]
fn space_enter_and_quit_restore_the_owner() {
    let mut keys = FakeKeys::new(&[b" ", b"\n", b"q"]);
    let mut output = Vec::new();
    let mut pager = Pager::new(&mut keys, 2);
    pager
        .page(&mut "1\n2\n3\n4\n5\n".as_bytes(), &mut output)
        .unwrap();
    assert!(pager.stopped());
    assert_eq!(
        String::from_utf8(output).unwrap(),
        concat!(
            "1\n2\n--More-- (2 lines; Space/Enter/q)\n",
            "3\n4\n--More-- (2 lines; Space/Enter/q)\n",
            "5\n--More-- (2 lines; Space/Enter/q)\n",
        )
    );
    assert_eq!(keys.released, 1);
}

#[test]
fn explicit_budget_and_unterminated_long_lines_use_fixed_buffers() {
    let text = "x".repeat(160);
    let mut keys = FakeKeys::new(&[]);
    let mut output = Vec::new();
    Pager::new(&mut keys, 20)
        .page(&mut text.as_bytes(), &mut output)
        .unwrap();
    assert_eq!(output.len(), 162);
    assert_eq!(&output[80..81], b"\n");
    assert_eq!(&output[161..162], b"\n");
    assert_eq!(keys.released, 1);

    let mut keys = FakeKeys::new(&[b"q"]);
    let mut output = Vec::new();
    Pager::new(&mut keys, 2)
        .page(&mut "a\nb\nc\n".as_bytes(), &mut output)
        .unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "a\nb\n--More-- (2 lines; Space/Enter/q)\n"
    );
}

#[test]
fn eof_and_failures_still_release_and_preserve_error_kinds() {
    let mut keys = FakeKeys::new(&[]);
    let mut output = Vec::new();
    Pager::new(&mut keys, 20)
        .page(&mut "".as_bytes(), &mut output)
        .unwrap();
    assert!(output.is_empty());
    assert_eq!(keys.released, 1);

    struct Failed;
    impl Write for Failed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut keys = FakeKeys::new(&[]);
    let error = Pager::new(&mut keys, 20)
        .page(&mut "text\n".as_bytes(), &mut Failed)
        .unwrap_err();
    assert!(matches!(error, pager::PagerError::Output(_)));
    assert!(error.message().contains("output"));
    assert_eq!(keys.released, 1);

    let mut keys = FakeKeys::new(&[]);
    keys.fail_next = true;
    let error = Pager::new(&mut keys, 1)
        .page(&mut "a\nb\n".as_bytes(), &mut Vec::new())
        .unwrap_err();
    assert!(matches!(error, pager::PagerError::Keys(_)));
    assert!(error.message().contains("keyboard"));
    assert_eq!(keys.released, 1);
}

#[test]
fn quit_releases_and_stops_reading_a_never_ending_producer() {
    struct Endless {
        reads: usize,
    }
    impl io::Read for Endless {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            assert!(self.reads < 64, "pager kept reading after quit");
            let line = b"tail\n";
            let count = line.len().min(buffer.len());
            buffer[..count].copy_from_slice(&line[..count]);
            Ok(count)
        }
    }
    let mut keys = FakeKeys::new(&[b"q"]);
    let mut input = Endless { reads: 0 };
    let mut output = Vec::new();
    let mut pager = Pager::new(&mut keys, 2);
    pager.page(&mut input, &mut output).unwrap();
    assert!(pager.stopped());
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "tail\ntail\n--More-- (2 lines; Space/Enter/q)\n"
    );
    assert_eq!(input.reads, 2);
    assert_eq!(keys.released, 1);
}

#[test]
fn tabs_expand_to_eight_column_stops_when_wrapping() {
    let mut keys = FakeKeys::new(&[]);
    let mut output = Vec::new();
    let mut text = String::from("a\tb\n");
    text.push_str(&"x".repeat(79));
    text.push_str("\ty\n");
    text.push_str(&"\t".repeat(11));
    text.push('\n');
    Pager::new(&mut keys, 20)
        .page(&mut text.as_bytes(), &mut output)
        .unwrap();
    let mut expected = String::from("a       b\n");
    expected.push_str(&"x".repeat(79));
    expected.push_str(" \ny\n");
    expected.push_str(&" ".repeat(80));
    expected.push('\n');
    expected.push_str(&" ".repeat(8));
    expected.push('\n');
    assert_eq!(String::from_utf8(output).unwrap(), expected);
}

#[test]
fn a_line_of_exactly_eighty_columns_takes_one_row() {
    let mut keys = FakeKeys::new(&[b"q"]);
    let mut output = Vec::new();
    let text = format!("{}\nb\nc\n", "x".repeat(80));
    Pager::new(&mut keys, 2)
        .page(&mut text.as_bytes(), &mut output)
        .unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        format!("{}\nb\n--More-- (2 lines; Space/Enter/q)\n", "x".repeat(80))
    );
}

#[test]
fn keys_other_than_space_enter_and_q_are_ignored() {
    let mut keys = FakeKeys::new(&[b"z", b"\x1b[A", b"q"]);
    let mut output = Vec::new();
    Pager::new(&mut keys, 1)
        .page(&mut "a\nb\n".as_bytes(), &mut output)
        .unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "a\n--More-- (1 lines; Space/Enter/q)\n"
    );
    assert!(keys.keys.is_empty());
    assert_eq!(keys.released, 1);
}

#[test]
fn explicit_budgets_are_never_labelled_unknown_size() {
    let text: String = (1..=21).map(|n| format!("{n}\n")).collect();
    let mut keys = FakeKeys::new(&[b"q"]);
    let mut output = Vec::new();
    Pager::new(&mut keys, pager::UNKNOWN_LINES)
        .page(&mut text.as_bytes(), &mut output)
        .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(
        output.ends_with("20\n--More-- (20 lines; Space/Enter/q)\n"),
        "{output}"
    );

    let mut keys = FakeKeys::new(&[b"q"]);
    let mut output = Vec::new();
    Pager::unknown(&mut keys)
        .page(&mut text.as_bytes(), &mut output)
        .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(
        output.ends_with("20\n--More-- (unknown size; Space/Enter/q)\n"),
        "{output}"
    );
}

#[test]
fn observed_geometry_drives_pages_and_wrapping() {
    for (size, lines, budget) in [
        (Some((120, 43)), None, 41),
        (Some((40, 23)), None, 20),
        (Some((80, 2)), None, 1),
        (Some((u32::MAX, u32::MAX)), None, 64),
        (Some((80, 50)), Some(7), 7),
    ] {
        let mut keys = FakeKeys::new(&[b"q"]);
        let mut out = Vec::new();
        Pager::sized(&mut keys, size, lines).page(&mut "x\n".repeat(70).as_bytes(), &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().starts_with(&format!("{}--More-- ({budget} lines", "x\n".repeat(budget))));
    }
    let mut keys = FakeKeys::new(&[]);
    let mut out = Vec::new();
    Pager::sized(&mut keys, Some((5, 50)), None).page(&mut &b"abcdefgh\n"[..], &mut out).unwrap();
    assert_eq!(out,b"abcde\nfgh\n");
}
