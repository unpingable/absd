//! Editing for a graphical shell whose parent supplies raw pipe bytes.
//! Only the shell's prompt reader owns echo. Never drain child typeahead.
#[allow(dead_code)]
#[path = "../ssh/terminal/src/tty.rs"]
mod tty;
use std::io::{self, Read, Write};

pub fn read(
    input: &mut dyn Read,
    output: &mut dyn Write,
    text: &mut String,
    cancelled: &mut bool,
    primary: bool,
    prompt: Option<&str>,
) -> io::Result<usize> {
    let mut editor = tty::LineDiscipline::plain_lines();
    let label = if primary { prompt.unwrap_or("absd$ ") } else { "> " };
    editor.set_repaint_only(label.into());
    let mut submitted = Vec::new();
    let mut echo = Vec::new();
    let mut key = [0];
    loop {
        if input.read(&mut key)? == 0 {
            return Ok(0);
        }
        let events = editor.input(&key, &mut submitted, &mut echo);
        // Refusal leaves a tail in the pipe. Use the shell’s existing
        // discard-until-recovery path, never the ordinary Ctrl-C path.
        if editor.input_refused() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        if !echo.is_empty() {
            output.write_all(&echo)?;
            output.flush()?;
            echo.clear();
        }
        if events.interrupt {
            *cancelled = true;
            return Ok(0);
        }
        if events.eof {
            return Ok(0);
        }
        if submitted.len() > 1024 * 1024 {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        if submitted.last() == Some(&b'\n') {
            text.push_str(std::str::from_utf8(&submitted).map_err(|_| io::ErrorKind::InvalidData)?);
            return Ok(submitted.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repaint_preserves_line_and_uses_current_prompt() {
        for (primary, label) in [(true, "work$ "), (false, "> ")] {
            let mut out = Vec::new();
            let mut line = String::new();
            read(&mut &b"ab\x0cc\r"[..], &mut out, &mut line, &mut false, primary, Some("work$ ")).unwrap();
            assert_eq!(line, "abc\n");
            assert!(out.starts_with(format!("ab\x1b[2J\x1b[H{label}abc").as_bytes()));
        }
    }
    #[test]
    fn repaint_does_not_request_completion_or_add_a_prompt_on_cancel() {
        for keys in [&b"a\tb\r"[..], b"abc\x03", b"\x1b[A\r"] {
            let mut reference = tty::LineDiscipline::plain_lines();
            let (mut expected, mut echo) = (Vec::new(), Vec::new());
            let events = reference.input(keys, &mut expected, &mut echo);
            let (mut out, mut line, mut cancelled) = (Vec::new(), String::new(), false);
            read(&mut &keys[..], &mut out, &mut line, &mut cancelled, true, None).unwrap();
            assert_eq!(out, echo);
            assert_eq!(cancelled, events.interrupt);
            assert_eq!(line.as_bytes(), expected);
        }
    }
    #[test]
    fn refused_line_enters_shell_quarantine() {
        let mut input = &b"abc\xfftail\n"[..];
        let mut text = String::new();
        let mut cancelled = false;
        let result = read(&mut input, &mut vec![], &mut text, &mut cancelled, true, None);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert!(!cancelled && text.is_empty());
        assert_eq!(input, b"tail\n");
    }

    #[test]
    fn prompt_only() {
        let mut input = &b"catx\x7f\nprivate\n"[..];
        let mut out = vec![];
        let mut text = String::new();
        assert_eq!(
            read(&mut input, &mut out, &mut text, &mut false, true, None).unwrap(),
            4
        );
        assert_eq!(text, "cat\n");
        assert!(out.starts_with(b"catx"));
        assert_eq!(input, b"private\n");
    }
    #[test]
    fn visible_before_enter_and_never_execute_on_disconnect() {
        let mut out = vec![];
        assert_eq!(
            read(&mut &b"abc"[..], &mut out, &mut String::new(), &mut false, true, None).unwrap(),
            0
        );
        assert_eq!(out, b"abc");
    }
    #[test]
    fn cancel_discards_input() {
        let mut cancelled = false;
        let mut input = &b"quit\x03next\n"[..];
        let mut text = String::new();
        read(&mut input, &mut vec![], &mut text, &mut cancelled, true, None).unwrap();
        assert!(cancelled && text.is_empty());
        assert_eq!(input, b"next\n");
    }
}
