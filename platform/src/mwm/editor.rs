//! A bounded line discipline for the installed ed process. Output is plain
//! text, including file contents. Never interpret commands from this stream.
use super::Canvas;
use std::collections::VecDeque;

#[derive(Default)]
pub struct Editor {
    transcript: VecDeque<u8>,
    draft: Vec<u8>,
    sent: VecDeque<u8>,
    truncated: bool,
    notice: &'static str,
}

impl Editor {
    pub fn output(&mut self, text: &[u8]) {
        for &byte in text {
            if self.transcript.len() == 8192 {
                self.transcript.pop_front();
            }
            self.transcript.push_back(match byte {
                b' '..=b'~' | b'\n' => byte,
                b'\t' => b' ',
                b'\r' => continue,
                _ => b'?',
            });
        }
    }

    pub fn input(&mut self, key: u8) {
        if self.truncated && key != 21 {
            return;
        }
        self.truncated = false;
        self.notice = "";
        match key {
            0x7f => {
                self.draft.pop();
            }
            21 => self.draft.clear(),
            b'\n' => {
                if self.sent.len() + self.draft.len() + 1 > 4096 {
                    self.notice = "Busy. Press Enter to retry.";
                    return;
                }
                let mut line = std::mem::take(&mut self.draft);
                line.push(b'\n');
                self.output(&line);
                self.sent.extend(line);
            }
            b' '..=b'~' | b'\t' => {
                if self.draft.len() == 512 {
                    self.truncated = true;
                    self.notice = "Line full. Ctrl-U clears.";
                } else {
                    self.draft.push(key);
                }
            }
            _ => {}
        }
    }

    pub fn flush(&mut self, send: impl FnOnce(&[u8]) -> Result<usize, i64>) -> Result<(), i64> {
        let (bytes, _) = self.sent.as_slices();
        if bytes.is_empty() {
            return Ok(());
        }
        match send(bytes) {
            Ok(n) => {
                self.sent.drain(..n);
                Ok(())
            }
            Err(-11) => Ok(()),
            Err(code) => Err(code),
        }
    }

    pub fn draw(&self, canvas: &mut Canvas) {
        let (columns, rows) = canvas.size();
        canvas.clear(super::canvas::rgb(0x10));
        let mut lines = vec![vec![]];
        for &b in &self.transcript {
            if b == b'\n' {
                lines.push(vec![]);
            } else {
                if lines.last().unwrap().len() == columns {
                    lines.push(vec![]);
                }
                lines.last_mut().unwrap().push(b);
            }
        }
        let first = lines.len().saturating_sub(rows.saturating_sub(2));
        for (i, line) in lines[first..].iter().enumerate() {
            canvas.text_at(0, i, line);
        }
        if rows >= 2 {
            let prompt = if self.notice.is_empty() {
                "a  .  w NAME  q    F4 hide   F8 resize"
            } else {
                self.notice
            };
            canvas.text_at(0, rows - 2, prompt.as_bytes());
        }
        let offset = self.draft.len().saturating_sub(columns.saturating_sub(3));
        canvas.text_at(0, rows - 1, if offset > 0 { b"< " } else { b"> " });
        for (i, &b) in self.draft[offset..].iter().enumerate() {
            canvas.text_at(i + 2, rows - 1, &[if b == b'\t' { b' ' } else { b }]);
        }
        canvas.text_at(2 + self.draft.len() - offset, rows - 1, b"_");
    }
}

#[cfg(target_os = "absd")]
pub fn spawn() -> std::io::Result<std::process::Child> {
    use std::process::{Command, Stdio};
    // The desktop launches a text editor only. Do not hand its shell
    // escapes a process creation right or delegate diagnostics.
    let old = absd_runtime::process::deny_spawn_to_children(true);
    absd_runtime::process::omit_diagnostics_next_child();
    absd_runtime::process::merge_output_for_children(true);
    let result = Command::new("/bin/ed")
        .args(["-p", "* "])
        .current_dir("/home/operator")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    absd_runtime::process::merge_output_for_children(false);
    absd_runtime::process::cancel_omit_diagnostics_next_child();
    absd_runtime::process::deny_spawn_to_children(old);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_and_partial_writes_preserve_submitted_lines() {
        let mut editor = Editor::default();
        for byte in b"a\nhelo\x7flo\n.\nw note\n" {
            editor.input(*byte);
        }
        editor.flush(|_| Err(-11)).unwrap();
        assert_eq!(editor.flush(|_| Err(-32)), Err(-32));
        let mut actual = Vec::new();
        for _ in 0..20 {
            editor
                .flush(|bytes| {
                    let n = bytes.len().min(2);
                    actual.extend_from_slice(&bytes[..n]);
                    Ok(n)
                })
                .unwrap();
        }
        assert_eq!(actual, b"a\nhello\n.\nw note\n");
    }

    #[test]
    fn oversized_line_must_not_submit_a_prefix() {
        let mut editor = Editor::default();
        for _ in 0..513 {
            editor.input(b'a');
        }
        editor.input(b'\n');
        assert!(editor.sent.is_empty());
        editor.input(21);
        editor.input(b'q');
        editor.input(b'\n');
        assert_eq!(editor.sent, b"q\n");
    }

    #[test]
    fn zero_row_canvas_is_rejected_at_creation() {
        assert!(std::panic::catch_unwind(|| Canvas::new(80, 0)).is_err());
    }

    #[test]
    fn resize_keeps_draft_and_escapes_are_inert() {
        let mut editor = Editor::default();
        editor.output(b"note\x1b[2J");
        editor.input(b'a');
        for cols in [60, 100] {
            let mut c = Canvas::new(cols, 20);
            editor.draw(&mut c);
            assert_eq!(c.cell(0, 0).byte, b'n');
            assert_eq!(c.cell(4, 0).byte, b'?');
            assert_eq!(c.cell(2, 19).byte, b'a');
        }
        editor.output(&[b'1'; 8193]);
        assert_eq!(editor.transcript.len(), 8192);
    }
}
