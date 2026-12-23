use std::collections::VecDeque;
use std::io;
use std::process::{Child, ExitStatus};

use super::{Canvas, canvas};

const MAX_PENDING: usize = 4096;
const MAX_ESCAPE: usize = 64;

#[derive(Debug)]
enum Escape {
    None,
    Start,
    Csi(Vec<u8>),
    Osc,
    OscEscape,
}

pub struct Terminal {
    canvas: Canvas,
    input: VecDeque<u8>,
    escape: Escape,
    exit_reported: bool,
}

impl Terminal {
    pub fn new(columns: usize, rows: usize) -> Self {
        Self {
            canvas: Canvas::new(columns, rows),
            input: VecDeque::new(),
            escape: Escape::None,
            exit_reported: false,
        }
    }

    pub fn canvas(&self) -> &Canvas {
        &self.canvas
    }

    pub fn canvas_mut(&mut self) -> &mut Canvas {
        &mut self.canvas
    }

    pub fn text(&self) -> String {
        let mut lines = Vec::new();
        let (_, rows) = self.canvas.size();
        for row in 0..rows {
            let cells = (0..self.canvas.size().0)
                .map(|column| self.canvas.cell(column, row).byte)
                .collect::<Vec<_>>();
            let end = cells
                .iter()
                .rposition(|byte| *byte != b' ')
                .map_or(0, |at| at + 1);
            lines.push(String::from_utf8_lossy(&cells[..end]).into_owned());
        }
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        if lines.is_empty() {
            String::new()
        } else {
            lines.join("\n") + "\n"
        }
    }

    pub fn write_output(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.write_byte(*byte);
        }
    }

    pub fn queue_input(&mut self, bytes: &[u8]) {
        if bytes.len() > MAX_PENDING || self.input.len() + bytes.len() > MAX_PENDING {
            let discard = self.input.len() + bytes.len() - MAX_PENDING.min(bytes.len());
            self.input.drain(..discard.min(self.input.len()));
            self.input.extend(
                bytes
                    .iter()
                    .skip(bytes.len() - MAX_PENDING.min(bytes.len())),
            );
            self.write_output(b"\r\n[input discarded]\r\n");
        } else {
            self.input.extend(bytes);
        }
    }

    pub fn write_input_with<F>(&mut self, mut write: F) -> Result<(), i64>
    where
        F: FnMut(&[u8]) -> Result<usize, i64>,
    {
        let (bytes, _) = self.input.as_slices();
        if bytes.is_empty() {
            return Ok(());
        }
        match write(bytes) {
            Ok(0) | Err(-11) => Ok(()),
            Ok(count) => {
                self.input.drain(..count);
                Ok(())
            }
            Err(code) => Err(code),
        }
    }

    pub fn clear_input(&mut self) {
        self.input.clear();
    }

    pub fn take_input(&mut self) -> Vec<u8> {
        self.input.drain(..).collect()
    }

    pub fn pending_bytes(&self) -> usize {
        self.input.len()
            + match &self.escape {
                Escape::None | Escape::Start | Escape::Osc | Escape::OscEscape => 0,
                Escape::Csi(bytes) => bytes.len(),
            }
    }

    pub fn poll_child(&mut self, child: &mut Child) -> io::Result<Option<ExitStatus>> {
        let status = child.try_wait()?;
        if let Some(status) = status {
            if !self.exit_reported {
                self.exit_reported = true;
                self.write_output(format!("\r\n[process exited: {status}]\r\n").as_bytes());
            }
            return Ok(Some(status));
        }
        Ok(None)
    }

    fn write_byte(&mut self, byte: u8) {
        match &mut self.escape {
            Escape::Start => {
                self.escape = match byte {
                    b'[' => Escape::Csi(Vec::new()),
                    b']' => Escape::Osc,
                    _ => Escape::None,
                };
            }
            Escape::Csi(sequence) => {
                if sequence.len() >= MAX_ESCAPE {
                    self.escape = Escape::None;
                    return;
                }
                sequence.push(byte);
                if (0x40..=0x7e).contains(&byte) {
                    let sequence = std::mem::replace(&mut self.escape, Escape::None);
                    let Escape::Csi(sequence) = sequence else {
                        unreachable!()
                    };
                    self.execute_csi(&sequence);
                }
            }
            Escape::Osc => {
                if byte == 7 {
                    self.escape = Escape::None;
                } else if byte == 0x1b {
                    self.escape = Escape::OscEscape;
                }
            }
            Escape::OscEscape => {
                self.escape = if byte == b'\\' {
                    Escape::None
                } else {
                    Escape::Osc
                };
            }
            Escape::None => match byte {
                0x1b => self.escape = Escape::Start,
                b'\n' | b'\r' | b'\t' | 8 | 0x20..=0x7e => self.canvas.write_byte(byte),
                0x7f => self.canvas.backspace(),
                _ => self.canvas.write_byte(b'?'),
            },
        }
    }

    fn execute_csi(&mut self, sequence: &[u8]) {
        let Some((&operation, body)) = sequence.split_last() else {
            return;
        };
        let parameters = body.strip_prefix(b"?").unwrap_or(body);
        let values = parameters
            .split(|byte| *byte == b';')
            .map(|part| {
                std::str::from_utf8(part)
                    .ok()
                    .and_then(|text| text.parse::<usize>().ok())
            })
            .collect::<Vec<_>>();
        let value =
            |index: usize, default: usize| values.get(index).copied().flatten().unwrap_or(default);
        match operation {
            b'H' | b'f' => {
                let row = value(0, 1).saturating_sub(1);
                let column = value(1, 1).saturating_sub(1);
                self.canvas.set_cursor(column, row);
            }
            b'A' => {
                let (column, row) = self.canvas.cursor();
                self.canvas
                    .set_cursor(column, row.saturating_sub(value(0, 1)));
            }
            b'B' => {
                let (column, row) = self.canvas.cursor();
                self.canvas
                    .set_cursor(column, row.saturating_add(value(0, 1)));
            }
            b'C' => {
                let (column, row) = self.canvas.cursor();
                self.canvas
                    .set_cursor(column.saturating_add(value(0, 1)), row);
            }
            b'D' => {
                let (column, row) = self.canvas.cursor();
                self.canvas
                    .set_cursor(column.saturating_sub(value(0, 1)), row);
            }
            b'J' if value(0, 0) >= 2 => self.canvas.clear(canvas::rgb(0x10)),
            b'K' => {
                let (column, row) = self.canvas.cursor();
                let columns = self.canvas.size().0;
                let range: Vec<usize> = match value(0, 0) {
                    0 => (column..columns).collect(),
                    1 => (0..=column).collect(),
                    _ => (0..columns).collect(),
                };
                for column in range {
                    self.canvas.set_cell(column, row, b' ');
                }
            }
            _ => {}
        }
    }
}

#[cfg(target_os = "absd")]
pub fn spawn_shell(columns: u32, rows: u32) -> io::Result<Child> {
    use std::process::{Command, Stdio};

    let size = absd_runtime::terminal::Size {
        columns,
        rows,
        source: absd_runtime::terminal::LOCAL,
    };
    let accounted = absd_runtime::process::account_mode()
        .map_err(|code| io::Error::other(format!("terminal account mode: {code}")))?;
    let (publisher, ticket) = if accounted {
        let ticket = absd_runtime::terminal::Publisher::arm_next_child(size)
            .map_err(|code| io::Error::other(format!("terminal child: {code}")))?;
        (None, Some(ticket))
    } else {
        let publisher = absd_runtime::terminal::Publisher::new(size)
            .map_err(|code| io::Error::other(format!("terminal size: {code}")))?;
        publisher
            .give_next_child()
            .map_err(|code| io::Error::other(format!("terminal child: {code}")))?;
        (Some(publisher), None)
    };
    absd_runtime::process::merge_output_for_children(true);
    let spawned = Command::new("/bin/absd-sh")
        .arg("--edit-prompt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    absd_runtime::process::merge_output_for_children(false);
    if spawned.is_err() {
        absd_runtime::terminal::cancel_next_child();
    }
    let mut child = spawned?;
    if let Some(ticket) = ticket {
        match ticket.finish() {
            Ok(publisher) => drop(publisher),
            Err(code) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::other(format!("terminal materialization: {code}")));
            }
        }
    }
    drop(publisher);
    Ok(child)
}

#[cfg(target_os = "absd")]
pub fn read_shell(child: &mut Child) -> io::Result<Vec<u8>> {
    use std::os::absd::process::AsRawHandle;

    let Some(output) = child.stdout.as_mut() else {
        return Ok(Vec::new());
    };
    let mut bytes = [0; 1024];
    match absd_runtime::pipe_ready::read(output.as_raw_handle(), &mut bytes) {
        Ok(count) => Ok(bytes[..count].to_vec()),
        Err(-11 | -32) => Ok(Vec::new()),
        Err(code) => Err(io::Error::other(format!("shell output: {code}"))),
    }
}

#[cfg(target_os = "absd")]
pub fn write_shell(child: &mut Child, bytes: &[u8]) -> Result<usize, i64> {
    use std::os::absd::process::AsRawHandle;

    let Some(input) = child.stdin.as_mut() else {
        return Err(-32);
    };
    absd_runtime::pipe_ready::write(input.as_raw_handle(), bytes)
}
