use std::io::{self, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Size {
    pub columns: usize,
    pub rows: usize,
}

impl Size {
    /// Terminal metadata uses zero for an axis whose size is unobserved.
    pub fn observed(columns: u32, rows: u32) -> Self {
        let columns = if columns == 0 { 80 } else { columns };
        let rows = if rows == 0 { 24 } else { rows };
        Self::new(columns as usize, rows as usize)
    }

    pub fn new(columns: usize, rows: usize) -> Self {
        Self {
            columns: columns.clamp(1, 240),
            rows: rows.clamp(1, 100),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Style {
    #[default]
    Normal,
    Brand,
    Header,
    Warning,
    High,
    Reserved,
    Good,
    Muted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cell {
    glyph: u8,
    style: Style,
    reverse: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grid {
    pub size: Size,
    cells: Vec<Cell>,
}

impl Grid {
    pub fn new(size: Size) -> Self {
        Self {
            size,
            cells: vec![
                Cell {
                    glyph: b' ',
                    style: Style::Normal,
                    reverse: false,
                };
                size.rows * size.columns
            ],
        }
    }

    pub fn line(&mut self, row: usize, text: &str, style: Style) {
        if row >= self.size.rows {
            return;
        }
        let start = row * self.size.columns;
        self.cells[start..start + self.size.columns].fill(Cell {
            glyph: b' ',
            style,
            reverse: false,
        });
        self.put(row, 0, text, style);
    }

    pub fn put(&mut self, row: usize, col: usize, text: &str, style: Style) {
        if row >= self.size.rows || col >= self.size.columns {
            return;
        }
        let start = row * self.size.columns + col;
        let end = (row + 1) * self.size.columns;
        for (cell, ch) in self.cells[start..end].iter_mut().zip(text.chars()) {
            cell.style = style;
            cell.glyph = if ch.is_ascii_graphic() || ch == ' ' {
                ch as u8
            } else {
                b'?'
            };
        }
    }

    pub fn reverse(&mut self, row: usize, col: usize, width: usize) {
        if row < self.size.rows && col < self.size.columns {
            let start = row * self.size.columns + col;
            for cell in &mut self.cells[start..start + width.min(self.size.columns - col)] {
                cell.reverse = true;
            }
        }
    }

    /// Capture each complete row's SGR attributes without terminal navigation.
    pub fn dump_sgr(&self, theme: Theme) -> String {
        let mut out = Vec::new();
        for row in self.cells.chunks_exact(self.size.columns) {
            write_cells(&mut out, row, theme);
            out.extend_from_slice(b"\x1b[0m\n");
        }
        String::from_utf8(out).expect("ASCII grid")
    }

    pub fn dump(&self) -> String {
        let mut dump = String::new();
        for row in self.cells.chunks_exact(self.size.columns) {
            let end = row
                .iter()
                .rposition(|c| c.glyph != b' ')
                .map_or(0, |i| i + 1);
            dump.extend(row[..end].iter().map(|cell| char::from(cell.glyph)));
            dump.push('\n');
        }
        dump
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Back,
    Backspace,
    Help,
    Search,
    Filter,
    Tree,
    Sort,
    Quit,
    Mouse { button: u8, col: usize, row: usize },
    Char(u8),
    Ignore,
}

impl Key {
    pub fn decode(bytes: &[u8]) -> Self {
        match bytes {
            b"\x1b[A" | b"\x1bOA" => Self::Up,
            b"\x1b[B" | b"\x1bOB" => Self::Down,
            b"\x1b[5~" => Self::PageUp,
            b"\x1b[6~" => Self::PageDown,
            b"\x1b[H" | b"\x1bOH" => Self::Home,
            b"\x1b[F" | b"\x1bOF" => Self::End,
            b"\r" | b"\n" => Self::Enter,
            b"\x1b" | b"\x1b[D" => Self::Back,
            b"\x7f" | b"\x08" => Self::Backspace,
            b"\x1bOP" | b"\x1b[11~" => Self::Help,
            b"\x1bOR" | b"\x1b[13~" => Self::Search,
            b"\x1bOS" | b"\x1b[14~" => Self::Filter,
            b"\x1b[15~" => Self::Tree,
            b"\x1b[17~" => Self::Sort,
            b"\x1b[21~" => Self::Quit,
            [key] if key.is_ascii_graphic() || *key == b' ' => Self::Char(*key),
            bytes if bytes.starts_with(b"\x1b[<") && bytes.ends_with(b"M") => {
                decode_mouse(&bytes[3..bytes.len() - 1]).unwrap_or(Self::Ignore)
            }
            _ => Self::Ignore,
        }
    }
}

fn decode_mouse(bytes: &[u8]) -> Option<Key> {
    let mut fields = std::str::from_utf8(bytes).ok()?.split(';');
    let button = fields.next()?.parse().ok()?;
    let col = fields.next()?.parse::<usize>().ok()?.checked_sub(1)?;
    let row = fields.next()?.parse::<usize>().ok()?.checked_sub(1)?;
    (fields.next().is_none() && matches!(button, 0 | 64 | 65)).then_some(Key::Mouse {
        button,
        col,
        row,
    })
}

/// The owner may batch ordinary keys together or split an escape sequence.
#[derive(Default)]
pub struct Keys {
    bytes: std::collections::VecDeque<u8>,
}

impl Keys {
    pub fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend(bytes);
    }

    pub fn pending(&self) -> bool {
        !self.bytes.is_empty()
    }

    pub fn take(&mut self, expired: bool) -> Option<Key> {
        let first = *self.bytes.front()?;
        if first != 27 {
            self.bytes.pop_front();
            return Some(Key::decode(&[first]));
        }
        let length = match self.bytes.get(1) {
            Some(b'[' | b'O') => (2..self.bytes.len())
                .find(|&i| matches!(self.bytes[i], 0x40..=0x7e))
                .map(|i| i + 1),
            Some(_) => Some(1),
            None => None,
        };
        if let Some(length) = length {
            let bytes: Vec<_> = self.bytes.drain(..length).collect();
            return Some(Key::decode(&bytes));
        }
        if expired || self.bytes.len() > 32 {
            let incomplete = self.bytes.len() != 1;
            self.bytes.clear();
            return Some(if incomplete { Key::Ignore } else { Key::Back });
        }
        None
    }
}

pub enum Event {
    Key(Key),
    Refresh,
    Closed,
}

/// Backend obligations are a bounded wait, observed extent, and cell display.
pub trait Terminal {
    fn size(&self) -> Size;
    fn event(&mut self, ticks: u64) -> Result<Event, String>;
    fn draw(&mut self, grid: Grid) -> io::Result<usize>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Theme {
    Default,
    Light,
    HighContrast,
    Mono,
}

impl Theme {
    fn attr(self, style: Style) -> &'static [u8] {
        match (self, style) {
            (_, Style::Normal) => b"\x1b[0m",
            (_, Style::Brand) => b"\x1b[0;1;7m",
            (Self::Mono, Style::Warning | Style::High | Style::Header | Style::Good)
            | (_, Style::Header) => b"\x1b[0;1m",
            (Self::HighContrast, Style::Muted) => b"\x1b[0m",
            (_, Style::Muted) => b"\x1b[0;2m",
            (Self::Mono, Style::Reserved) => b"\x1b[0m",
            (Self::Light, Style::Warning) => b"\x1b[0;1;35m",
            (_, Style::Warning) => b"\x1b[0;1;33m",
            (_, Style::High) => b"\x1b[0;1;31m",
            (Self::Light, Style::Reserved) => b"\x1b[0;1;34m",
            (_, Style::Reserved) => b"\x1b[0;1;36m",
            (_, Style::Good) => b"\x1b[0;1;32m",
        }
    }
}

fn write_cells(bytes: &mut Vec<u8>, cells: &[Cell], theme: Theme) {
    let mut active = None;
    for cell in cells {
        let attrs = (cell.style, cell.reverse);
        if active != Some(attrs) {
            bytes.extend_from_slice(theme.attr(cell.style));
            if cell.reverse {
                bytes.extend_from_slice(b"\x1b[7m");
            }
            active = Some(attrs);
        }
        bytes.push(cell.glyph);
    }
}

pub struct Escape<W> {
    out: W,
    theme: Theme,
    previous: Option<Grid>,
}

impl<W: Write> Escape<W> {
    pub fn new(out: W, theme: Theme) -> Self {
        Self {
            out,
            theme,
            previous: None,
        }
    }

    pub fn enter(&mut self) -> io::Result<()> {
        self.out
            .write_all(b"\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h")?;
        self.out.flush()
    }

    pub fn leave(&mut self) -> io::Result<()> {
        self.out
            .write_all(b"\x1b[0m\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l")?;
        self.out.flush()
    }

    pub fn draw(&mut self, grid: Grid) -> io::Result<usize> {
        let previous = self.previous.as_ref().filter(|old| old.size == grid.size);
        let mut bytes = Vec::new();
        if previous.is_none() {
            bytes.extend_from_slice(b"\x1b[0m\x1b[2J");
        }
        let cols = grid.size.columns;
        for (row, cells) in grid.cells.chunks_exact(cols).enumerate() {
            let old = previous.map(|old| &old.cells[row * cols..][..cols]);
            let changed = |col: usize| {
                old.map_or(
                    cells[col].glyph != b' '
                        || cells[col].style != Style::Normal
                        || cells[col].reverse,
                    |old| old[col] != cells[col],
                )
            };
            let Some(first) = (0..cols).find(|&col| changed(col)) else {
                continue;
            };
            let last = (first..cols).rfind(|&col| changed(col)).unwrap_or(first);
            write!(bytes, "\x1b[{};{}H", row + 1, first + 1)?;
            write_cells(&mut bytes, &cells[first..=last], self.theme);
        }
        if !bytes.is_empty() {
            bytes.extend_from_slice(b"\x1b[0m");
            self.out.write_all(&bytes)?;
            self.out.flush()?;
        }
        self.previous = Some(grid);
        Ok(bytes.len())
    }
}
