//! The ASCII xterm profile used by the managed console.
use crate::{BACKGROUND, FOREGROUND, MAX_ROWS, TextConsole};

pub const MAX_COLUMNS: usize = 256;
const CELLS: usize = MAX_ROWS * MAX_COLUMNS;
const STRING_LIMIT: u16 = 4096;
const COLORS: [u32; 16] = [
    0x000000, 0xcd0000, 0x00cd00, 0xcdcd00, 0x0000ee, 0xcd00cd, 0x00cdcd, 0xe5e5e5, 0x7f7f7f,
    0xff0000, 0x00ff00, 0xffff00, 0x5c5cff, 0xff00ff, 0x00ffff, 0xffffff,
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Cell {
    byte: u8,
    fg: u8,
    bg: u8,
    style: u8,
}

const BLANK: Cell = Cell {
    byte: 0,
    fg: 0,
    bg: 0,
    style: 0,
};
const BOLD: u8 = 1;
const UNDERLINE: u8 = 2;
const REVERSE: u8 = 4;

impl Cell {
    fn erase(self) -> Self {
        Self {
            bg: self.bg,
            ..BLANK
        }
    }

    fn appearance(self) -> (u8, u32, u32, bool, bool) {
        let (fg, bg) = self.colors();
        let underline = self.style & UNDERLINE != 0;
        let byte = if self.byte == 0 { b' ' } else { self.byte };
        let ink = byte != b' ' || underline;
        (
            byte,
            if ink { fg } else { 0 },
            bg,
            ink && self.style & BOLD != 0,
            underline,
        )
    }

    fn colors(self) -> (u32, u32) {
        let foreground = if self.fg == 0 {
            FOREGROUND
        } else {
            let color = self.fg as usize - 1;
            COLORS[if self.style & BOLD != 0 {
                color | 8
            } else {
                color
            }]
        };
        let background = if self.bg == 0 {
            BACKGROUND
        } else {
            COLORS[self.bg as usize - 1]
        };
        if self.style & REVERSE != 0 {
            (background, foreground)
        } else {
            (foreground, background)
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Cursor {
    x: usize,
    y: usize,
    wrap: bool,
    attributes: Cell,
}

const HOME: Cursor = Cursor {
    x: 0,
    y: 0,
    wrap: false,
    attributes: BLANK,
};

struct Screen {
    cells: [Cell; CELLS],
    cursor: Cursor,
    saved: Cursor,
    top: usize,
    bottom: usize,
}

impl Screen {
    const fn new() -> Self {
        Self {
            cells: [BLANK; CELLS],
            cursor: HOME,
            saved: HOME,
            top: 0,
            bottom: 0,
        }
    }

    fn reset(&mut self, rows: usize) {
        self.cells.fill(BLANK);
        self.cursor = HOME;
        self.saved = HOME;
        self.top = 0;
        self.bottom = rows - 1;
    }
}

#[derive(Clone, Copy)]
enum Parse {
    Text,
    Esc,
    SingleShift,
    Intermediate,
    Csi,
    IgnoreCsi,
    String { bell: bool, remaining: u16 },
    StringEscape,
}

/// Cached cells are the source of truth for scrolls, erase, cursor overlays,
/// and alternate-screen switches. Scrolling redraws changed cells from RAM.
pub struct Terminal {
    screens: [Screen; 2],
    alternate: bool,
    parse: Parse,
    private: bool,
    params: [u16; 16],
    param: usize,
    cursor_hidden: bool,
    overlay: Option<(usize, usize, Cell)>,
    foreground: bool,
    frame_dirty: bool,
    application_cursor: bool,
    application_keypad: bool,
}

impl Terminal {
    pub const fn new() -> Self {
        Self {
            screens: [Screen::new(), Screen::new()],
            alternate: false,
            parse: Parse::Text,
            private: false,
            params: [0; 16],
            param: 0,
            cursor_hidden: false,
            overlay: None,
            foreground: false,
            frame_dirty: false,
            application_cursor: false,
            application_keypad: false,
        }
    }

    pub fn fits(raster: &TextConsole<'_>) -> bool {
        (1..=MAX_COLUMNS).contains(&raster.columns()) && raster.rows() != 0
    }

    pub fn key_modes(&self) -> (bool, bool) {
        (self.application_cursor, self.application_keypad)
    }

    pub fn reset_cells(&mut self, rows: usize) {
        for screen in &mut self.screens {
            screen.reset(rows);
        }
        self.alternate = false;
        self.overlay = None;
        self.frame_dirty = false;
        self.parse = Parse::Text;
        self.cursor_hidden = false;
        self.application_cursor = false;
        self.application_keypad = false;
    }

    pub fn reset(&mut self, raster: &mut TextConsole<'_>, frame: &mut [u8]) {
        self.reset_cells(raster.rows());
        raster.clear(frame);
    }

    fn start_csi(&mut self) {
        self.params.fill(0);
        self.param = 0;
        self.private = false;
        self.parse = Parse::Csi;
    }

    fn screen(&mut self) -> &mut Screen {
        &mut self.screens[usize::from(self.alternate)]
    }

    pub fn invalidate_frame(&mut self) {
        self.frame_dirty = true;
    }

    pub fn leave(&mut self, raster: &mut TextConsole<'_>, frame: &mut [u8]) {
        let mut between = || {};
        let mut target = Draw::new(raster, frame, self.overlay.take(), &mut between);
        if !self.frame_dirty {
            target.uncover();
        }
        raster.resume_at(self.position());
        self.foreground = false;
    }

    pub fn position(&self) -> (usize, usize) {
        let cursor = self.screens[usize::from(self.alternate)].cursor;
        (cursor.x, cursor.y)
    }

    pub fn foreground(
        &mut self,
        raster: &mut TextConsole<'_>,
        frame: &mut [u8],
        active: bool,
        mut between: impl FnMut(),
    ) {
        let mut target = Draw::new(raster, frame, self.overlay.take(), &mut between);
        self.refresh(&mut target);
        self.foreground = active;
        self.switch_screen(&mut target, false);
        self.parse = Parse::Text;
        self.cursor_hidden = false;
        self.application_cursor = false;
        self.application_keypad = false;
        let rows = target.rows();
        let screen = self.screen();
        screen.cursor.attributes = BLANK;
        screen.cursor.wrap = false;
        screen.saved = screen.cursor;
        screen.top = 0;
        screen.bottom = rows - 1;
        self.finish(&mut target);
    }

    pub fn write(
        &mut self,
        raster: &mut TextConsole<'_>,
        frame: &mut [u8],
        bytes: &[u8],
        mut between: impl FnMut(),
    ) {
        let mut target = Draw::new(raster, frame, self.overlay.take(), &mut between);
        self.refresh(&mut target);
        // Plain output only moves forward vertically. Count delayed wraps
        // as well as line feeds, then move the rows once. Never pre-scroll
        // across a margin or interpret a partial escape as plain output.
        if bytes.len() <= 256 && matches!(self.parse, Parse::Text) {
            let screen = self.screen();
            if screen.cursor.y == screen.bottom {
                let width = target.columns();
                let mut x = screen.cursor.x;
                let mut wrap = screen.cursor.wrap;
                let mut lines = 0;
                for &byte in bytes {
                    match byte {
                        b'\r' => {
                            x = 0;
                            wrap = false;
                        }
                        b'\n' => {
                            lines += 1;
                            wrap = false;
                        }
                        b' '..=b'~' => {
                            if wrap {
                                x = 0;
                                lines += 1;
                            }
                            wrap = x + 1 == width;
                            if !wrap {
                                x += 1;
                            }
                        }
                        _ => {
                            lines = 0;
                            break;
                        }
                    }
                }
                if lines >= 2 && lines <= screen.bottom - screen.top {
                    target.scroll(screen, false, lines);
                    screen.cursor.y -= lines;
                }
            }
        }
        for &byte in bytes {
            self.parse(&mut target, byte);
        }
        self.finish(&mut target);
    }

    fn refresh(&mut self, target: &mut Draw<'_, '_>) {
        if core::mem::take(&mut self.frame_dirty) {
            target.overlay = None;
            let columns = target.columns();
            for (i, &cell) in self.screen().cells[..columns * target.rows()]
                .iter()
                .enumerate()
            {
                target.cell(i % columns, i / columns, cell);
            }
        }
    }

    fn finish(&mut self, target: &mut Draw<'_, '_>) {
        let desired = if self.cursor_hidden {
            None
        } else {
            let (x, y) = self.position();
            Some((x, y, self.screen().cells[y * target.columns() + x]))
        };
        if target.overlay != desired {
            target.uncover();
            if let Some((x, y, cell)) = desired {
                target.cursor(x, y, cell, true);
            }
        }
        self.overlay = desired;
    }

    fn start_string(&mut self, bell: bool) {
        self.parse = Parse::String {
            bell,
            remaining: STRING_LIMIT,
        };
    }

    fn parse(&mut self, target: &mut Draw<'_, '_>, byte: u8) {
        if matches!(byte, 0x18 | 0x1a) {
            self.parse = Parse::Text;
            return;
        }
        if matches!(self.parse, Parse::StringEscape) {
            self.parse = if byte == b'\\' {
                Parse::Text
            } else {
                Parse::Esc
            };
            if byte == b'\\' {
                return;
            }
        }
        if !matches!(self.parse, Parse::String { .. }) {
            match byte {
                b'\r' | b'\n' | 0x0b | 0x0c | b'\t' | 8 => {
                    let screen = self.screen();
                    screen.cursor.wrap = false;
                    match byte {
                        b'\r' => screen.cursor.x = 0,
                        b'\n' | 0x0b | 0x0c => target.index(screen),
                        b'\t' => {
                            screen.cursor.x =
                                (screen.cursor.x / 8 * 8 + 8).min(target.columns() - 1)
                        }
                        _ => screen.cursor.x = screen.cursor.x.saturating_sub(1),
                    }
                    return;
                }
                0x1b => {
                    self.parse = Parse::Esc;
                    return;
                }
                0..=0x1f | 0x7f => return,
                _ => {}
            }
        }
        match self.parse {
            Parse::Text => match byte {
                0x8e | 0x8f => self.parse = Parse::SingleShift,
                0x9b => self.start_csi(),
                0x90 | 0x98 | 0x9d..=0x9f => self.start_string(byte == 0x9d),
                b' '..=b'~' => {
                    let screen = self.screen();
                    if screen.cursor.wrap {
                        screen.cursor.x = 0;
                        screen.cursor.wrap = false;
                        target.index(screen);
                    }
                    let Cursor {
                        x,
                        y,
                        mut attributes,
                        ..
                    } = screen.cursor;
                    attributes.byte = byte;
                    screen.cells[y * target.columns() + x] = attributes;
                    target.cell(x, y, attributes);
                    if x + 1 == target.columns() {
                        screen.cursor.wrap = true;
                    } else {
                        screen.cursor.x += 1;
                    }
                }
                _ => {}
            },
            Parse::Esc => {
                self.parse = Parse::Text;
                match byte {
                    b'[' => self.start_csi(),
                    b']' | b'P' | b'X' | b'^' | b'_' => self.start_string(byte == b']'),
                    b'N' | b'O' => self.parse = Parse::SingleShift,
                    0x20..=0x2f => self.parse = Parse::Intermediate,
                    b'=' if self.foreground => self.application_keypad = true,
                    b'>' => self.application_keypad = false,
                    b'7' => self.screen().saved = self.screen().cursor,
                    b'8' => self.screen().cursor = self.screen().saved,
                    b'D' => target.index(self.screen()),
                    b'E' => {
                        self.screen().cursor.x = 0;
                        target.index(self.screen());
                    }
                    b'M' => target.reverse_index(self.screen()),
                    b'c' => {
                        target.erase(self.screen(), 0, target.columns() * target.rows(), BLANK);
                        self.reset_cells(target.rows());
                    }
                    _ => {}
                }
            }
            Parse::SingleShift => self.parse = Parse::Text,
            Parse::Intermediate | Parse::IgnoreCsi => {
                if matches!(self.parse, Parse::Intermediate) && (0x30..=0x7e).contains(&byte)
                    || matches!(self.parse, Parse::IgnoreCsi) && (0x40..=0x7e).contains(&byte)
                {
                    self.parse = Parse::Text;
                }
            }
            Parse::String { bell, remaining } => {
                self.parse = match byte {
                    0x1b => Parse::StringEscape,
                    0x9c => Parse::Text,
                    7 if bell => Parse::Text,
                    _ if remaining == 1 => Parse::Text,
                    _ => Parse::String {
                        bell,
                        remaining: remaining - 1,
                    },
                };
            }
            Parse::StringEscape => unreachable!(),
            Parse::Csi => match byte {
                b'?' if !self.private && self.param == 0 && self.params[0] == 0 => {
                    self.private = true
                }
                b'0'..=b'9' => {
                    let param = &mut self.params[self.param];
                    *param = param
                        .saturating_mul(10)
                        .saturating_add(u16::from(byte - b'0'));
                }
                b';' if self.param + 1 < self.params.len() => self.param += 1,
                0x40..=0x7e => {
                    self.parse = Parse::Text;
                    self.csi(target, byte);
                }
                _ => self.parse = Parse::IgnoreCsi,
            },
        }
    }

    fn switch_screen(&mut self, target: &mut Draw<'_, '_>, alternate: bool) {
        if self.alternate == alternate {
            return;
        }
        if alternate {
            self.screens[1].reset(target.rows());
        }
        let [main, alt] = &self.screens;
        let (old, new) = if alternate { (main, alt) } else { (alt, main) };
        target.diff(old, new);
        self.alternate = alternate;
    }

    fn csi(&mut self, target: &mut Draw<'_, '_>, final_byte: u8) {
        let params = self.params;
        let first = usize::from(params[0]);
        let second = usize::from(params[1]);
        let count = first.max(1);
        let columns = target.columns();
        let rows = target.rows();
        if self.private {
            if !matches!(final_byte, b'h' | b'l') {
                return;
            }
            let enabled = final_byte == b'h';
            for &mode in &params[..=self.param] {
                match mode {
                    1 if self.foreground || !enabled => self.application_cursor = enabled,
                    25 if self.foreground || enabled => self.cursor_hidden = !enabled,
                    1049 if self.foreground || !enabled => self.switch_screen(target, enabled),
                    _ => {}
                }
            }
            return;
        }
        let foreground = self.foreground;
        let screen = self.screen();
        let Cursor {
            x, y, attributes, ..
        } = screen.cursor;
        let blank = attributes.erase();
        let offset = y * columns + x;
        match final_byte {
            b'A' => screen.cursor.y = y.saturating_sub(count),
            b'B' => screen.cursor.y = (y + count).min(rows - 1),
            b'C' => screen.cursor.x = (x + count).min(columns - 1),
            b'D' => screen.cursor.x = x.saturating_sub(count),
            b'G' => screen.cursor.x = (count - 1).min(columns - 1),
            b'd' => screen.cursor.y = (count - 1).min(rows - 1),
            b'H' | b'f' => {
                screen.cursor.x = (second.max(1) - 1).min(columns - 1);
                screen.cursor.y = (count - 1).min(rows - 1);
            }
            b'J' => match first {
                0 => target.erase(screen, offset, columns * rows, blank),
                1 => target.erase(screen, 0, offset + 1, blank),
                2 => target.erase(screen, 0, columns * rows, blank),
                _ => return,
            },
            b'K' => match first {
                0 => target.erase(screen, offset, (y + 1) * columns, blank),
                1 => target.erase(screen, y * columns, offset + 1, blank),
                2 => target.erase(screen, y * columns, (y + 1) * columns, blank),
                _ => return,
            },
            b'X' => target.erase(screen, offset, offset + count.min(columns - x), blank),
            b'r' if foreground => {
                let top = count - 1;
                let bottom = if second == 0 { rows - 1 } else { second - 1 };
                if top >= bottom || bottom >= rows {
                    return;
                }
                screen.top = top;
                screen.bottom = bottom;
                screen.cursor.x = 0;
                screen.cursor.y = 0;
            }
            b'm' => {
                let param = self.param;
                let rendition = &mut self.screen().cursor.attributes;
                let mut rest = &params[..=param];
                while let Some((&code, tail)) = rest.split_first() {
                    rest = tail;
                    match code {
                        0 => *rendition = BLANK,
                        1 => rendition.style |= BOLD,
                        4 => rendition.style |= UNDERLINE,
                        7 => rendition.style |= REVERSE,
                        22 => rendition.style &= !BOLD,
                        24 => rendition.style &= !UNDERLINE,
                        27 => rendition.style &= !REVERSE,
                        30..=37 => rendition.fg = (code - 29) as u8,
                        40..=47 => rendition.bg = (code - 39) as u8,
                        90..=97 => rendition.fg = (code - 81) as u8,
                        100..=107 => rendition.bg = (code - 91) as u8,
                        39 => rendition.fg = 0,
                        49 => rendition.bg = 0,
                        // Consume recognized forms of unadvertised extended color.
                        38 | 48 | 58 => {
                            rest = match rest.first() {
                                Some(5) if rest.len() >= 2 => &rest[2..],
                                Some(2) if rest.len() >= 4 => &rest[4..],
                                _ => &[],
                            }
                        }
                        _ => {}
                    }
                }
                return;
            }
            _ => return,
        }
        screen.cursor.wrap = false;
    }
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

struct Draw<'a, 'history> {
    raster: &'a mut TextConsole<'history>,
    frame: &'a mut [u8],
    overlay: Option<(usize, usize, Cell)>,
    between: &'a mut dyn FnMut(),
    cells: usize,
}

impl<'a, 'history> Draw<'a, 'history> {
    fn new(
        raster: &'a mut TextConsole<'history>,
        frame: &'a mut [u8],
        overlay: Option<(usize, usize, Cell)>,
        between: &'a mut dyn FnMut(),
    ) -> Self {
        Self {
            raster,
            frame,
            overlay,
            between,
            cells: 0,
        }
    }

    fn columns(&self) -> usize {
        self.raster.columns()
    }

    fn rows(&self) -> usize {
        self.raster.rows()
    }

    fn cell(&mut self, x: usize, y: usize, cell: Cell) {
        if self.overlay.is_some_and(|(cx, cy, _)| (cx, cy) == (x, y)) {
            self.overlay = None;
        }
        let (fg, bg) = cell.colors();
        self.raster.draw_styled_cell(
            self.frame,
            x,
            y,
            cell.byte,
            (fg, bg),
            (cell.style & BOLD != 0, cell.style & UNDERLINE != 0),
        );
        self.account_cell();
    }

    fn account_cell(&mut self) {
        self.cells += 1;
        if self.cells == 16 {
            (self.between)();
            self.cells = 0;
        }
    }

    fn cursor(&mut self, x: usize, y: usize, cell: Cell, visible: bool) {
        let (fg, bg) = cell.colors();
        self.raster.draw_cursor_line(
            self.frame,
            x,
            y,
            cell.byte,
            (fg, bg),
            (
                cell.style & BOLD != 0,
                cell.style & UNDERLINE != 0 || visible,
            ),
        );
    }

    fn uncover(&mut self) {
        if let Some((x, y, cell)) = self.overlay.take() {
            self.cursor(x, y, cell, false);
        }
    }

    fn erase(&mut self, screen: &mut Screen, start: usize, end: usize, blank: Cell) {
        let columns = self.columns();
        for i in start..end {
            let old = core::mem::replace(&mut screen.cells[i], blank);
            if old != blank && old.appearance() != blank.appearance() {
                self.cell(i % columns, i / columns, blank);
            }
        }
    }

    fn diff(&mut self, old: &Screen, new: &Screen) {
        let columns = self.columns();
        for i in 0..columns * self.rows() {
            let cell = new.cells[i];
            if old.cells[i] != cell && old.cells[i].appearance() != cell.appearance() {
                self.cell(i % columns, i / columns, cell);
            }
        }
    }

    // scroll has removed the cursor overlay. Compare cached glyphs, never
    // read back the display. Style or palette changes need a full cell.
    fn scroll_cell(&mut self, x: usize, y: usize, old: Cell, new: Cell) {
        if old.style != new.style || old.fg != new.fg || old.bg != new.bg {
            self.cell(x, y, new);
            return;
        }
        let rows = |byte| crate::glyph(if byte == 0 { b' ' } else { byte });
        let (fg, bg) = new.colors();
        let geometry = &self.raster.geometry;
        let colors = (geometry.encode(fg), geometry.encode(bg));
        let next = rows(new.byte);
        for (i, (&a, &b)) in rows(old.byte).iter().zip(next).enumerate() {
            if a != b {
                self.raster.paint_line(
                    self.frame,
                    (x, y, i),
                    b,
                    colors,
                    (
                        new.style & BOLD != 0,
                        new.style & UNDERLINE != 0 && i + 1 == next.len(),
                    ),
                );
            }
        }
        self.account_cell();
    }

    fn scroll(&mut self, screen: &mut Screen, down: bool, rows: usize) {
        self.uncover();
        let width = self.columns();
        let blank = screen.cursor.attributes.erase();
        let retained = screen.bottom + 1 - screen.top - rows;
        // Visit the destination before its source is overwritten. The
        // cached cells are sufficient even on a write-combining mapping.
        for offset in 0..=screen.bottom - screen.top {
            let row = if down {
                screen.bottom - offset
            } else {
                screen.top + offset
            };
            for x in 0..width {
                let i = row * width + x;
                let cell = if offset >= retained {
                    blank
                } else if down {
                    screen.cells[i - rows * width]
                } else {
                    screen.cells[i + rows * width]
                };
                let old = core::mem::replace(&mut screen.cells[i], cell);
                if old != cell && old.appearance() != cell.appearance() {
                    self.scroll_cell(x, row, old, cell);
                } else {
                    // A run of unchanged cells still consumes IRQ-off work.
                    self.account_cell();
                }
            }
        }
    }

    fn index(&mut self, screen: &mut Screen) {
        if screen.cursor.y == screen.bottom {
            self.scroll(screen, false, 1);
        } else {
            screen.cursor.y = (screen.cursor.y + 1).min(self.rows() - 1);
        }
    }

    fn reverse_index(&mut self, screen: &mut Screen) {
        if screen.cursor.y == screen.top {
            self.scroll(screen, true, 1);
        } else {
            screen.cursor.y = screen.cursor.y.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::{Channel, Geometry};
    use std::{boxed::Box, vec};

    fn fixture(
        history: &mut [crate::Cell],
    ) -> (Geometry, TextConsole<'_>, std::vec::Vec<u8>, Box<Terminal>) {
        let geometry = Geometry::direct(
            640,
            480,
            2560,
            32,
            Channel { shift: 16, bits: 8 },
            Channel { shift: 8, bits: 8 },
            Channel { shift: 0, bits: 8 },
        )
        .unwrap();
        let mut framebuffer = vec![0; geometry.bytes()];
        let mut raster = TextConsole::new(geometry, history);
        let mut terminal = Box::new(Terminal::new());
        terminal.reset(&mut raster, &mut framebuffer);
        terminal.foreground(&mut raster, &mut framebuffer, true, || {});
        (geometry, raster, framebuffer, terminal)
    }

    #[test]
    fn plain_burst_matches_singles_with_wrap_styles_and_margins() {
        let mut a = vec![crate::Cell::EMPTY; 80 * 36];
        let mut b = a.clone();
        let (_, mut ra, mut fa, mut ta) = fixture(&mut a);
        let (_, mut rb, mut fb, mut tb) = fixture(&mut b);
        let mut batch = 0;
        let mut singles = 0;
        for bytes in [
            b"\x1b[4;11r\x1b[11;1H\x1b[44m".as_slice(),
            &[b'Q'; 240],
            b"!\nX\n",
            &[b'Z'; 160],
            b"\r123\n\n",
            b"one\r\ntwo\r\nthree\r\nfour\r\n",
            b"abc\nfoo\nbar\r\n",
            &[b'x'; 80],
            b"end\n\nmore\r\n",
            b"\x1b[31m\x1b[7m",
            b"\rabcdef\r\n123\r\n",
            b"\x1b[",
            b"0mhi\n\n",
            b"\n\n\n\n\n\n\n\n\n",
        ] {
            ta.write(&mut ra, &mut fa, bytes, || batch += 1);
            for byte in bytes {
                tb.write(&mut rb, &mut fb, &[*byte], || singles += 1);
            }
            assert!(fa == fb);
            assert_eq!(ta.position(), tb.position());
            assert!(ta.screen().cells == tb.screen().cells);
        }
        assert!(batch < singles, "{batch} vs {singles}");
    }

    #[test]
    fn addressed_cells_attributes_ignored_strings_and_alternate_screen() {
        let mut history = vec![crate::Cell::EMPTY; 80 * 36];
        let (geometry, mut raster, mut framebuffer, mut terminal) = fixture(&mut history);
        let bits = b"main\x1b[?1049h\x1b[?1h\x1b=\x1b[?25l\x1b[2;4H\x1b[31;44;1;4mR\x1b]opaque\x1b\\\x1b[>9;4m\x1bOA";
        for &byte in bits {
            terminal.write(&mut raster, &mut framebuffer, &[byte], || {});
        }
        let offset = raster.columns() + 3;
        let cell = terminal.screen().cells[offset];
        assert_eq!(
            cell,
            Cell {
                byte: b'R',
                fg: 2,
                bg: 5,
                style: BOLD | UNDERLINE
            }
        );
        assert_eq!(terminal.screen().cells[offset + 1], BLANK);
        let underline = 25 * geometry.pitch + 24 * 4;
        assert_eq!(
            &framebuffer[underline..underline + 4],
            &COLORS[9].to_le_bytes()
        );
        assert_eq!(terminal.key_modes(), (true, true));
        for &byte in b"\x1b[2;4r\x1b[4;1H\x1bD\x1b[?1049l\x1b[?1l\x1b>" {
            terminal.write(&mut raster, &mut framebuffer, &[byte], || {});
        }
        assert_eq!(
            core::array::from_fn::<_, 4, _>(|i| terminal.screen().cells[i].byte),
            *b"main"
        );
        assert_eq!(terminal.key_modes(), (false, false));
    }

    #[test]
    fn unterminated_string_yields_to_new_escape_or_length_limit() {
        let mut history = vec![crate::Cell::EMPTY; 80 * 36];
        let (_, mut raster, mut frame, mut terminal) = fixture(&mut history);
        for opener in *b"]PX^_" {
            terminal.write(
                &mut raster,
                &mut frame,
                &[0x1b, opener, b'0', b';', b't', b'i'],
                || {},
            );
            terminal.write(&mut raster, &mut frame, b"\x1b", || {});
            terminal.write(&mut raster, &mut frame, b"[2J\x1b[1;1Hprompt$", || {});
            assert_eq!(
                core::array::from_fn::<_, 7, _>(|i| terminal.screen().cells[i].byte),
                *b"prompt$",
                "new ESC must terminate control string {opener:#x}"
            );
            terminal.write(&mut raster, &mut frame, b"\x1b[2J\x1b[1;1H", || {});
            terminal.write(&mut raster, &mut frame, &[0x1b, opener], || {});
            terminal.write(
                &mut raster,
                &mut frame,
                &vec![b'x'; STRING_LIMIT as usize],
                || {},
            );
            terminal.write(&mut raster, &mut frame, b"cap$", || {});
            assert_eq!(
                core::array::from_fn::<_, 4, _>(|i| terminal.screen().cells[i].byte),
                *b"cap$",
                "hard limit must terminate control string {opener:#x}"
            );
        }
    }

    #[test]
    fn lease_retirement_restores_main_and_ignores_late_mode_changes() {
        let mut history = vec![crate::Cell::EMPTY; 80 * 36];
        let (_, mut raster, mut frame, mut terminal) = fixture(&mut history);
        terminal.write(
            &mut raster,
            &mut frame,
            b"MAIN\x1b[2;5r\x1b[31m\x1b[?1049h\x1b[?1h\x1b=\x1b[?25lALT\x1b]0;half",
            || {},
        );
        assert_eq!(terminal.key_modes(), (true, true));
        assert!(terminal.alternate && terminal.cursor_hidden);
        terminal.foreground(&mut raster, &mut frame, false, || {});
        terminal.write(
            &mut raster,
            &mut frame,
            b"\x1b[?1049h\x1b[?1h\x1b=\x1b[?25l\x1b[2;5r\x1b[2;1HX",
            || {},
        );
        assert!(!terminal.alternate && !terminal.cursor_hidden);
        assert_eq!(terminal.key_modes(), (false, false));
        assert_eq!(terminal.screen().top, 0);
        assert_eq!(terminal.screen().bottom, raster.rows() - 1);
        assert_eq!(
            terminal.screen().cells[raster.columns()],
            Cell {
                byte: b'X',
                ..BLANK
            }
        );
        assert!(raster.cell_matches(&frame, 0, 0, b'M', raster.colors()));
        assert!(raster.cell_matches(&frame, 0, 1, b'X', raster.colors()));
    }

    #[test]
    fn c0_executes_inside_escape_and_csi_and_scroll_moves_only_the_region() {
        let mut history = vec![crate::Cell::EMPTY; 80 * 36];
        let (_, mut raster, mut frame, mut terminal) = fixture(&mut history);
        terminal.write(
            &mut raster,
            &mut frame,
            b"\x1b[?25lA\x1b[2;1HB\x1b[3;1HC\x1b[4;1HD\x1b[2;3r\x1b[3;1H\x1b[31;44;4;7m\x1b\n7",
            || {},
        );
        assert!(raster.cell_matches(&frame, 0, 0, b'A', raster.colors()));
        assert!(raster.cell_matches(&frame, 0, 1, b'C', raster.colors()));
        assert!(raster.cell_matches(&frame, 0, 3, b'D', raster.colors()));
        let blue = raster.geometry().encode(COLORS[4]);
        assert!(raster.cell_matches(&frame, 0, 2, b' ', (0, blue)));
        terminal.write(&mut raster, &mut frame, b"\x1b[1;1H\x1b[\n2K", || {});
        assert!(raster.cell_matches(&frame, 0, 0, b'A', raster.colors()));
        assert!(raster.cell_matches(&frame, 0, 1, b' ', (0, blue)));
        terminal.write(&mut raster, &mut frame, b"\x1b[0mZ\x1bM", || {});
        assert!(raster.cell_matches(&frame, 0, 2, b'Z', raster.colors()));
        assert!(raster.cell_matches(&frame, 0, 3, b'D', raster.colors()));
    }

    #[test]
    fn scroll_skips_matching_glyph_rows_and_refresh_matches() {
        let mut history = vec![crate::Cell::EMPTY; 80 * 36];
        let (geometry, mut raster, mut frame, mut terminal) = fixture(&mut history);
        terminal.write(
            &mut raster,
            &mut frame,
            b"\x1b[?25l\x1b[1;2rA\x1b[2;1HB",
            || {},
        );
        let same = crate::glyph(b'A')
            .iter()
            .zip(crate::glyph(b'B'))
            .position(|(a, b)| a == b)
            .unwrap();
        let offset = same * geometry.pitch;
        frame[offset] ^= 1;
        let marker = frame[offset];
        terminal.write(&mut raster, &mut frame, b"\n", || {});
        assert_eq!(frame[offset], marker);
        frame[offset] ^= 1;
        for bytes in [
            &b""[..],
            b"\x1b[31;44mA\nB\n",
            b"\x1b[1;4;7m\x1b[1;1HZ\x1bM",
            b"\x1b[0m\x1b[?25hX\nY\n",
        ] {
            terminal.write(&mut raster, &mut frame, bytes, || {});
            let incremental = frame.clone();
            terminal.invalidate_frame();
            terminal.write(&mut raster, &mut frame, b"", || {});
            assert!(incremental == frame);
        }
    }

    #[test]
    fn scroll_draws_from_cells_without_propagating_source_pixels() {
        for (set_up, scroll, source, destination) in [
            (&b"A\x1b[2;1HB"[..], &b"\n"[..], 1, 0),
            (&b"\x1b[2;1HB\x1b[1;1HA"[..], &b"\x1bM"[..], 0, 1),
        ] {
            let mut history = vec![crate::Cell::EMPTY; 80 * 36];
            let (geometry, mut raster, mut frame, mut terminal) = fixture(&mut history);
            terminal.write(
                &mut raster,
                &mut frame,
                b"\x1b[?25l\x1b[1;2r\x1b[31;44;1;4m",
                || {},
            );
            terminal.write(&mut raster, &mut frame, set_up, || {});
            let row_bytes = crate::font8x13::GLYPH_HEIGHT * geometry.pitch;
            let source_offset = source * row_bytes;
            let destination_offset = destination * row_bytes;
            let expected = frame[source_offset..source_offset + row_bytes].to_vec();
            frame[source_offset] ^= 0xff;
            terminal.write(&mut raster, &mut frame, scroll, || {});
            assert!(
                frame[destination_offset..destination_offset + row_bytes] == expected,
                "scroll propagated a framebuffer source byte",
            );
        }
    }

    #[test]
    fn unchanged_cells_are_not_repainted_by_erase_or_screen_switch() {
        let mut history = vec![crate::Cell::EMPTY; 80 * 36];
        let (_, mut raster, mut frame, mut terminal) = fixture(&mut history);
        terminal.write(&mut raster, &mut frame, b"\x1b[?25lMAIN", || {});
        let untouched = 8 * 4 * 40;
        let painted = 8 * 4;
        frame[untouched] = 0x81;
        frame[painted] = 0x82;
        terminal.write(
            &mut raster,
            &mut frame,
            b"\x1b[?1049h\x1b[2K\x1b[2J\x1b[?1049l",
            || {},
        );
        assert_eq!(frame[untouched], 0x81);
        assert_ne!(frame[painted], 0x82);
    }
}
