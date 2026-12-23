//! Text rasterizer for a linear direct-colour framebuffer.
//!
//! This crate only knows pixel geometry, the embedded 8x13 font, and a
//! cursor. It draws into a byte slice, so the same code runs against the
//! firmware framebuffer in the kernel and against ordinary memory in host
//! tests. When the cursor advances beyond the last text row, the visible
//! text scrolls up and the new bottom row is cleared. A RAM ring supplies
//! both the old and new cells for redraw without reading framebuffer pixels.
#![no_std]

pub mod font8x13;
pub mod terminal;

mod framebuffer_copy;
pub use framebuffer_copy::write_row;

use font8x13 as font;

/// Normal console colours, as `0xRRGGBB`.
pub const FOREGROUND: u32 = 0x00e0_e0e0;
pub const BACKGROUND: u32 = 0x0010_2040;
/// Colours for kernel failure reports (panic, kernel fault, halt notice).
pub const FAULT_FOREGROUND: u32 = 0x00ff_ffff;
pub const FAULT_BACKGROUND: u32 = 0x00a0_0000;

/// Fewer text cells than this is not a usable console.
pub const MIN_COLUMNS: usize = 40;
pub const MIN_ROWS: usize = 8;
/// Rows beyond this are left unused on very tall screens.
pub const MAX_ROWS: usize = 256;
/// 8192 pixels wide at double scale. Extra pixels remain a margin.
pub const MAX_COLUMNS: usize = 512;
pub const HISTORY_CELLS: usize = MAX_ROWS * MAX_COLUMNS;
/// Screens at least this wide draw every font pixel as a 2x2 block.
pub const DOUBLE_SCALE_WIDTH: usize = 1600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    pub shift: u8,
    pub bits: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Only 24 and 32 bits per pixel are drawn.
    UnsupportedDepth(u8),
    /// A colour channel is empty, wider than 8 bits, or outside the pixel.
    BadChannel,
    PitchTooSmall,
    TooSmall,
    SizeOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Geometry {
    pub width: usize,
    pub height: usize,
    /// Bytes from one pixel row to the next.
    pub pitch: usize,
    pub bytes_per_pixel: usize,
    pub red: Channel,
    pub green: Channel,
    pub blue: Channel,
}

impl Geometry {
    /// A direct-colour (RGB) framebuffer as firmware describes it.
    pub fn direct(
        width: u32,
        height: u32,
        pitch: u32,
        bits_per_pixel: u8,
        red: Channel,
        green: Channel,
        blue: Channel,
    ) -> Result<Self, Refusal> {
        let bytes_per_pixel = match bits_per_pixel {
            24 => 3,
            32 => 4,
            other => return Err(Refusal::UnsupportedDepth(other)),
        };
        for channel in [red, green, blue] {
            if channel.bits == 0
                || channel.bits > 8
                || usize::from(channel.shift) + usize::from(channel.bits) > bytes_per_pixel * 8
            {
                return Err(Refusal::BadChannel);
            }
        }
        let width = width as usize;
        let height = height as usize;
        let pitch = pitch as usize;
        let row = width
            .checked_mul(bytes_per_pixel)
            .ok_or(Refusal::SizeOverflow)?;
        if pitch < row {
            return Err(Refusal::PitchTooSmall);
        }
        pitch.checked_mul(height).ok_or(Refusal::SizeOverflow)?;
        let geometry = Self {
            width,
            height,
            pitch,
            bytes_per_pixel,
            red,
            green,
            blue,
        };
        let scale = geometry.scale();
        if width / (font::GLYPH_WIDTH * scale) < MIN_COLUMNS
            || height / (font::GLYPH_HEIGHT * scale) < MIN_ROWS
        {
            return Err(Refusal::TooSmall);
        }
        Ok(geometry)
    }

    /// Bytes the framebuffer occupies.
    pub fn bytes(&self) -> usize {
        self.pitch * self.height
    }

    pub fn scale(&self) -> usize {
        if self.width >= DOUBLE_SCALE_WIDTH {
            2
        } else {
            1
        }
    }

    /// The pixel value for an `0xRRGGBB` colour.
    pub fn encode(&self, rgb: u32) -> u32 {
        let part = |value: u32, channel: Channel| {
            let value = value & 0xff;
            (value >> (8 - channel.bits)) << channel.shift
        };
        part(rgb >> 16, self.red) | part(rgb >> 8, self.green) | part(rgb, self.blue)
    }
}

/// The glyph drawn for `byte`: printable ASCII as itself, anything else as
/// `?`.
pub fn glyph(byte: u8) -> &'static [u8; font::GLYPH_HEIGHT] {
    let byte = if (font::FIRST..=font::LAST).contains(&byte) {
        byte
    } else {
        b'?'
    };
    &font::GLYPHS[usize::from(byte - font::FIRST)]
}

/// A rasterized cell's glyph and encoded colours, retained in ordinary RAM.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Cell {
    byte: u8,
    foreground: u32,
    background: u32,
}

impl Cell {
    pub const EMPTY: Self = Self {
        byte: 0,
        foreground: 0,
        background: 0,
    };

    fn new(byte: u8, foreground: u32, background: u32) -> Self {
        let byte = if (font::FIRST..=font::LAST).contains(&byte) {
            byte
        } else {
            b'?'
        };
        Self {
            byte,
            foreground: if byte == b' ' { background } else { foreground },
            background,
        }
    }
}

pub struct TextConsole<'a> {
    geometry: Geometry,
    scale: usize,
    columns: usize,
    rows: usize,
    column: usize,
    row: usize,
    foreground: u32,
    background: u32,
    history: &'a mut [Cell],
    /// Offset of the top visible row in the RAM ring, in cells.
    first: usize,
    top_line: u64,
    frame_matches_history: bool,
}

impl<'a> TextConsole<'a> {
    pub fn new(geometry: Geometry, history: &'a mut [Cell]) -> Self {
        let scale = geometry.scale();
        let columns = (geometry.width / (font::GLYPH_WIDTH * scale)).min(MAX_COLUMNS);
        let rows = (geometry.height / (font::GLYPH_HEIGHT * scale)).min(MAX_ROWS);
        let history = &mut history[..columns * rows];
        let background = geometry.encode(BACKGROUND);
        history.fill(Cell::new(b' ', background, background));
        Self {
            geometry,
            scale,
            columns,
            rows,
            column: 0,
            row: 0,
            foreground: geometry.encode(FOREGROUND),
            background,
            history,
            first: 0,
            top_line: 0,
            frame_matches_history: false,
        }
    }

    pub fn geometry(&self) -> Geometry {
        self.geometry
    }

    pub fn columns(&self) -> usize {
        self.columns
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn scale(&self) -> usize {
        self.scale
    }

    /// `(column, row)` of the next cell to be drawn.
    pub fn position(&self) -> (usize, usize) {
        (self.column, self.row)
    }

    /// Encoded `(foreground, background)` pixel values in use.
    pub fn colors(&self) -> (u32, u32) {
        (self.foreground, self.background)
    }

    pub fn set_colors(&mut self, foreground: u32, background: u32) {
        self.foreground = self.geometry.encode(foreground);
        self.background = self.geometry.encode(background);
    }

    /// Another display writer may have overwritten text pixels.
    pub fn invalidate_frame(&mut self) {
        self.frame_matches_history = false;
    }

    /// Fills the whole framebuffer with the background and homes the cursor.
    pub fn clear(&mut self, frame: &mut [u8]) {
        self.clear_batched(frame, self.geometry.height.max(1), |_| {});
    }

    /// Clears at most `rows_per_batch` rows before calling `between`.
    /// The caller retains exclusive drawing ownership through the final
    /// batch and cursor reset.
    pub fn clear_batched(
        &mut self,
        frame: &mut [u8],
        rows_per_batch: usize,
        mut between: impl FnMut(&[u8]),
    ) {
        // A tile contains whole 24- or 32-bit pixels and whole u64 stores.
        // Compose it once in RAM, including for clear operations that yield.
        let mut tile = [0u8; 192];
        let step = self.geometry.bytes_per_pixel;
        let color = self.background.to_le_bytes();
        match step {
            3 => tile
                .as_chunks_mut::<3>()
                .0
                .fill([color[0], color[1], color[2]]),
            4 => tile.as_chunks_mut::<4>().0.fill(color),
            _ => unreachable!("validated pixel depth"),
        }
        let visible = self.geometry.width * step;
        for start in (0..self.geometry.height).step_by(rows_per_batch) {
            let end = start
                .saturating_add(rows_per_batch)
                .min(self.geometry.height);
            for y in start..end {
                let offset = y * self.geometry.pitch;
                for part in frame[offset..offset + visible].chunks_mut(tile.len()) {
                    write_row(part, &tile[..part.len()]);
                }
            }
            if end < self.geometry.height {
                between(frame);
            }
        }
        self.history.fill(self.blank());
        self.first = 0;
        self.top_line += self.rows as u64;
        self.frame_matches_history = true;
        self.column = 0;
        self.row = 0;
    }

    /// A scroll-stable handle for updating a previously printed status line.
    pub fn line_number(&self) -> u64 {
        self.top_line + self.row as u64
    }

    /// Replace an earlier visible row without disturbing the prompt, even
    /// when a scroll or clear occurred since the line was printed.
    pub fn replace_line(&mut self, frame: &mut [u8], line: u64, text: &[u8]) {
        if line < self.top_line || line >= self.line_number() {
            return;
        }
        let row = (line - self.top_line) as usize;
        for column in 0..self.columns {
            let b = text.get(column).copied().unwrap_or(b' ');
            let cell = Cell::new(b, self.foreground, self.background);
            let idx = (self.first + row * self.columns) % self.history.len() + column;
            if self.history[idx] != cell {
                self.history[idx] = cell;
                self.draw_cell(frame, column, row, cell, None);
            }
        }
    }

    pub fn write_bytes(&mut self, frame: &mut [u8], bytes: &[u8]) {
        for &byte in bytes {
            self.write_byte(frame, byte);
        }
    }

    pub fn write_byte(&mut self, frame: &mut [u8], byte: u8) {
        match byte {
            b'\n' => self.newline(frame),
            b'\r' => self.column = 0,
            b'\x08' => self.column = self.column.saturating_sub(1),
            b'\t' => {
                let stop = (self.column / 8 + 1) * 8;
                while self.column < stop.min(self.columns) {
                    self.write_byte(frame, b' ');
                }
            }
            _ => {
                // The wrap is deferred until a character needs the cell, so a
                // line of exactly `columns` characters and its newline do
                // not leave an empty row behind.
                if self.column == self.columns {
                    self.newline(frame);
                }
                let cell = Cell::new(byte, self.foreground, self.background);
                let index =
                    (self.first + self.row * self.columns) % self.history.len() + self.column;
                self.history[index] = cell;
                self.draw_cell(frame, self.column, self.row, cell, None);
                self.column += 1;
            }
        }
    }

    fn newline(&mut self, frame: &mut [u8]) {
        self.column = 0;
        if self.row + 1 < self.rows {
            self.row += 1;
        } else {
            self.scroll_up(frame);
        }
    }

    fn blank(&self) -> Cell {
        Cell::new(b' ', self.background, self.background)
    }

    fn scroll_up(&mut self, frame: &mut [u8]) {
        self.top_line += 1;
        let blank = self.blank();
        let mut start = self.first;
        for row in 0..self.rows {
            let next = (start + self.columns) % self.history.len();
            for column in 0..self.columns {
                let before = self.history[start + column];
                let after = if row + 1 == self.rows {
                    blank
                } else {
                    self.history[next + column]
                };
                if !self.frame_matches_history || before != after {
                    self.draw_cell(
                        frame,
                        column,
                        row,
                        after,
                        self.frame_matches_history.then_some(before),
                    );
                }
            }
            start = next;
        }
        self.history[self.first..][..self.columns].fill(blank);
        self.first = (self.first + self.columns) % self.history.len();
        self.frame_matches_history = true;
    }

    fn draw_cell(
        &self,
        frame: &mut [u8],
        column: usize,
        row: usize,
        cell: Cell,
        previous: Option<Cell>,
    ) {
        // Full repaints share the managed terminal's scanline stores.
        // Scrolling a known frame still writes only changed pixels.
        let Some(previous) = previous else {
            self.paint_cell(
                frame,
                column,
                row,
                cell.byte,
                (cell.foreground, cell.background),
                (false, false),
            );
            return;
        };
        match (self.geometry.bytes_per_pixel, self.scale) {
            (3, 1) => self.draw_pixels::<3, 1>(frame, column, row, cell, previous),
            (3, 2) => self.draw_pixels::<3, 2>(frame, column, row, cell, previous),
            (4, 1) => self.draw_pixels::<4, 1>(frame, column, row, cell, previous),
            (4, 2) => self.draw_pixels::<4, 2>(frame, column, row, cell, previous),
            _ => unreachable!("validated pixel depth and scale"),
        }
    }

    fn draw_pixels<const BPP: usize, const SCALE: usize>(
        &self,
        frame: &mut [u8],
        column: usize,
        row: usize,
        cell: Cell,
        before: Cell,
    ) {
        let rows = glyph(cell.byte);
        let foreground = cell.foreground.to_le_bytes();
        let background = cell.background.to_le_bytes();
        let old_rows = glyph(before.byte);
        // The four masks admit the pixels whose old and new colours differ.
        let changed = |from, to| if from != to { 0xff } else { 0 };
        let ff = changed(before.foreground, cell.foreground);
        let fb = changed(before.foreground, cell.background);
        let bf = changed(before.background, cell.foreground);
        let bb = changed(before.background, cell.background);
        let left = column * font::GLYPH_WIDTH * SCALE;
        let top = row * font::GLYPH_HEIGHT * SCALE;
        let pitch = self.geometry.pitch;
        for (glyph_y, &bits) in rows.iter().enumerate() {
            let old_bits = old_rows[glyph_y];
            let mut changed = (old_bits & bits & ff)
                | (old_bits & !bits & fb)
                | (!old_bits & bits & bf)
                | (!old_bits & !bits & bb);
            let line = (top + glyph_y * SCALE) * pitch + left * BPP;
            while changed != 0 {
                let x = changed.leading_zeros() as usize;
                let bit = 0x80 >> x;
                changed &= !bit;
                let value = if bits & bit != 0 {
                    foreground
                } else {
                    background
                };
                for dy in 0..SCALE {
                    let pixel = line + x * SCALE * BPP + dy * pitch;
                    for dx in 0..SCALE {
                        frame[pixel + dx * BPP..][..BPP].copy_from_slice(&value[..BPP]);
                    }
                }
            }
        }
    }

    fn draw_styled_cell(
        &self,
        frame: &mut [u8],
        column: usize,
        row: usize,
        byte: u8,
        (fg, bg): (u32, u32),
        style: (bool, bool),
    ) {
        let colors = (self.geometry.encode(fg), self.geometry.encode(bg));
        self.paint_cell(frame, column, row, byte, colors, style);
    }

    fn paint_cell(
        &self,
        frame: &mut [u8],
        column: usize,
        row: usize,
        byte: u8,
        colors: (u32, u32),
        style: (bool, bool),
    ) {
        let rows = glyph(if byte == 0 { b' ' } else { byte });
        for (i, &bits) in rows.iter().enumerate() {
            self.paint_line(
                frame,
                (column, row, i),
                bits,
                colors,
                (style.0, style.1 && i + 1 == rows.len()),
            );
        }
    }

    fn draw_cursor_line(
        &self,
        frame: &mut [u8],
        column: usize,
        row: usize,
        byte: u8,
        (fg, bg): (u32, u32),
        style: (bool, bool),
    ) {
        let last = font::GLYPH_HEIGHT - 1;
        let colors = (self.geometry.encode(fg), self.geometry.encode(bg));
        self.paint_line(
            frame,
            (column, row, last),
            glyph(if byte == 0 { b' ' } else { byte })[last],
            colors,
            style,
        );
    }

    fn paint_line(
        &self,
        frame: &mut [u8],
        position: (usize, usize, usize),
        bits: u8,
        colors: (u32, u32),
        (bold, underline): (bool, bool),
    ) {
        let bits = if underline {
            0xff
        } else if bold {
            bits | bits >> 1
        } else {
            bits
        };
        match (self.geometry.bytes_per_pixel, self.scale) {
            (3, 1) => self.burst_line::<3, 1>(frame, position, bits, colors),
            (3, 2) => self.burst_line::<3, 2>(frame, position, bits, colors),
            (4, 1) => self.burst_line::<4, 1>(frame, position, bits, colors),
            (4, 2) => self.burst_line::<4, 2>(frame, position, bits, colors),
            _ => unreachable!("validated pixel depth and scale"),
        }
    }

    fn burst_line<const BPP: usize, const SCALE: usize>(
        &self,
        frame: &mut [u8],
        (column, row, line): (usize, usize, usize),
        bits: u8,
        (foreground, background): (u32, u32),
    ) {
        let fg = foreground.to_le_bytes();
        let bg = background.to_le_bytes();
        let span = font::GLYPH_WIDTH * SCALE * BPP;
        let mut scanline = [0; font::GLYPH_WIDTH * 2 * 4];
        let scanline = &mut scanline[..span];
        let (pixels, _) = scanline.as_chunks_mut::<BPP>();
        for (x, run) in pixels.as_chunks_mut::<SCALE>().0.iter_mut().enumerate() {
            let color = if bits & (0x80 >> x) != 0 { &fg } else { &bg };
            for pixel in run {
                pixel.copy_from_slice(&color[..BPP]);
            }
        }
        let left = column * span;
        let top = (row * font::GLYPH_HEIGHT + line) * SCALE;
        for y in top..top + SCALE {
            let start = y * self.geometry.pitch + left;
            write_row(&mut frame[start..start + span], scanline);
        }
    }

    pub fn resume_at(&mut self, (column, row): (usize, usize)) {
        self.column = column;
        self.row = row;
    }

    /// Whether every pixel of one cell shows `byte` in the given encoded
    /// colours.
    pub fn cell_matches(
        &self,
        frame: &[u8],
        column: usize,
        row: usize,
        byte: u8,
        colors: (u32, u32),
    ) -> bool {
        if column >= self.columns || row >= self.rows {
            return false;
        }
        let rows = glyph(byte);
        let step = self.geometry.bytes_per_pixel;
        let foreground = colors.0.to_le_bytes();
        let background = colors.1.to_le_bytes();
        let left = column * font::GLYPH_WIDTH * self.scale;
        let top = row * font::GLYPH_HEIGHT * self.scale;
        for y in 0..font::GLYPH_HEIGHT * self.scale {
            let bits = rows[y / self.scale];
            let line = (top + y) * self.geometry.pitch + left * step;
            for x in 0..font::GLYPH_WIDTH * self.scale {
                let expected = if bits & (0x80 >> (x / self.scale)) != 0 {
                    &foreground[..step]
                } else {
                    &background[..step]
                };
                let at = line + x * step;
                if frame[at..at + step] != *expected {
                    return false;
                }
            }
        }
        true
    }

    /// Exercises the physical glyph readback in one cell. Restore the cell
    /// after every sample so the probe never publishes a line of text or
    /// changes the visible cursor or scroll history.
    pub fn probe_cell(
        &self,
        frame: &mut [u8],
        text: &[u8],
        mut settle: impl FnMut(),
    ) -> Result<usize, (usize, usize)> {
        let (column, row) = (0, self.row);
        let original = self.history[(self.first + row * self.columns) % self.history.len()];
        for &byte in text {
            let cell = Cell::new(byte, self.foreground, self.background);
            self.draw_cell(frame, column, row, cell, None);
            settle();
            let matched = self.cell_matches(frame, column, row, byte, self.colors());
            self.draw_cell(frame, column, row, original, None);
            if !matched {
                return Err((column, row));
            }
        }
        Ok(text.len())
    }

    /// Checks that `text` (no control characters) was drawn starting at
    /// its current screen position in `colors`, following deferred
    /// horizontal wrap. Returns the number of cells checked, or the first
    /// cell that differs or falls outside the visible grid.
    pub fn verify_text(
        &self,
        frame: &[u8],
        start: (usize, usize),
        text: &[u8],
        colors: (u32, u32),
    ) -> Result<usize, (usize, usize)> {
        let (mut column, mut row) = start;
        for &byte in text {
            if column == self.columns {
                column = 0;
                row += 1;
            }
            if byte < b' ' || !self.cell_matches(frame, column, row, byte, colors) {
                return Err((column, row));
            }
            column += 1;
        }
        Ok(text.len())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    const XRGB: (Channel, Channel, Channel) = (
        Channel { shift: 16, bits: 8 },
        Channel { shift: 8, bits: 8 },
        Channel { shift: 0, bits: 8 },
    );

    fn geometry(width: u32, height: u32, bpp: u8) -> Geometry {
        let pitch = width * u32::from(bpp / 8) + 64;
        Geometry::direct(width, height, pitch, bpp, XRGB.0, XRGB.1, XRGB.2).unwrap()
    }

    fn frame(geometry: &Geometry) -> Vec<u8> {
        vec![0xa5; geometry.bytes()]
    }

    fn pixel(geometry: &Geometry, frame: &[u8], x: usize, y: usize) -> u32 {
        let at = y * geometry.pitch + x * geometry.bytes_per_pixel;
        let mut bytes = [0u8; 4];
        bytes[..geometry.bytes_per_pixel]
            .copy_from_slice(&frame[at..at + geometry.bytes_per_pixel]);
        u32::from_le_bytes(bytes)
    }

    #[test]
    fn batched_clear_yields_between_batches_and_resets_the_console() {
        let geometry = geometry(1024, 211, 32);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        let mut pixels = frame(&geometry);
        console.set_colors(FOREGROUND, 0x123456);
        console.write_bytes(&mut pixels, b"first\nsecond");
        assert_ne!(console.position(), (0, 0));
        pixels.fill(0xa5);
        let mut boundaries = Vec::new();
        console.clear_batched(&mut pixels, 16, |frame| {
            let cleared = frame
                .chunks_exact(geometry.pitch)
                .take_while(|row| row[0] == 0x56)
                .count();
            boundaries.push(cleared);
        });
        assert_eq!(boundaries, (16..211).step_by(16).collect::<Vec<_>>());
        assert_eq!(console.position(), (0, 0));
        let visible = geometry.width * geometry.bytes_per_pixel;
        for row in pixels.chunks_exact(geometry.pitch) {
            let (pixels, remainder) = row[..visible].as_chunks::<4>();
            assert!(remainder.is_empty());
            assert!(pixels.iter().all(|&pixel| pixel == [0x56, 0x34, 0x12, 0]));
            assert!(row[visible..].iter().all(|&byte| byte == 0xa5));
        }
    }

    #[test]
    fn encodes_channel_positions_and_widths() {
        let rgb = geometry(640, 480, 32);
        assert_eq!(rgb.encode(0x12_34_56), 0x0012_3456);
        let bgr = Geometry::direct(
            640,
            480,
            2560,
            32,
            Channel { shift: 0, bits: 8 },
            Channel { shift: 8, bits: 8 },
            Channel { shift: 16, bits: 8 },
        )
        .unwrap();
        assert_eq!(bgr.encode(0x12_34_56), 0x0056_3412);
        let narrow = Geometry::direct(
            640,
            480,
            2560,
            32,
            Channel { shift: 20, bits: 6 },
            Channel { shift: 10, bits: 6 },
            Channel { shift: 0, bits: 6 },
        )
        .unwrap();
        assert_eq!(
            narrow.encode(0xff_80_04),
            (0x3f << 20) | (0x20 << 10) | 0x01
        );
    }

    #[test]
    fn refuses_what_it_cannot_draw() {
        let (r, g, b) = XRGB;
        assert_eq!(
            Geometry::direct(640, 480, 1280, 16, r, g, b),
            Err(Refusal::UnsupportedDepth(16))
        );
        assert_eq!(
            Geometry::direct(640, 480, 2559, 32, r, g, b),
            Err(Refusal::PitchTooSmall)
        );
        assert_eq!(
            Geometry::direct(200, 480, 800, 32, r, g, b),
            Err(Refusal::TooSmall)
        );
        let outside = Channel { shift: 20, bits: 8 };
        assert_eq!(
            Geometry::direct(640, 480, 1920, 24, outside, g, b),
            Err(Refusal::BadChannel)
        );
        assert_eq!(
            Geometry::direct(640, 480, 2560, 32, Channel { shift: 0, bits: 0 }, g, b),
            Err(Refusal::BadChannel)
        );
    }

    #[test]
    fn draws_glyph_pixels_exactly_and_nothing_else() {
        for bpp in [24, 32] {
            let geometry = geometry(640, 480, bpp);
            let mut frame = frame(&geometry);
            let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
            let mut console = TextConsole::new(geometry, &mut history);
            console.clear(&mut frame);
            console.write_byte(&mut frame, b'A');
            let (foreground, background) = console.colors();
            let bits = glyph(b'A');
            for (y, row) in bits.iter().enumerate() {
                for x in 0..font::GLYPH_WIDTH {
                    let lit = row & (0x80 >> x) != 0;
                    let expected = if lit { foreground } else { background };
                    assert_eq!(
                        pixel(&geometry, &frame, x, y),
                        expected,
                        "bpp={bpp} x={x} y={y}"
                    );
                }
            }
            // The next cell and the pitch padding are untouched by the glyph.
            assert!(console.cell_matches(&frame, 1, 0, b' ', console.colors()));
            let padding = geometry.width * geometry.bytes_per_pixel;
            assert!(
                frame[padding..geometry.pitch]
                    .iter()
                    .all(|&byte| byte == 0xa5)
            );
            assert_eq!(console.position(), (1, 0));
        }
    }

    #[test]
    fn clear_and_repaint_preserve_unaligned_edges_and_pitch_padding() {
        for (width, height) in [(641, 109), (1601, 211)] {
            for depth in [24u8, 32] {
                let step = u32::from(depth / 8);
                let pitch = width * step + 5;
                let g =
                    Geometry::direct(width, height, pitch, depth, XRGB.0, XRGB.1, XRGB.2).unwrap();
                let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
                let mut console = TextConsole::new(g, &mut history);
                console.set_colors(0xabcdef, 0x123456);
                let (fg, bg) = console.colors();
                let scale = console.scale();
                for phase in 0..8 {
                    let mut drawn = vec![0xa5; phase + g.bytes() + 8];
                    let mut expected = drawn.clone();
                    let pixels = &mut drawn[phase..phase + g.bytes()];
                    console.clear_batched(pixels, 7, |_| {});
                    let col = console.columns() - 1;
                    let row = console.rows() - 1;
                    console.resume_at((col, row));
                    console.write_byte(pixels, b'R');
                    let x0 = col * font::GLYPH_WIDTH * scale;
                    let y0 = row * font::GLYPH_HEIGHT * scale;
                    for y in 0..g.height {
                        for x in 0..g.width {
                            let lit = (x0..x0 + font::GLYPH_WIDTH * scale).contains(&x)
                                && (y0..y0 + font::GLYPH_HEIGHT * scale).contains(&y)
                                && glyph(b'R')[(y - y0) / scale] & (0x80 >> ((x - x0) / scale))
                                    != 0;
                            let color = if lit { fg } else { bg };
                            let offset = phase + y * g.pitch + x * g.bytes_per_pixel;
                            expected[offset..offset + g.bytes_per_pixel]
                                .copy_from_slice(&color.to_le_bytes()[..g.bytes_per_pixel]);
                        }
                    }
                    assert!(
                        drawn == expected,
                        "width={width} depth={depth} phase={phase}"
                    );
                }
            }
        }
    }

    #[test]
    fn erase_echo_blanks_the_cell_and_restores_the_cursor() {
        let geometry = geometry(640, 480, 32);
        let mut frame = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut frame);
        console.write_bytes(&mut frame, b"install> hex");
        console.write_bytes(&mut frame, b"\x08 \x08");
        let colors = console.colors();
        assert_eq!(console.position(), (11, 0));
        assert_eq!(
            console.verify_text(&frame, (0, 0), b"install> he ", colors),
            Ok(12)
        );
        console.write_bytes(&mut frame, b"lp");
        assert_eq!(
            console.verify_text(&frame, (0, 0), b"install> help", colors),
            Ok(13)
        );
    }

    #[test]
    fn verify_text_finds_a_single_wrong_pixel() {
        let geometry = geometry(640, 480, 32);
        let mut frame = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut frame);
        let text = b"ABSD KERNEL BOOT";
        console.write_bytes(&mut frame, text);
        let colors = console.colors();
        assert_eq!(
            console.verify_text(&frame, (0, 0), text, colors),
            Ok(text.len())
        );
        assert_eq!(
            console.verify_text(&frame, (0, 0), b"ABSD KERNEL BOOX", colors),
            Err((15, 0))
        );
        // Flip one background pixel inside the fourth cell.
        let at = 5 * geometry.pitch + (3 * font::GLYPH_WIDTH) * 4;
        frame[at] ^= 1;
        assert_eq!(
            console.verify_text(&frame, (0, 0), text, colors),
            Err((3, 0))
        );
    }

    #[test]
    fn full_bottom_line_advances_only_once_and_clears_the_new_bottom() {
        let geometry = geometry(640, 480, 32);
        let mut frame = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut frame);
        let rows = console.rows();
        for _ in 0..rows - 1 {
            console.write_byte(&mut frame, b'\n');
        }
        let normal = console.colors();
        console.write_bytes(&mut frame, &vec![b'X'; console.columns()]);
        console.set_colors(FAULT_FOREGROUND, FAULT_BACKGROUND);
        let fault = console.colors();
        // The next character causes a deferred wrap and is drawn at the bottom.
        console.write_byte(&mut frame, b'Y');
        assert_eq!(console.position(), (1, rows - 1));
        for column in 0..console.columns() {
            assert!(console.cell_matches(&frame, column, rows - 2, b'X', normal));
            let expected = if column == 0 { b'Y' } else { b' ' };
            assert!(console.cell_matches(&frame, column, rows - 1, expected, fault));
        }
    }

    #[test]
    fn a_full_line_and_its_newline_leave_no_empty_row() {
        let geometry = geometry(640, 480, 32);
        let mut frame = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut frame);
        let columns = console.columns();
        for _ in 0..columns {
            console.write_byte(&mut frame, b'x');
        }
        assert_eq!(console.position(), (columns, 0));
        console.write_byte(&mut frame, b'\n');
        console.write_byte(&mut frame, b'y');
        assert_eq!(console.position(), (1, 1));
        // A longer line wraps onto the next row.
        let text = vec![b'z'; columns + 3];
        let start = (0, 2);
        console.write_byte(&mut frame, b'\n');
        console.write_bytes(&mut frame, &text);
        assert_eq!(console.position(), (3, 3));
        assert_eq!(
            console.verify_text(&frame, start, &text, console.colors()),
            Ok(text.len())
        );
    }

    #[test]
    fn unprintable_bytes_draw_a_question_mark_and_tabs_align() {
        let geometry = geometry(640, 480, 32);
        let mut frame = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut frame);
        console.write_bytes(&mut frame, &[0x01, 0xff, b'\t', b'k']);
        let colors = console.colors();
        assert!(console.cell_matches(&frame, 0, 0, b'?', colors));
        assert!(console.cell_matches(&frame, 1, 0, b'?', colors));
        assert!(console.cell_matches(&frame, 8, 0, b'k', colors));
    }

    #[test]
    fn fault_colours_apply_to_later_cells_only() {
        let geometry = geometry(640, 480, 32);
        let mut frame = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut frame);
        console.write_byte(&mut frame, b'N');
        let normal = console.colors();
        console.set_colors(FAULT_FOREGROUND, FAULT_BACKGROUND);
        console.write_byte(&mut frame, b'F');
        let fault = console.colors();
        assert_ne!(normal, fault);
        assert!(console.cell_matches(&frame, 0, 0, b'N', normal));
        assert!(console.cell_matches(&frame, 1, 0, b'F', fault));
        assert!(!console.cell_matches(&frame, 1, 0, b'F', normal));
    }

    #[test]
    fn scroll_repairs_external_pixels_even_in_unchanged_cells() {
        let geometry = geometry(640, 480, 32);
        let mut pixels = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut pixels);
        for _ in 0..console.rows() - 1 {
            console.write_byte(&mut pixels, b'\n');
        }
        console.write_byte(&mut pixels, b'X');
        // This cell is blank both before and after the scroll.
        pixels[..4].fill(0xff);
        console.invalidate_frame();
        console.write_byte(&mut pixels, b'\n');
        assert!(console.cell_matches(&pixels, 0, 0, b' ', console.colors()));
        assert!(console.cell_matches(&pixels, 0, console.rows() - 2, b'X', console.colors()));
    }

    #[test]
    fn differential_scroll_recolours_identical_glyphs() {
        let geometry = geometry(640, 480, 32);
        let mut pixels = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut pixels);
        console.write_bytes(&mut pixels, b"X\n");
        console.set_colors(FAULT_FOREGROUND, FAULT_BACKGROUND);
        console.write_bytes(&mut pixels, b"X\n");
        console.set_colors(0x123456, 0x654321);
        console.write_bytes(&mut pixels, b"X\n");
        for _ in 3..console.rows() {
            console.write_byte(&mut pixels, b'\n');
        }
        let fault = (
            geometry.encode(FAULT_FOREGROUND),
            geometry.encode(FAULT_BACKGROUND),
        );
        assert!(console.cell_matches(&pixels, 0, 0, b'X', fault));
        assert!(console.cell_matches(&pixels, 0, 1, b'X', console.colors()));
    }

    #[test]
    fn clear_discards_scrolled_history() {
        let geometry = geometry(640, 480, 32);
        let mut pixels = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        console.clear(&mut pixels);
        let rows = console.rows();
        for _ in 0..rows + 1 {
            console.write_bytes(&mut pixels, b"old\n");
        }
        console.set_colors(FAULT_FOREGROUND, FAULT_BACKGROUND);
        console.clear(&mut pixels);
        assert_eq!(console.position(), (0, 0));
        for _ in 0..rows - 1 {
            console.write_byte(&mut pixels, b'\n');
        }
        console.write_bytes(&mut pixels, b"Z\n");
        for row in 0..rows {
            for column in 0..console.columns() {
                let expected = if (column, row) == (0, rows - 2) {
                    b'Z'
                } else {
                    b' '
                };
                assert!(
                    console.cell_matches(&pixels, column, row, expected, console.colors()),
                    "stale cell ({column}, {row})"
                );
            }
        }
    }

    #[test]
    fn oversized_grid_clamps_both_axes_and_preserves_margins() {
        // 513x257 complete cells at scale 2.
        let geometry = geometry(8208, 6682, 24);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        assert_eq!((console.columns(), console.rows()), (512, 256));
        let right = console.columns() * font::GLYPH_WIDTH * console.scale();
        let bottom = console.rows() * font::GLYPH_HEIGHT * console.scale();
        let mut pixels = frame(&geometry);
        for _ in 0..console.rows() - 1 {
            console.write_byte(&mut pixels, b'\n');
        }
        console.write_bytes(&mut pixels, &[b'X'; 512]);
        console.write_byte(&mut pixels, b'Y');
        assert_eq!(console.position(), (1, 255));
        assert!(console.cell_matches(&pixels, 511, 254, b'X', console.colors()));
        assert!(console.cell_matches(&pixels, 0, 255, b'Y', console.colors()));
        for row in pixels.chunks_exact(geometry.pitch).take(bottom) {
            assert!(
                row[right * geometry.bytes_per_pixel..]
                    .iter()
                    .all(|&byte| byte == 0xa5)
            );
        }
        assert!(
            pixels[bottom * geometry.pitch..]
                .iter()
                .all(|&byte| byte == 0xa5)
        );
    }

    #[test]
    fn differential_redraw_matches_full_redraw() {
        for (width, height, bpp, padding) in [
            (640, 480, 32, 0),
            (640, 480, 24, 7),
            (1920, 1080, 32, 3),
            (8300, 300, 32, 0), // Column clamp.
            (400, 3400, 32, 0), // Row clamp.
        ] {
            let pitch = width * u32::from(bpp / 8) + padding;
            let geometry =
                Geometry::direct(width, height, pitch, bpp, XRGB.0, XRGB.1, XRGB.2).unwrap();
            let mut pixels = vec![0xa5; geometry.bytes() + 4096];
            let mut reference = pixels.clone();
            let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
            let mut reference_history = vec![Cell::EMPTY; HISTORY_CELLS];
            let mut console = TextConsole::new(geometry, &mut history);
            let mut full = TextConsole::new(geometry, &mut reference_history);
            let mut seed = 0x8b53_034fu32;
            let mut random = || {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed
            };
            for round in 0..3 {
                console.clear(&mut pixels);
                full.clear(&mut reference);
                // Start each round at the bottom with distinct surviving rows.
                for _ in 0..console.rows() - 1 {
                    let line = [b'!' + (random() % 94) as u8, b'X', b'\n'];
                    console.write_bytes(&mut pixels, &line);
                    full.write_bytes(&mut reference, &line);
                }
                for step in 0..96 {
                    full.invalidate_frame();
                    match step % 16 {
                        0 => {
                            let (foreground, background) = (random(), random());
                            console.set_colors(foreground, background);
                            full.set_colors(foreground, background);
                        }
                        5 => {
                            console.set_colors(FAULT_FOREGROUND, FAULT_BACKGROUND);
                            full.set_colors(FAULT_FOREGROUND, FAULT_BACKGROUND);
                        }
                        7 => {
                            let grid_width =
                                console.columns() * font::GLYPH_WIDTH * console.scale();
                            let grid_height = console.rows() * font::GLYPH_HEIGHT * console.scale();
                            let x = random() as usize % (grid_width - 3);
                            let y = random() as usize % (grid_height - 2);
                            for row in y..y + 3 {
                                let start = row * geometry.pitch + x * geometry.bytes_per_pixel;
                                let end = start + 4 * geometry.bytes_per_pixel;
                                let value = random() as u8;
                                pixels[start..end].fill(value);
                                reference[start..end].fill(value);
                            }
                            console.invalidate_frame();
                        }
                        operation => {
                            // Scroll immediately after a rect and again with a valid shadow.
                            let byte = if matches!(operation, 8 | 15) {
                                b'\n'
                            } else {
                                random() as u8
                            };
                            console.write_byte(&mut pixels, byte);
                            full.write_byte(&mut reference, byte);
                        }
                    }
                    assert_eq!(console.position(), full.position());
                    if pixels != reference {
                        let at = pixels
                            .iter()
                            .zip(reference.iter())
                            .position(|(a, b)| a != b)
                            .unwrap();
                        panic!(
                            "{width}x{height}x{bpp} pitch {pitch} round {round} step {step}: byte {at} differs ({} != {})",
                            pixels[at], reference[at]
                        );
                    }
                }
            }
            assert!(pixels[geometry.bytes()..].iter().all(|&byte| byte == 0xa5));
            assert!(
                reference[geometry.bytes()..]
                    .iter()
                    .all(|&byte| byte == 0xa5)
            );
        }
    }

    #[test]
    fn wide_screens_double_every_font_pixel() {
        let geometry = geometry(1920, 1080, 32);
        assert_eq!(geometry.scale(), 2);
        let mut frame = frame(&geometry);
        let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
        let mut console = TextConsole::new(geometry, &mut history);
        assert_eq!(console.columns(), 1920 / 16);
        assert_eq!(console.rows(), 1080 / 26);
        console.clear(&mut frame);
        console.write_byte(&mut frame, b'#');
        let (foreground, background) = console.colors();
        let bits = glyph(b'#');
        for y in 0..font::GLYPH_HEIGHT * 2 {
            for x in 0..font::GLYPH_WIDTH * 2 {
                let lit = bits[y / 2] & (0x80 >> (x / 2)) != 0;
                let expected = if lit { foreground } else { background };
                assert_eq!(pixel(&geometry, &frame, x, y), expected);
            }
        }
        assert!(console.cell_matches(&frame, 0, 0, b'#', console.colors()));
    }

    #[test]
    fn every_glyph_leaves_its_top_row_blank() {
        // The host screendump oracle takes each cell's background from its
        // top-left pixel; that is only sound while no glyph lights it.
        for glyph in font::GLYPHS.iter() {
            assert_eq!(glyph[0] & 0x80, 0);
        }
    }
}
