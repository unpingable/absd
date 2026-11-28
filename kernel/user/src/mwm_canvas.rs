use absd_fbcon::font8x13::{GLYPH_HEIGHT, GLYPH_WIDTH, GLYPHS};

pub const WIDTH: usize = 320;
pub const HEIGHT: usize = 200;
pub const FRAME: usize = WIDTH * HEIGHT;
pub const COLUMNS: usize = WIDTH / GLYPH_WIDTH;
pub const ROWS: usize = HEIGHT / GLYPH_HEIGHT;

pub struct Canvas {
    pixels: [u8; FRAME],
    column: usize,
    row: usize,
    foreground: u8,
    background: u8,
    extent: [u16; ROWS],
}

impl Canvas {
    pub const fn new_const() -> Self {
        Self {
            pixels: [0x10; FRAME],
            column: 0,
            row: 0,
            foreground: 0xe0,
            background: 0x10,
            extent: [0; ROWS],
        }
    }

    pub fn clear(&mut self, color: u8) {
        self.pixels.fill(color);
        self.background = color;
        self.column = 0;
        self.row = 0;
        self.extent = [0; ROWS];
    }

    pub fn set_colors(&mut self, foreground: u8, background: u8) {
        self.foreground = foreground;
        self.background = background;
    }

    pub fn move_to(&mut self, column: usize, row: usize) {
        self.column = column.min(COLUMNS - 1);
        self.row = row.min(ROWS - 1);
    }

    pub fn pixels(&self) -> &[u8; FRAME] {
        &self.pixels
    }

    pub fn position(&self) -> (usize, usize) {
        (self.column, self.row)
    }

    pub fn pixel(&self, x: usize, y: usize) -> u8 {
        self.pixels[y * WIDTH + x]
    }

    pub fn fill_rect(&mut self, x: usize, y: usize, width: usize, height: usize, color: u8) {
        let x_end = x.saturating_add(width).min(WIDTH);
        let y_end = y.saturating_add(height).min(HEIGHT);
        for row in y.min(HEIGHT)..y_end {
            let start = row * WIDTH + x.min(WIDTH);
            self.pixels[start..start + x_end.saturating_sub(x)].fill(color);
        }
    }

    pub fn text_at(
        &mut self,
        column: usize,
        row: usize,
        text: &[u8],
        foreground: u8,
        background: u8,
    ) {
        if row >= ROWS {
            return;
        }
        for (offset, byte) in text.iter().enumerate() {
            let Some(column) = column
                .checked_add(offset)
                .filter(|column| *column < COLUMNS)
            else {
                break;
            };
            self.draw_cell(column, row, *byte, foreground, background);
        }
    }

    pub fn write_byte(&mut self, byte: u8) {
        match byte {
            b'\n' => self.newline(),
            b'\r' => self.column = 0,
            b'\t' => {
                let stop = (self.column / 8 + 1) * 8;
                while self.column < stop.min(COLUMNS) {
                    self.write_byte(b' ');
                }
            }
            _ => {
                if self.column == COLUMNS {
                    self.newline();
                }
                let (column, row) = (self.column, self.row);
                self.draw_cell(column, row, byte, self.foreground, self.background);
                self.column += 1;
                self.extent[row] = self.extent[row].max(self.column as u16);
            }
        }
    }

    pub fn backspace(&mut self) {
        if self.column == 0 {
            return;
        }
        self.column -= 1;
        let (column, row) = (self.column, self.row);
        self.draw_cell(column, row, b' ', self.foreground, self.background);
        self.extent[row] = self.column as u16;
    }

    pub fn cell_matches(
        &self,
        column: usize,
        row: usize,
        byte: u8,
        foreground: u8,
        background: u8,
    ) -> bool {
        if column >= COLUMNS || row >= ROWS {
            return false;
        }
        let glyph = glyph(byte);
        for (y, bits) in glyph.iter().enumerate() {
            for x in 0..GLYPH_WIDTH {
                let expected = if bits & (0x80 >> x) != 0 {
                    foreground
                } else {
                    background
                };
                if self.pixel(column * GLYPH_WIDTH + x, row * GLYPH_HEIGHT + y) != expected {
                    return false;
                }
            }
        }
        true
    }

    fn newline(&mut self) {
        self.column = 0;
        self.row = (self.row + 1) % ROWS;
        self.clear_row(self.row);
        self.clear_row((self.row + 1) % ROWS);
    }

    fn clear_row(&mut self, row: usize) {
        let cells = usize::from(self.extent[row]);
        for column in 0..cells {
            self.draw_cell(column, row, b' ', self.foreground, self.background);
        }
        self.extent[row] = 0;
    }

    fn draw_cell(&mut self, column: usize, row: usize, byte: u8, foreground: u8, background: u8) {
        let glyph = glyph(byte);
        for (y, bits) in glyph.iter().enumerate() {
            for x in 0..GLYPH_WIDTH {
                let color = if bits & (0x80 >> x) != 0 {
                    foreground
                } else {
                    background
                };
                let at = (row * GLYPH_HEIGHT + y) * WIDTH + column * GLYPH_WIDTH + x;
                self.pixels[at] = color;
            }
        }
    }
}

impl core::fmt::Write for Canvas {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for byte in text.bytes() {
            self.write_byte(byte);
        }
        Ok(())
    }
}

fn glyph(byte: u8) -> &'static [u8; GLYPH_HEIGHT] {
    if (0x20..=0x7e).contains(&byte) {
        &GLYPHS[usize::from(byte - 0x20)]
    } else {
        &GLYPHS[usize::from(b'?' - 0x20)]
    }
}
