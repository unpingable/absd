use super::font8x13::{FIRST, GLYPH_HEIGHT, GLYPH_WIDTH, GLYPHS, LAST};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cell {
    pub byte: u8,
    pub foreground: u32,
    pub background: u32,
}

pub struct Canvas {
    columns: usize,
    rows: usize,
    cells: Vec<Cell>,
    pixels: Vec<u32>,
    column: usize,
    row: usize,
    foreground: u32,
    background: u32,
    damage: Vec<Option<(usize, usize)>>,
}

impl Canvas {
    pub fn new(columns: usize, rows: usize) -> Self {
        assert!(columns > 0 && rows > 0);
        let background = rgb(0x10);
        let foreground = rgb(0xe0);
        let cell = Cell {
            byte: b' ',
            foreground,
            background,
        };
        let mut canvas = Self {
            columns,
            rows,
            cells: vec![cell; columns * rows],
            pixels: vec![background; columns * GLYPH_WIDTH * rows * GLYPH_HEIGHT],
            column: 0,
            row: 0,
            foreground,
            background,
            damage: vec![None; rows],
        };
        canvas.clear(background);
        canvas
    }

    pub fn size(&self) -> (usize, usize) {
        (self.columns, self.rows)
    }

    pub fn pixel_size(&self) -> (u32, u32) {
        (
            (self.columns * GLYPH_WIDTH) as u32,
            (self.rows * GLYPH_HEIGHT) as u32,
        )
    }

    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    pub fn row_pixels(&self, row: usize) -> &[u32] {
        let width = self.columns * GLYPH_WIDTH;
        &self.pixels[row * GLYPH_HEIGHT * width..(row + 1) * GLYPH_HEIGHT * width]
    }

    pub fn cell(&self, column: usize, row: usize) -> Cell {
        self.cells[row * self.columns + column]
    }

    pub fn set_cursor(&mut self, column: usize, row: usize) {
        self.column = column.min(self.columns - 1);
        self.row = row.min(self.rows - 1);
    }

    pub fn cursor(&self) -> (usize, usize) {
        (self.column, self.row)
    }

    pub fn clear(&mut self, color: u32) {
        self.background = color;
        self.column = 0;
        self.row = 0;
        self.cells.fill(Cell {
            byte: b' ',
            foreground: self.foreground,
            background: color,
        });
        self.pixels.fill(color);
        for row in 0..self.rows {
            self.damage[row] = Some((0, self.columns - 1));
        }
    }

    pub fn set_colors(&mut self, foreground: u32, background: u32) {
        self.foreground = foreground;
        self.background = background;
    }

    pub fn fill_rect(&mut self, x: usize, y: usize, width: usize, height: usize, color: u32) {
        let (pixel_width, pixel_height) = (self.columns * GLYPH_WIDTH, self.rows * GLYPH_HEIGHT);
        let x_end = x.saturating_add(width).min(pixel_width);
        let y_end = y.saturating_add(height).min(pixel_height);
        for y in y.min(pixel_height)..y_end {
            self.pixels[y * pixel_width + x.min(pixel_width)..y * pixel_width + x_end].fill(color);
        }
        let first_row = y / GLYPH_HEIGHT;
        let last_row = y_end.saturating_sub(1) / GLYPH_HEIGHT;
        for row in first_row..=last_row.min(self.rows - 1) {
            self.damage[row] = Some((0, self.columns - 1));
        }
    }

    pub fn text_at(&mut self, column: usize, row: usize, text: &[u8]) {
        for (offset, byte) in text.iter().enumerate() {
            if column + offset >= self.columns || row >= self.rows {
                break;
            }
            self.set_cell(column + offset, row, *byte);
        }
    }

    pub fn set_cell(&mut self, column: usize, row: usize, byte: u8) {
        let cell = Cell {
            byte,
            foreground: self.foreground,
            background: self.background,
        };
        self.cells[row * self.columns + column] = cell;
        self.draw_cell(column, row, cell);
        self.damage[row] = Some(match self.damage[row] {
            None => (column, column),
            Some((first, last)) => (first.min(column), last.max(column)),
        });
    }

    pub fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.write_byte(*byte);
        }
    }

    pub fn write_byte(&mut self, byte: u8) {
        match byte {
            b'\n' => self.newline(),
            b'\r' => self.column = 0,
            b'\t' => {
                let stop = (self.column / 8 + 1) * 8;
                while self.column < stop.min(self.columns) {
                    self.write_byte(b' ');
                }
            }
            8 => self.backspace(),
            0x20..=0x7e => {
                if self.column == self.columns {
                    self.newline();
                }
                let (column, row) = (self.column, self.row);
                self.set_cell(column, row, byte);
                self.column += 1;
            }
            _ => self.write_byte(b'?'),
        }
    }

    pub fn backspace(&mut self) {
        if self.column == 0 {
            return;
        }
        self.column -= 1;
        let (column, row) = (self.column, self.row);
        self.set_cell(column, row, b' ');
    }

    pub fn mark_all_damaged(&mut self) {
        for row in &mut self.damage {
            *row = Some((0, self.columns - 1));
        }
    }

    pub fn dirty(&self) -> bool {
        self.damage.iter().any(Option::is_some)
    }

    pub fn damage(&mut self) -> impl Iterator<Item = Rect> + '_ {
        self.damage
            .iter_mut()
            .enumerate()
            .filter_map(|(y, extent)| {
                extent.take().map(|(x, last)| Rect {
                    x,
                    y,
                    width: last - x + 1,
                    height: 1,
                })
            })
    }

    fn newline(&mut self) {
        self.column = 0;
        self.row = (self.row + 1) % self.rows;
        for column in 0..self.columns {
            self.set_cell(column, self.row, b' ');
        }
        let next = (self.row + 1) % self.rows;
        for column in 0..self.columns {
            self.set_cell(column, next, b' ');
        }
    }

    fn draw_cell(&mut self, column: usize, row: usize, cell: Cell) {
        let glyph = if (FIRST..=LAST).contains(&cell.byte) {
            &GLYPHS[(cell.byte - FIRST) as usize]
        } else {
            &GLYPHS[(b'?' - FIRST) as usize]
        };
        let width = self.columns * GLYPH_WIDTH;
        for (y, bits) in glyph.iter().enumerate() {
            for x in 0..GLYPH_WIDTH {
                let color = if bits & (0x80 >> x) != 0 {
                    cell.foreground
                } else {
                    cell.background
                };
                self.pixels[(row * GLYPH_HEIGHT + y) * width + column * GLYPH_WIDTH + x] = color;
            }
        }
    }
}

pub const fn rgb(color: u8) -> u32 {
    ((color as u32 & 0xe0) << 16) | ((color as u32 & 0x1c) << 8) | ((color as u32 & 3) << 6)
}
