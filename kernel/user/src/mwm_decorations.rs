use crate::mwm_canvas::Canvas;

pub const TITLE_HEIGHT: usize = 16;
pub const TITLE_Y: u32 = 32;
pub const SURFACE_Y: u32 = 48;
pub const CLIENT_X: [u32; 2] = [32, 400];

pub struct Decorations;

impl Decorations {
    pub fn draw(canvas: &mut Canvas, client: usize, focused: bool) {
        let (title, border) = if focused { (0xe0, 0xff) } else { (0xa0, 0x38) };
        canvas.clear(0x10);
        canvas.fill_rect(0, 0, 320, TITLE_HEIGHT, 0x18);
        canvas.text_at(1, 0, title_for(client), title, 0x18);
        canvas.fill_rect(0, TITLE_HEIGHT - 1, 320, 1, border);
        canvas.fill_rect(0, 0, 1, TITLE_HEIGHT, border);
        canvas.fill_rect(319, 0, 1, TITLE_HEIGHT, border);
    }
}

fn title_for(client: usize) -> &'static [u8] {
    match client {
        0 => b"terminal",
        1 => b"operator",
        _ => b"client",
    }
}

pub trait DecorationOutput<E> {
    fn decoration(&mut self, client: usize, focused: bool, title: &Canvas) -> Result<(), E>;
    fn strip(&mut self, row: usize, pixels: &[u8]) -> Result<(), E>;
}

pub fn strip_with_decoration<E>(
    output: &mut impl DecorationOutput<E>,
    client: usize,
    focused: bool,
    row: usize,
    title: &Canvas,
    pixels: &[u8],
) -> Result<(), E> {
    if row == 0 {
        output.decoration(client, focused, title)?;
    }
    output.strip(row, pixels)
}
