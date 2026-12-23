//! Render the serial stream fed by test-framebuffer-capture.py into a PPM.
use absd_fbcon::{Cell, Channel, Geometry, HISTORY_CELLS, TextConsole};
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1).map(|arg| arg.parse::<u32>());
    let width = args.next().unwrap().unwrap();
    let height = args.next().unwrap().unwrap();
    let bpp = args.next().unwrap().unwrap() as u8;
    let step = usize::from(bpp / 8);
    let pitch = width * u32::from(bpp / 8) + 64;
    let channel = |shift| Channel { shift, bits: 8 };
    let geometry = Geometry::direct(
        width,
        height,
        pitch,
        bpp,
        channel(16),
        channel(8),
        channel(0),
    )
    .unwrap();
    let mut pixels = vec![0xa5; geometry.bytes()];
    let mut serial = Vec::new();
    io::stdin().read_to_end(&mut serial)?;
    let mut history = vec![Cell::EMPTY; HISTORY_CELLS];
    let mut console = TextConsole::new(geometry, &mut history);
    console.clear(&mut pixels);
    console.write_bytes(&mut pixels, &serial);

    let visible = width as usize * step;
    let mut output = io::BufWriter::new(io::stdout().lock());
    writeln!(output, "P6\n{width} {height}\n255")?;
    for row in pixels.chunks_exact(pitch as usize) {
        assert!(row[visible..].iter().all(|&byte| byte == 0xa5));
        for pixel in row[..visible].chunks_exact(step) {
            output.write_all(&[pixel[2], pixel[1], pixel[0]])?;
        }
    }
    output.flush()
}
