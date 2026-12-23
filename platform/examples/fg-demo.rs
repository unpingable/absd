#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! First-party software-rendered example for the managed graphical console.
use absd_runtime::audio::{MAX_BYTES, Playback};
use absd_runtime::graphics::{Session, Stop};

const WIDTH: u32 = 160;
const HEIGHT: u32 = 96;
const ESCAPE: u16 = 0x29;

fn run() -> Result<(), Stop> {
    let mut session = Session::connect()?;
    if std::env::args().nth(1).as_deref() == Some("--tone") {
        return tone(&session);
    }
    let (width, height) = session.size();
    if width < WIDTH || height < HEIGHT {
        return Err(Stop::Failed);
    }

    let mut pixels = [0; (WIDTH * HEIGHT) as usize];
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            let border = !(3..WIDTH - 3).contains(&x) || !(3..HEIGHT - 3).contains(&y);
            let rgb = if border {
                0x00efefef
            } else if (x / 16 + y / 16) % 2 == 0 {
                0x004ad8be
            } else {
                0x00203c69
            };
            pixels[(y * WIDTH + x) as usize] = rgb;
        }
    }
    session.present(
        (width - WIDTH) / 2,
        (height - HEIGHT) / 2,
        WIDTH,
        HEIGHT,
        &pixels,
    )?;
    eprintln!("FG-DEMO PRESENTED {WIDTH}x{HEIGHT}");
    loop {
        if session
            .try_key()?
            .is_some_and(|key| key.pressed && key.usage == ESCAPE)
        {
            return Ok(());
        }
        absd_runtime::sleep_ticks(1);
    }
}

fn tone(_session: &Session) -> Result<(), Stop> {
    let playback = Playback::current().map_err(playback_error)?;
    let mut pcm = [0; MAX_BYTES];
    for (index, frame) in pcm.chunks_exact_mut(4).enumerate() {
        // Integer square waves, 480 Hz left and 800 Hz right at 48 kHz.
        let left: i16 = if index % 100 < 50 { 6000 } else { -6000 };
        let right: i16 = if index % 60 < 30 { 6000 } else { -6000 };
        frame[..2].copy_from_slice(&left.to_le_bytes());
        frame[2..].copy_from_slice(&right.to_le_bytes());
    }

    let deadline = absd_runtime::ticks().saturating_add(5000);
    for _ in 0..200 {
        loop {
            match playback.submit(&pcm) {
                Ok(()) => break,
                Err(-11) if absd_runtime::ticks() < deadline => absd_runtime::sleep_ticks(1),
                Err(error) => return Err(playback_error(error)),
            }
        }
        absd_runtime::sleep_ticks(10);
    }
    absd_runtime::sleep_ticks(50);
    eprintln!("FG-DEMO TONE FINISHED frames=96000");
    Ok(())
}

fn playback_error(code: i64) -> Stop {
    if code == -116 {
        Stop::Revoked
    } else {
        eprintln!("FG-DEMO TONE FAILED error={code}");
        Stop::Failed
    }
}

fn main() -> std::process::ExitCode {
    absd_runtime::link_anchor();
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(stop) => {
            if stop == Stop::Failed {
                eprintln!("FG-DEMO FAILED");
            }
            std::process::ExitCode::from(stop.status() as u8)
        }
    }
}
