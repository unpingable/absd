#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! Owner-attended stereo playback and forced-withdrawal fixture.
use absd_runtime::{audio::Playback, graphics::Session, sleep_ticks, ticks};

const FRAMES: usize = 480;

fn triangle(frame: usize, cycle: usize) -> i16 {
    let phase = (frame % cycle) as i32;
    let half = cycle as i32 / 2;
    let slope = if phase < half {
        phase
    } else {
        2 * half - phase
    };
    (6000 * slope / half - 3000) as i16
}

fn tone() -> Result<(), String> {
    let periods = match std::env::args().nth(1).as_deref() {
        None => 200,
        Some("hold") => 1500,
        Some(_) => return Err("use pcm-tone or pcm-tone hold".into()),
    };
    let _session = Session::connect().map_err(|error| format!("connect: {error:?}"))?;
    let playback = Playback::current().map_err(|error| format!("device: {error}"))?;
    let mut pcm = [0u8; 4 * FRAMES];
    for (frame, stereo) in pcm.chunks_exact_mut(4).enumerate() {
        stereo[..2].copy_from_slice(&triangle(frame, 100).to_le_bytes());
        stereo[2..].copy_from_slice(&triangle(frame, 60).to_le_bytes());
    }
    let start = ticks();
    for period in 0..periods {
        let deadline = start.saturating_add(10 * period);
        let remaining = deadline.saturating_sub(ticks());
        if remaining != 0 {
            sleep_ticks(remaining);
        }
        for attempt in 0..=20 {
            match playback.submit(&pcm) {
                Ok(()) => break,
                Err(-11) if attempt < 20 => sleep_ticks(1),
                Err(error) => return Err(format!("submit: {error}")),
            }
        }
    }
    // Leave room for the final period and the HDA FIFO guard before release.
    sleep_ticks(80);
    Ok(())
}

fn main() -> std::process::ExitCode {
    match tone() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pcm-tone: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
