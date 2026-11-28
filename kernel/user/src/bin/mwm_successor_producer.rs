//! Configured frame producer with a distinct, bounded physical-input channel.
#![no_std]
#![no_main]
#[allow(dead_code, reason = "Complementary producer/consumer frame protocol.")]
#[path = "../mwm_successor.rs"]
mod transport;
use absd_user::mwm_input::{FrameTail, InputReceiver, Trace, TraceBudget};
use absd_user::mwm_pipe::Output;
use absd_user::{
    Console, Error, LineBuffer, MultiStart, Pipe, close, sleep, time, wait_readable, yield_now,
};
use core::fmt::Write;
use transport::*;
absd_user::multi_entry!(main);
static mut PAYLOAD: [u8; FRAME] = [0; FRAME];
fn word(reader: Pipe) -> Result<u64, Error> {
    let mut bytes = [0; 8];
    let mut used = 0;
    while used < bytes.len() {
        let n = reader.read_timeout(&mut bytes[used..], 30_000)?;
        if n == 0 {
            return Err(Error::Invalid);
        }
        used += n;
    }
    Ok(u64::from_le_bytes(bytes))
}
struct Config {
    session: u64,
    generation: u64,
    count: u64,
    delay: u64,
    crash: bool,
}
fn configure(control: Pipe) -> Result<Config, Error> {
    let session = word(control)?;
    let generation = word(control)?;
    let count = word(control)?;
    let delay = word(control)?;
    let crash = word(control)?;
    if session == 0 || generation == 0 || count == 0 || count > 24 || delay > 1000 || crash > 1 {
        return Err(Error::Invalid);
    }
    Ok(Config {
        session,
        generation,
        count,
        delay,
        crash: crash == 1,
    })
}
struct Producer {
    input: Option<Pipe>,
    state: InputReceiver,
    tail: FrameTail,
    console: Console,
    session: u64,
    trace: TraceBudget,
}
impl Producer {
    fn poll_input(&mut self) {
        let Some(pipe) = self.input else { return };
        let result: Result<bool, Error> = (|| {
            let info = pipe.info()?;
            if info.available == 0 && info.writers != 0 {
                return Ok(true);
            }
            let mut bytes = [0; 256];
            let n = pipe.read_once(&mut bytes[..(info.available as usize).clamp(1, 256)])?;
            if n == 0 {
                return Ok(false);
            }
            let console = self.console;
            let trace = &mut self.trace;
            self.state
                .bytes_with(&bytes[..n], |applied| match trace.take() {
                    Trace::Emit => trace_line(console, format_args!("{}\n", applied)),
                    Trace::Limit => trace_line(
                        console,
                        format_args!(
                            "MWM INPUT TRACE LIMIT role=producer session={}\n",
                            applied.message.focus.session
                        ),
                    ),
                    Trace::Quiet => {}
                })
                .map_err(|_| Error::Invalid)?;
            Ok(true)
        })();
        match result {
            Ok(true) => {}
            Ok(false) => self.retire_input("eof"),
            Err(_) => self.retire_input("refused"),
        }
    }
    fn retire_input(&mut self, reason: &str) {
        if let Some(pipe) = self.input.take() {
            let _ = close(pipe.raw());
            self.state.end();
            trace_line(
                self.console,
                format_args!(
                    "MWM INPUT EOF session={} reason={} known=false\n",
                    self.session, reason
                ),
            );
        }
    }
    fn send(&mut self, writer: Pipe, bytes: &[u8]) -> Result<(), Error> {
        self.tail.enqueue(bytes).map_err(|_| Error::Invalid)?;
        while self.tail.pending() {
            self.poll_input();
            self.tail
                .turn(&mut Output(writer))
                .map_err(|_| Error::BrokenPipe)?;
            // Bounded writes preserve tails and service input even when the frame
            // Pipe is full. No whole-frame blocking write owns the process.
            yield_now();
        }
        Ok(())
    }
    fn pace(&mut self, delay: u64) -> Result<(), Error> {
        let deadline = time().checked_add(delay).ok_or(Error::Invalid)?;
        while time() < deadline {
            self.poll_input();
            let remaining = deadline.saturating_sub(time());
            if remaining == 0 {
                break;
            }
            if let Some(pipe) = self.input {
                match wait_readable(&[pipe.raw()], remaining) {
                    Ok(_) | Err(Error::Timeout) => {}
                    Err(_) => self.retire_input("refused"),
                }
            } else {
                sleep(remaining);
            }
        }
        Ok(())
    }
}
fn produce(writer: Pipe, producer: &mut Producer, config: Config) -> Result<(), Error> {
    let Config {
        session,
        generation,
        count,
        delay,
        crash,
    } = config;
    for sequence in 1..=count {
        producer.poll_input();
        // No layout/repeat is introduced. The existing scene's color reflects
        // only logical keys from explicit baseline/edges; unknown means no tint.
        let tint = producer.state.held.map_or(0, |b| {
            b.keys.iter().fold(b.modifiers, |v, k| v.wrapping_add(*k))
        });
        let payload = unsafe { &mut *core::ptr::addr_of_mut!(PAYLOAD) };
        for (i, pixel) in payload.iter_mut().enumerate() {
            *pixel = (session as u8)
                .wrapping_add(generation as u8)
                .wrapping_add((sequence as u8).wrapping_mul(31))
                .wrapping_add((i / WIDTH + i % WIDTH) as u8)
                .wrapping_add(tint);
        }
        producer.send(writer, &header(session, generation, sequence, payload))?;
        for index in 1..CHUNKS {
            producer.send(
                writer,
                &chunk(session, generation, sequence, index, payload),
            )?;
        }
        producer.send(writer, &trailer(session, generation, sequence, time()))?;
        producer.pace(delay)?;
    }
    if crash {
        let payload = unsafe { &*core::ptr::addr_of!(PAYLOAD) };
        producer.send(
            writer,
            &header(session, generation, count + 1, payload)[..127],
        )?;
        unsafe {
            core::arch::asm!("ud2", options(noreturn));
        }
    }
    producer.send(writer, &completion(session, generation, count))
}
fn main(start: MultiStart<'_>) -> i32 {
    let [writer, control, input, console] = start.handles else {
        return 90;
    };
    if *console != start.console.raw() {
        return 90;
    }
    let configured = configure(Pipe::from_raw(*control));
    // Configuration is exactly five startup words and is never interactive input.
    let config_closed = close(*control);
    let mut producer = Producer {
        input: Some(Pipe::from_raw(*input)),
        state: InputReceiver::new(configured.as_ref().map_or(0, |c| c.session)),
        tail: FrameTail::new(),
        console: start.console,
        session: configured.as_ref().map_or(0, |c| c.session),
        trace: TraceBudget::new(64),
    };
    let result = match (configured, config_closed) {
        (Ok(config), Ok(())) => produce(Pipe::from_raw(*writer), &mut producer, config),
        _ => Err(Error::Invalid),
    };
    producer.retire_input("shutdown");
    let closed = close(*writer);
    if result.is_ok() && closed.is_ok() {
        0
    } else {
        let _ = start
            .console
            .write_str("MWM SLICE3 PRODUCER WRITE FAILED\n");
        91
    }
}

fn trace_line(console: Console, args: core::fmt::Arguments<'_>) {
    let mut text = LineBuffer::new();
    if text.write_fmt(args).is_ok() {
        let _ = console.write_all(text.as_bytes());
    }
}
