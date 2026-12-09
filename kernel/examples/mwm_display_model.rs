//! Holds the Linux host's display model to the kernel's display rules.
//!
//! `host/mwm-linux/display.rs` is a hand transcription of `src/display.rs`.
//! This test drives that model and the real `DisplayState`, with a real
//! handle table, through one stream of operations and requires the same
//! answer and the same pixels after every step. The description record is
//! compared on the steps that ask for it; between them the fields it carries
//! show only through later answers.
//! A rule changed on either side, and not on the other, fails here.
//!
//! The kernel keeps no pixels outside its own unit tests, so this test keeps
//! the frame the way `src/syscalls/display.rs` and `src/framebuffer.rs` do:
//! it applies the rectangle `present` hands to its `write` argument, and
//! clears on a successful open, a successful mask and the last writer's
//! close. Handle lookup failures are the handle table's and are not compared.
//!
//! An example, like the crate's other host models, and not a file under
//! `tests/`: an integration test makes cargo link the kernel binary for the
//! host, which cannot be done. Run by `make mwm-linux-test`, or
//! `cargo run --example mwm_display_model --features mwm-experiment`.

#[allow(dead_code)]
#[path = "../host/mwm-linux/display.rs"]
mod model;

use absd_kernel::display::DisplayState;
use absd_kernel::handle::{HandleTable, RIGHT_READ, RIGHT_WRITE};
use absd_kernel::user_memory::UserMemoryError;

const WIDTH: u32 = 1024;
const HEIGHT: u32 = 768;
const PITCH: usize = 4096;
/// What the kernel's console clear leaves, as B, G, R, X. Stated here, not
/// taken from the model, so a wrong background in the model shows.
const CLEARED: [u8; 4] = [0x40, 0x20, 0x10, 0];
const FORMAT: u32 = 1 | (32 << 8);
const STALE: i64 = -116;
const INVALID: i64 = -22;
const RIGHTS: i64 = -1;
const FAULT: i64 = -14;
const AGAIN: i64 = -11;

#[derive(Clone, Copy)]
struct Held {
    handle: u64,
    generation: u64,
    rights: u32,
}

#[derive(Clone, Copy, Debug)]
struct Request {
    sequence: u64,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    pitch: u32,
    format: u32,
    length: u64,
    generation: u64,
    payload: bool,
}

impl Request {
    fn bytes(self) -> [u8; 48] {
        let mut bytes = [0u8; 48];
        bytes[0..8].copy_from_slice(&self.sequence.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.x.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.y.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.width.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.height.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.pitch.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.format.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.length.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.generation.to_le_bytes());
        bytes
    }
}

struct Pair {
    native: DisplayState,
    table: HandleTable,
    frame: Vec<u8>,
    model: model::Display,
    held: Vec<Held>,
    source: Vec<u8>,
    step: usize,
    seen: Vec<i64>,
    shown: usize,
    opened: usize,
}

fn clear(frame: &mut [u8]) {
    for pixel in frame.as_chunks_mut::<4>().0 {
        *pixel = CLEARED;
    }
}

impl Pair {
    fn new() -> Self {
        let mut frame = vec![0; PITCH * HEIGHT as usize];
        // The model starts cleared; the kernel's frame is whatever the
        // console left, and is first defined by the clear on open.
        clear(&mut frame);
        Self {
            native: DisplayState::new(),
            table: HandleTable::new(1),
            frame,
            model: model::Display::new(),
            held: Vec::new(),
            source: (0..65_536u32).map(|byte| (byte * 7 + 3) as u8).collect(),
            step: 0,
            seen: Vec::new(),
            shown: 0,
            opened: 0,
        }
    }

    fn agree<T: PartialEq + core::fmt::Debug>(
        &mut self,
        what: &str,
        native: Result<T, i64>,
        model: Result<T, i64>,
    ) -> bool {
        self.step += 1;
        assert_eq!(
            native, model,
            "step {} {what}: kernel left, host model right",
            self.step
        );
        assert!(
            self.frame == self.model.pixels(),
            "step {} {what}: the frames differ",
            self.step
        );
        if let Err(code) = native {
            if !self.seen.contains(&code) {
                self.seen.push(code);
            }
            return false;
        }
        true
    }

    fn open(&mut self) -> bool {
        let native = self.native.open(&mut self.table, 1, true);
        if native.is_ok() {
            clear(&mut self.frame);
        }
        let model = self.model.open();
        if let (Ok(handle), Ok(generation)) = (native, model) {
            assert_eq!(self.native.generation, generation, "generation issued");
            self.held.push(Held {
                handle,
                generation,
                rights: RIGHT_READ | RIGHT_WRITE,
            });
            self.opened += 1;
        }
        self.agree("open", native.map(|_| ()), model.map(|_| ()))
    }

    fn duplicate(&mut self, index: usize, rights: u32) {
        let from = self.held[index];
        let (handle, _) = self
            .table
            .duplicate(from.handle, rights)
            .expect("a subset of held rights");
        self.native.retain(rights);
        self.model.retain(u64::from(rights));
        self.held.push(Held {
            handle,
            rights,
            ..from
        });
        self.agree("duplicate", Ok(()), Ok(()));
    }

    fn close(&mut self, index: usize) {
        let held = self.held.remove(index);
        let closed = self.table.close(held.handle).expect("held handle");
        self.native.release(closed.rights);
        if self.native.writers == 0 && closed.rights & RIGHT_WRITE != 0 {
            clear(&mut self.frame);
        }
        self.model.release(u64::from(held.rights));
        self.agree("close", Ok(()), Ok(()));
    }

    fn info(&mut self, index: usize) -> bool {
        let held = self.held[index];
        let native = self.native.info(&self.table, held.handle);
        let model = self.model.info(held.generation, u64::from(held.rights));
        self.agree("info", native, model)
    }

    fn mask(&mut self, index: usize, sequence: u64, generation: u64) -> bool {
        let held = self.held[index];
        let native = self
            .native
            .mask(&self.table, held.handle, sequence, generation);
        if native.is_ok() {
            clear(&mut self.frame);
        }
        let model = self.model.mask(
            held.generation,
            u64::from(held.rights),
            sequence,
            generation,
        );
        self.agree("mask", native, model)
    }

    fn present(&mut self, index: usize, request: Request) -> bool {
        let held = self.held[index];
        let (frame, source) = (&mut self.frame, &self.source);
        let native = self.native.present(
            &self.table,
            held.handle,
            request.bytes(),
            |geometry, x, y, width, height, pitch, payload| {
                for row in 0..height as usize {
                    let to =
                        (y as usize + row) * geometry.pitch + x as usize * geometry.bytes_per_pixel;
                    let from = row * pitch as usize;
                    let count = width as usize * geometry.bytes_per_pixel;
                    frame[to..to + count].copy_from_slice(&payload[from..from + count]);
                }
                Ok(())
            },
            |_| {
                if request.payload {
                    Ok(())
                } else {
                    Err(UserMemoryError::Unmapped)
                }
            },
            |staging| {
                staging.copy_from_slice(&source[..staging.len()]);
                Ok(())
            },
        );
        let model = self.model.present(
            held.generation,
            u64::from(held.rights),
            &request.bytes(),
            |length| request.payload.then(|| source[..length].to_vec()),
        );
        let shown = self.agree(&format!("present {request:?}"), native, model);
        self.shown += usize::from(shown);
        shown
    }

    /// A request the display accepts now from a handle that may draw.
    fn good(&self, x: u32, y: u32, width: u32, height: u32) -> Request {
        Request {
            sequence: self.native.high_water + 1,
            x,
            y,
            width,
            height,
            pitch: width * 4,
            format: FORMAT,
            length: u64::from(width) * 4 * u64::from(height),
            generation: self.native.generation,
            payload: true,
        }
    }
}

/// One way a request can be wrong, applied to an acceptable one.
const WRONG: usize = 20;
fn wrong(good: Request, which: usize, high_water: u64) -> Request {
    let mut bad = good;
    match which {
        0 => bad.sequence = 0,
        1 => bad.sequence = high_water,
        2 => bad.x = WIDTH - good.width + 1,
        3 => bad.x = u32::MAX,
        4 => bad.y = HEIGHT - good.height + 1,
        5 => bad.y = u32::MAX,
        6 => bad.width = 0,
        7 => (bad.height, bad.length) = (0, 0),
        8 => (bad.pitch, bad.length) = (0, 0),
        9 => {
            // A pitch narrower than a row, with a length that matches it.
            bad.pitch = good.width * 4 - 4;
            bad.length = u64::from(bad.pitch) * u64::from(good.height);
        }
        10 => bad.format ^= 1,
        11 => bad.format = 1 | (24 << 8),
        12 => bad.length += 1,
        13 => bad.length = 0,
        14 => {
            // Self-consistent and inside the frame, but past the payload limit.
            (bad.x, bad.y, bad.width, bad.height) = (0, 0, 64, 17);
            (bad.pitch, bad.length) = (4096, 4096 * 17);
        }
        15 => bad.length = 1 << 40,
        16 => bad.generation = good.generation.wrapping_sub(1),
        17 => bad.generation = good.generation + 1,
        18 => bad.payload = false,
        _ => {
            // Two faults at once: the earlier check must be the one reported.
            bad.payload = false;
            bad.sequence = high_water;
        }
    }
    bad
}

/// The far end of both counters, which no stream starting from a new display
/// reaches. Returns the steps compared.
fn exhaustion() -> usize {
    let mut pair = Pair::new();
    pair.native.next_generation = u64::MAX - 1;
    pair.model = model::Display::starting_at(u64::MAX - 1);
    assert!(pair.open());
    let generation = pair.native.generation;
    assert_eq!(generation, u64::MAX - 1);

    // After the last sequence number nothing is shown or masked. Any
    // sequence is then at or below the high-water mark, so the separate
    // `high_water == u64::MAX` test on each side cannot be told from its
    // absence; this holds the two sides to the same answers there.
    let mut last = pair.good(8, 8, 4, 4);
    last.sequence = u64::MAX;
    assert!(pair.present(0, last));
    assert!(pair.info(0));
    assert_eq!(pair.native.high_water, u64::MAX);
    for sequence in [u64::MAX, 1, 0] {
        last.sequence = sequence;
        assert!(!pair.present(0, last));
        assert!(!pair.mask(0, sequence, generation));
    }

    // The last generation number is never issued: the display that held the
    // one before it cannot be opened again.
    pair.close(0);
    assert!(!pair.open(), "the generations are used up");
    assert!(!pair.open());
    assert_eq!(pair.seen, [STALE, AGAIN]);
    pair.step
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
}

fn main() {
    let mut pair = Pair::new();

    // Every wrong field in turn, each against a display that would have
    // accepted the request, and the request itself afterwards.
    assert!(pair.open());
    assert!(!pair.open(), "a second writer");
    for which in 0..WRONG {
        let good = pair.good(100, 50, 64, 3);
        assert!(pair.present(0, good), "accepted before the wrong one");
        let good = pair.good(200, 60, 32, 2);
        let bad = wrong(good, which, pair.native.high_water);
        assert!(!pair.present(0, bad), "wrong request {which} accepted");
        assert!(pair.present(0, good), "refusal {which} consumed something");
    }
    // The largest payload, the frame's far corner, and a pitch wider than
    // the row are all acceptable.
    let mut widest = pair.good(0, HEIGHT - 16, WIDTH, 16);
    assert_eq!(widest.length, 65_536);
    assert!(pair.present(0, widest));
    widest = pair.good(WIDTH - 8, 0, 8, 4);
    (widest.pitch, widest.length) = (64, 256);
    assert!(pair.present(0, widest));

    // A mask uses up its sequence number, for frames and for masks.
    let masked = pair.native.high_water + 1;
    assert!(pair.mask(0, masked, 1));
    assert!(!pair.mask(0, masked, 1));
    let mut replay = pair.good(10, 10, 8, 8);
    replay.sequence = masked;
    assert!(!pair.present(0, replay));
    assert!(!pair.mask(0, masked + 1, 2), "a generation never opened");

    // Read-only handles describe and cannot draw; when the last writer
    // closes, the frame is cleared and every remaining handle is stale.
    pair.duplicate(0, RIGHT_READ);
    pair.duplicate(0, RIGHT_WRITE);
    assert!(pair.info(1));
    assert!(!pair.info(2), "a write-only handle cannot describe");
    let drawn = pair.good(300, 300, 16, 16);
    assert!(!pair.present(1, drawn));
    assert!(!pair.mask(1, drawn.sequence, 1));
    assert!(pair.present(2, drawn));
    pair.close(0);
    assert!(pair.info(0), "one writer is left");
    pair.close(1);
    assert!(!pair.info(0), "no writer is left");
    assert!(pair.open());
    assert!(!pair.info(0), "a handle from the generation before");
    let old = pair.good(0, 0, 4, 4);
    assert!(!pair.present(0, old));
    assert!(pair.present(1, old));
    for expected in [STALE, INVALID, RIGHTS, FAULT, AGAIN] {
        assert!(
            pair.seen.contains(&expected),
            "never refused with {expected}"
        );
    }

    // Then whatever a fixed stream of operations happens to reach.
    let mut random = Random(0x4d57_2832_8320_2611);
    for _ in 0..1_500 {
        if pair.held.is_empty() {
            pair.open();
            continue;
        }
        let index = random.below(pair.held.len() as u64) as usize;
        let held = pair.held[index];
        match random.below(100) {
            0..6 => {
                pair.open();
            }
            6..16 if pair.held.len() < 10 => {
                let rights = [RIGHT_READ, RIGHT_WRITE, RIGHT_READ | RIGHT_WRITE]
                    [random.below(3) as usize]
                    & held.rights;
                if rights != 0 {
                    pair.duplicate(index, rights);
                }
            }
            16..27 => pair.close(index),
            27..35 => {
                pair.info(index);
            }
            35..45 => {
                let sequence = [
                    pair.native.high_water + 1,
                    pair.native.high_water + 4,
                    pair.native.high_water,
                    0,
                ][random.below(4) as usize];
                let generation = pair
                    .native
                    .generation
                    .wrapping_add([0, 0, 0, 1, u64::MAX][random.below(5) as usize]);
                pair.mask(index, sequence, generation);
            }
            _ => {
                let width = 1 + random.below(96) as u32;
                let height = 1 + random.below(8) as u32;
                let x = random.below(u64::from(WIDTH - width + 1)) as u32;
                let y = random.below(u64::from(HEIGHT - height + 1)) as u32;
                let mut request = pair.good(x, y, width, height);
                if random.below(4) == 0 {
                    request.sequence += random.below(3);
                }
                if random.below(5) == 0 {
                    request.pitch += 4 * random.below(5) as u32;
                    request.length = u64::from(request.pitch) * u64::from(height);
                }
                if random.below(2) == 0 {
                    request = wrong(
                        request,
                        random.below(WRONG as u64) as usize,
                        pair.native.high_water,
                    );
                }
                pair.present(index, request);
            }
        }
    }
    assert!(pair.shown > 200, "only {} frames were shown", pair.shown);
    assert!(pair.opened > 10, "only {} generations", pair.opened);
    let exhausted = exhaustion();
    println!(
        "mwm display model: kernel and host model agree over {} steps ({} frames shown, {} generations) and {exhausted} at the counters' end",
        pair.step, pair.shown, pair.opened
    );
}
