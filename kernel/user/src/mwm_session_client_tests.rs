//! Drives the unchanged native client source (`bin/mwm_session_client.rs`)
//! through `main` -> `Client::turn` -> `FrameSender::transmit` against the
//! scripted host world in `mwm_client_host.rs`.
extern crate absd_abi;
extern crate absd_user;

#[allow(unused_attributes, dead_code)]
#[path = "bin/mwm_session_client.rs"]
mod client;

use absd_abi::keyboard::{Baseline, Event, Identity, Record};
use absd_user::mwm_canvas::Canvas;
use absd_user::mwm_input::{FocusRouter, Flush, InputError, Writable};
use absd_user::mwm_operator::Operator;
use absd_user::mwm_successor::{CHUNKS, FRAME, RECORD, fnv};
use absd_user::{Console, FakePipe, MultiStart, World};
use std::collections::BTreeMap;

const WRITER: u64 = 3;
const CONTROL: u64 = 1;
const INPUT: u64 = 2;
const CONSOLE: u64 = 4;
const TERMINAL: u64 = 17;
const OPERATOR: u64 = 29;
const F6: u16 = 0x3f;
const X: u16 = 0x1b;

fn record(sequence: u64, event: Event) -> [u8; 64] {
    let identity = Identity {
        seat: 1,
        attachment: 1,
        lease: 1,
    };
    Record::new(identity, sequence, sequence, event)
        .unwrap()
        .to_bytes()
}

const EMPTY: Baseline = Baseline {
    modifiers: 0,
    keys: [0; 6],
    key_count: 0,
};

struct PipeOut<'a>(&'a mut FakePipe);

impl Writable for PipeOut<'_> {
    fn state(&mut self) -> Result<(usize, bool), InputError> {
        Ok((self.0.capacity - self.0.bytes.len(), self.0.readers != 0))
    }
    fn write(&mut self, bytes: &[u8]) -> Result<usize, InputError> {
        self.0.bytes.extend(bytes);
        Ok(bytes.len())
    }
    fn close(&mut self) {}
}

/// The coordinator's real focus router; each keyboard record is accepted and
/// the operator's input pipe flushed before the next, as the session does.
fn deliver(router: &mut FocusRouter, world: &mut World, records: &[(u64, Event)]) {
    deliver_to(router, world, 1, records);
}

fn deliver_to(router: &mut FocusRouter, world: &mut World, index: usize, records: &[(u64, Event)]) {
    for &(sequence, event) in records {
        router.accept(record(sequence, event)).unwrap();
        let pipe = world.pipes.get_mut(&INPUT).unwrap();
        while router.flush(index, &mut PipeOut(pipe)) == Flush::Sent {}
        assert_ne!(router.flush(index, &mut PipeOut(pipe)), Flush::Retired);
    }
}

#[derive(Default)]
struct Sent {
    payload: Vec<u8>,
    header_hash: u64,
    trailer_tick: Option<u64>,
}

struct Compositor {
    router: FocusRouter,
    pending: Vec<u8>,
    frames: BTreeMap<u64, Sent>,
    current: u64,
}

impl Compositor {
    fn drain(&mut self, world: &mut World) {
        let Some(writer) = world.pipes.get_mut(&WRITER) else {
            return;
        };
        self.pending.extend(writer.bytes.drain(..));
        while self.pending.len() >= RECORD {
            let r: Vec<u8> = self.pending.drain(..RECORD).collect();
            let word = |at: usize| u64::from_le_bytes(r[at..at + 8].try_into().unwrap());
            match u16::from_le_bytes([r[6], r[7]]) {
                1 => {
                    assert_eq!(word(8), OPERATOR);
                    self.current = word(24);
                    let sent = self.frames.entry(self.current).or_default();
                    sent.header_hash = word(48);
                    sent.payload.extend_from_slice(&r[56..]);
                    self.started(world);
                }
                3 => {
                    let sent = self.frames.get_mut(&self.current).unwrap();
                    let count = (FRAME - sent.payload.len()).min(240);
                    sent.payload.extend_from_slice(&r[16..16 + count]);
                    // native-06: frame 10's send has consumed ticks up to 5192
                    // by the time its last chunk drains, before the trailer.
                    if self.current == 10 && usize::from(u16::from_le_bytes([r[8], r[9]])) == CHUNKS - 1 {
                        world.clock = 5192;
                    }
                }
                2 => {
                    assert_eq!(word(24), self.current);
                    let sent = self.frames.get_mut(&self.current).unwrap();
                    assert_eq!(sent.payload.len(), FRAME);
                    sent.trailer_tick = Some(word(32));
                    self.finished(world);
                }
                kind => panic!("unexpected frame record kind {kind}"),
            }
        }
    }

    /// native-06: input records 19-22 arrive while frame 10 is draining.
    fn started(&mut self, world: &mut World) {
        if self.current == 10 {
            deliver(
                &mut self.router,
                world,
                &[
                    (19, Event::Press { usage: F6, modifiers: 0 }),
                    (20, Event::Release { usage: F6, modifiers: 0 }),
                    (21, Event::Press { usage: X, modifiers: 0 }),
                    (22, Event::Release { usage: X, modifiers: 0 }),
                ],
            );
        }
    }

    /// native-06 ticks: frame 9 presented by 4875.
    fn finished(&mut self, world: &mut World) {
        match self.current {
            9 => world.clock = 4875,
            11 => world.pipes.get_mut(&WRITER).unwrap().readers = 0,
            _ => {}
        }
    }
}

fn rendered(operator: &Operator, tick: u64, epoch: u64, held: Option<Baseline>) -> Vec<u8> {
    let mut canvas = Canvas::new_const();
    operator.render(&mut canvas, tick, epoch, held);
    canvas.pixels().to_vec()
}

#[test]
fn native_client_attributes_input_during_frame_send_to_the_next_frame() {
    let mut pipes = BTreeMap::new();
    let mut control = FakePipe::new(64);
    for word in [OPERATOR, 1, 2, 0, 0] {
        control.bytes.extend(u64::to_le_bytes(word));
    }
    pipes.insert(CONTROL, control);
    pipes.insert(INPUT, FakePipe::new(4096));
    pipes.insert(WRITER, FakePipe::new(RECORD));
    let mut router = FocusRouter::new([TERMINAL, OPERATOR]).unwrap();

    // Records 1-18 before the operator's first frame: the terminal holds focus
    // epoch 1; the operator only learns it is inactive.
    absd_user::install(532, pipes, Box::new(|_| {}));
    let mut world = absd_user::take();
    let mut early = vec![(1, Event::Sync(EMPTY)), (2, Event::Sync(EMPTY))];
    for sequence in 3..=18 {
        early.push(if sequence % 2 == 1 {
            (sequence, Event::Press { usage: 4, modifiers: 0 })
        } else {
            (sequence, Event::Release { usage: 4, modifiers: 0 })
        });
    }
    deliver(&mut router, &mut world, &early);
    assert_eq!(router.focus().unwrap().epoch, 1);

    let compositor = std::rc::Rc::new(std::cell::RefCell::new(Compositor {
        router,
        pending: Vec::new(),
        frames: BTreeMap::new(),
        current: 0,
    }));
    let hook = compositor.clone();
    absd_user::install(
        world.clock,
        std::mem::take(&mut world.pipes),
        Box::new(move |w| hook.borrow_mut().drain(w)),
    );

    let handles = [WRITER, CONTROL, INPUT, CONSOLE];
    let status = client::host_main(MultiStart {
        console: Console::from_raw(CONSOLE),
        handles: &handles,
    });
    let world = absd_user::take();
    let console = String::from_utf8(world.console).unwrap();
    // The scripted end: the writer loses its reader after frame 11.
    assert_eq!(status, 91, "{console}");
    let compositor = compositor.borrow();
    assert_eq!(compositor.router.focus().unwrap().epoch, 2);

    let before = Operator::new_const();
    let mut after = Operator::new_const();
    assert!(after.press(true, true, Record::from_bytes(record(21, Event::Press { usage: X, modifiers: 0 })).unwrap()));

    let frame10 = &compositor.frames[&10];
    let pre_input = fnv(&rendered(&before, 4875, 1, None));
    assert_eq!(fnv(&frame10.payload), pre_input);
    assert_eq!(frame10.header_hash, pre_input);
    assert_eq!(frame10.trailer_tick, Some(4875));
    assert!(console.contains(&format!(
        "MWM SESSION FRAME session=29 sequence=10 hash={pre_input} tick=4875\n\
         MWM SESSION OPERATOR sequence=10 redraw=0 epoch=1\n"
    )), "{console}");

    let frame11 = &compositor.frames[&11];
    let post_input = fnv(&rendered(&after, 5192, 2, Some(EMPTY)));
    assert_ne!(post_input, pre_input);
    assert_eq!(fnv(&frame11.payload), post_input);
    assert_eq!(frame11.header_hash, post_input);
    assert_eq!(frame11.trailer_tick, Some(5192));
    assert!(console.contains(&format!(
        "MWM SESSION FRAME session=29 sequence=11 hash={post_input} tick=5192\n\
         MWM SESSION OPERATOR sequence=11 redraw=1 epoch=2\n"
    )), "{console}");
    assert_eq!(console.matches("MWM SESSION FRAME").count(), 11, "{console}");
}

fn typed(first: u64, text: &[u8]) -> Vec<(u64, Event)> {
    let mut records = Vec::new();
    for (index, &byte) in text.iter().enumerate() {
        let usage = match byte {
            b'a'..=b'z' => u16::from(byte - b'a') + 4,
            b'\n' => 40,
            _ => panic!("untyped byte"),
        };
        let sequence = first + 2 * index as u64;
        records.push((sequence, Event::Press { usage, modifiers: 0 }));
        records.push((sequence + 1, Event::Release { usage, modifiers: 0 }));
    }
    records
}

#[test]
fn native_terminal_reports_a_failed_job_start_on_serial() {
    // native-07: the focused terminal receives `fault` and Enter, and the
    // kernel refuses the spawn (an empty catalog slot is NotFound, -2).
    let mut pipes = BTreeMap::new();
    let mut control = FakePipe::new(64);
    for word in [TERMINAL, 1, 1, 0, 0] {
        control.bytes.extend(u64::to_le_bytes(word));
    }
    pipes.insert(CONTROL, control);
    pipes.insert(INPUT, FakePipe::new(4096));
    pipes.insert(WRITER, FakePipe::new(RECORD));
    absd_user::install(531, pipes, Box::new(|_| {}));
    let mut world = absd_user::take();
    let mut router = FocusRouter::new([TERMINAL, OPERATOR]).unwrap();
    let mut records = vec![(1, Event::Sync(EMPTY)), (2, Event::Sync(EMPTY))];
    records.extend(typed(3, b"fault\n"));
    records.extend(typed(15, b"quit\n"));
    deliver_to(&mut router, &mut world, 0, &records);
    assert_eq!(router.focus().unwrap().session, TERMINAL);

    absd_user::install(
        world.clock,
        std::mem::take(&mut world.pipes),
        Box::new(|w| {
            if let Some(writer) = w.pipes.get_mut(&WRITER) {
                writer.bytes.clear();
            }
        }),
    );
    let handles = [WRITER, CONTROL, INPUT, CONSOLE];
    let status = client::host_main(MultiStart {
        console: Console::from_raw(CONSOLE),
        handles: &handles,
    });
    let console = String::from_utf8(absd_user::take().console).unwrap();
    assert_eq!(status, 0, "{console}");
    assert_eq!(
        console.matches("MWM SESSION JOB session=17 job=1 event=start_failed errno=-2\n").count(),
        1,
        "{console}"
    );
    assert!(!console.contains("event=started"), "{console}");
}
