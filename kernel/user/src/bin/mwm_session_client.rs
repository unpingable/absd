#![no_std]
#![no_main]

use absd_user::mwm_frame_record::{FrameClient, OperatorState, present};
use absd_user::mwm_input::{Applied, FrameTail, InputReceiver};
use absd_user::mwm_jobs::{JOBS_UNREAPED_STATUS, Job, JobEvent, JobIo, poll_job};
use absd_user::mwm_operator::Operator;
use absd_user::mwm_pipe::Output;
use absd_user::mwm_successor::*;
use absd_user::mwm_terminal::{Command, MAX_JOBS, Terminal};
use absd_user::{
    Child, Console, Error, LineBuffer, MultiStart, Outcome, Pipe, RIGHT_READ, RIGHT_WRITE,
    SPAWN_NO_SPAWN, close, duplicate, kill, sleep, spawn_captured, time, wait_readable,
    wait_timeout, yield_now,
};
use core::fmt::Write;

absd_user::multi_entry!(main);

const JOB_RECHECK_TICKS: u64 = 20;
const JOB_STOP_TICKS: u64 = 1_000;

static mut FRAME_SCRATCH: [u8; FRAME] = [0; FRAME];

#[derive(Clone, Copy)]
struct Config {
    session: u64,
    generation: u64,
    role: u64,
}

fn word(reader: Pipe) -> Result<u64, Error> {
    let mut bytes = [0; 8];
    let mut used = 0;
    while used < bytes.len() {
        let count = reader.read_timeout(&mut bytes[used..], 30_000)?;
        if count == 0 {
            return Err(Error::Invalid);
        }
        used += count;
    }
    Ok(u64::from_le_bytes(bytes))
}

fn configure(control: Pipe) -> Result<Config, Error> {
    let session = word(control)?;
    let generation = word(control)?;
    let role = word(control)?;
    let reserved_a = word(control)?;
    let reserved_b = word(control)?;
    if session == 0
        || generation == 0
        || !(1..=2).contains(&role)
        || reserved_a != 0
        || reserved_b != 0
    {
        return Err(Error::Invalid);
    }
    Ok(Config {
        session,
        generation,
        role,
    })
}

struct InputChannel {
    pipe: Pipe,
    receiver: InputReceiver,
    open: bool,
}

impl InputChannel {
    fn new(pipe: Pipe, session: u64) -> Self {
        Self {
            pipe,
            receiver: InputReceiver::new(session),
            open: true,
        }
    }

    fn poll(&mut self, mut apply: impl FnMut(Applied)) {
        if !self.open {
            return;
        }
        let result = (|| {
            let info = self.pipe.info()?;
            if info.available == 0 && info.writers != 0 {
                return Ok(());
            }
            let mut bytes = [0; 256];
            let count = self
                .pipe
                .read_once(&mut bytes[..(info.available as usize).clamp(1, 256)])?;
            if count == 0 {
                self.close();
                return Ok(());
            }
            self.receiver
                .bytes_with(&bytes[..count], &mut apply)
                .map_err(|_| Error::Invalid)
        })();
        if result.is_err() {
            self.close();
        }
    }

    fn close(&mut self) {
        if self.open {
            let _ = close(self.pipe.raw());
            self.receiver.end();
            self.open = false;
        }
    }
}

trait Poll {
    fn poll(&mut self) -> Result<(), Error>;
}

struct FrameSender {
    writer: Pipe,
    console: Console,
    session: u64,
    generation: u64,
    sequence: u64,
    tail: FrameTail,
}

impl FrameSender {
    fn record(&mut self, client: &mut impl Poll, bytes: &[u8]) -> Result<(), Error> {
        self.tail.enqueue(bytes).map_err(|_| Error::Invalid)?;
        while self.tail.pending() {
            client.poll()?;
            self.tail
                .turn(&mut Output(self.writer))
                .map_err(|_| Error::BrokenPipe)?;
            yield_now();
        }
        Ok(())
    }

    fn transmit(
        &mut self,
        client: &mut impl Poll,
        payload: &[u8; FRAME],
        tick: u64,
    ) -> Result<(), Error> {
        let sequence = self.sequence;
        self.record(
            client,
            &header(self.session, self.generation, sequence, payload),
        )?;
        for index in 1..CHUNKS {
            self.record(
                client,
                &chunk(self.session, self.generation, sequence, index, payload),
            )?;
        }
        self.record(
            client,
            &trailer(self.session, self.generation, sequence, tick),
        )?;
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Invalid)?;
        Ok(())
    }

    fn complete(mut self, client: &mut impl Poll) -> Result<(), Error> {
        self.record(
            client,
            &completion(self.session, self.generation, self.sequence - 1),
        )?;
        close(self.writer.raw())
    }
}

fn line(console: Console, args: core::fmt::Arguments<'_>) -> Result<(), Error> {
    let mut text = LineBuffer::new();
    text.write_fmt(args).map_err(|_| Error::Invalid)?;
    console.write_all(text.as_bytes())
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Exit {
    Quit,
    Crash,
}

struct TerminalClient {
    console: Console,
    input: Option<InputChannel>,
    terminal: Terminal,
    jobs: [Option<Job<Child, Pipe>>; MAX_JOBS],
    dirty: bool,
    exit: Option<Exit>,
}

impl TerminalClient {
    fn new(input: InputChannel, console: Console) -> Self {
        let mut terminal = Terminal::new_const();
        terminal.start();
        Self {
            console,
            input: Some(input),
            terminal,
            jobs: [None; MAX_JOBS],
            dirty: true,
            exit: None,
        }
    }

    fn apply_input(&mut self, applied: Applied) {
        if self.exit.is_some() || !applied.active || !applied.known {
            return;
        }
        let Some(record) = applied.message.physical else {
            return;
        };
        let absd_abi::keyboard::Event::Press { usage, modifiers } = record.event() else {
            return;
        };
        if let Some(command) = self.terminal.press(usage, modifiers) {
            self.execute(command);
        }
        self.dirty = true;
    }

    fn poll_input(&mut self) {
        let mut input = self.input.take();
        if let Some(channel) = input.as_mut() {
            channel.poll(|applied| self.apply_input(applied));
        }
        self.input = input;
    }

    fn execute(&mut self, command: Command) {
        self.dirty = true;
        match command {
            Command::Empty => self.terminal.job_output(b"> "),
            Command::Unknown => self.terminal.unknown_command(),
            Command::Jobs => self.terminal.show_jobs(),
            Command::Wait => self.terminal.show_wait(),
            Command::Kill(number) => {
                if self.terminal.kill_request(number)
                    && let Some(job) = self.jobs.iter().flatten().find(|job| job.number == number)
                    && let Err(error) = kill(job.child)
                {
                    self.terminal.job_note(number, "kill failed", error.code());
                }
            }
            Command::Quit => {
                if !self.terminal.refuse_if_busy("quit") {
                    self.exit = Some(Exit::Quit);
                }
            }
            Command::CrashWindow => {
                if !self.terminal.refuse_if_busy("crash-window") {
                    let _ = line(
                        self.console,
                        format_args!("MWM SESSION COMMAND session=17 name=crash-window\n"),
                    );
                    self.exit = Some(Exit::Crash);
                }
            }
            Command::Spawn { program, argument } => self.spawn(program, argument),
        }
    }

    fn spawn(&mut self, program: u64, argument: u64) {
        let Some(slot) = self.jobs.iter_mut().find(|slot| slot.is_none()) else {
            self.terminal.job_output(b"shell: job table full\n> ");
            return;
        };
        let Some(number) = self.terminal.job_started(program) else {
            self.terminal.job_output(b"shell: job table full\n> ");
            return;
        };
        let result = (|| {
            let pipe = Pipe::create()?;
            let reading = duplicate(pipe.raw(), RIGHT_READ);
            let writing = duplicate(pipe.raw(), RIGHT_WRITE);
            let original = close(pipe.raw());
            let reading = match reading {
                Ok(reading) => reading,
                Err(error) => {
                    if let Ok(writing) = writing {
                        let _ = close(writing);
                    }
                    return Err(error);
                }
            };
            let writing = match writing {
                Ok(writing) => writing,
                Err(error) => {
                    let _ = close(reading);
                    return Err(error);
                }
            };
            if let Err(error) = original {
                let _ = close(reading);
                let _ = close(writing);
                return Err(error);
            }
            let child = spawn_captured(program | SPAWN_NO_SPAWN, writing, argument);
            let writer_closed = close(writing);
            let child = match child {
                Ok(child) => child,
                Err(error) => {
                    let _ = close(reading);
                    return Err(error);
                }
            };
            let mut job = Job::new(number, child, Pipe::from_raw(reading));
            if writer_closed.is_err() {
                job.stop_after_setup_failure(Pipe::from_raw(writing));
            }
            Ok((job, writer_closed))
        })();
        match result {
            Ok((job, writer_closed)) => {
                *slot = Some(job);
                if let Err(error) = writer_closed {
                    self.terminal.job_note(
                        number,
                        "stop pending after setup failure",
                        error.code(),
                    );
                    return;
                }
                let _ = line(
                    self.console,
                    format_args!(
                        "MWM SESSION JOB session=17 job={} event=started program={}\n",
                        number, program
                    ),
                );
            }
            Err(error) => {
                self.terminal.job_start_failed(number, error.code());
                let _ = line(
                    self.console,
                    format_args!(
                        "MWM SESSION JOB session=17 job={} event=start_failed errno={}\n",
                        number,
                        error.code()
                    ),
                );
            }
        }
    }

    fn poll_jobs(&mut self) {
        for slot in &mut self.jobs {
            let Some(job) = slot.as_mut() else {
                continue;
            };
            let mut io = RealJobIo;
            let terminal = &mut self.terminal;
            let event = poll_job(job, &mut io, |bytes| terminal.job_output(bytes));
            match event {
                JobEvent::Progress => self.dirty = true,
                JobEvent::OutputFailed(error) => {
                    self.terminal.job_note(job.number, "output failed", error);
                    self.dirty = true;
                }
                JobEvent::Finished(outcome) => {
                    self.terminal.job_finished(job.number, outcome);
                    let _ = line(
                        self.console,
                        format_args!(
                            "MWM SESSION JOB session=17 job={} event=outcome outcome={:?}\n",
                            job.number, outcome
                        ),
                    );
                    *slot = None;
                    self.dirty = true;
                }
                JobEvent::WaitFailed(error) => {
                    self.terminal.job_wait_failed(job.number, error);
                    self.dirty = true;
                }
            }
        }
    }

    fn settle_jobs(&mut self) -> bool {
        let deadline = time().saturating_add(JOB_STOP_TICKS);
        for job in self.jobs.iter_mut().flatten() {
            job.request_stop();
            let _ = line(
                self.console,
                format_args!(
                    "MWM JOB STOP PENDING job={} child={}\n",
                    job.number,
                    job.child.raw()
                ),
            );
        }
        while time() < deadline && self.jobs.iter().any(Option::is_some) {
            self.poll_jobs();
            let remaining = deadline.saturating_sub(time());
            if remaining != 0 && self.jobs.iter().any(Option::is_some) {
                sleep(remaining.min(JOB_RECHECK_TICKS));
            }
        }
        for job in self.jobs.iter_mut().flatten() {
            let io = if job.release_io(|pipe| close(pipe.raw()).is_ok()) {
                "released"
            } else {
                "release-at-exit"
            };
            let _ = line(
                self.console,
                format_args!(
                    "MWM JOB STOP UNREAPED job={} child={} outcome=unknown io={io}\n",
                    job.number,
                    job.child.raw()
                ),
            );
        }
        self.jobs.iter().all(Option::is_none)
    }
}

struct RealJobIo;

impl JobIo for RealJobIo {
    type Child = Child;
    type Pipe = Pipe;

    fn read(&mut self, pipe: Pipe, bytes: &mut [u8]) -> Result<Option<usize>, i64> {
        match pipe.info() {
            Ok(info) if info.available != 0 || info.writers == 0 => pipe
                .read_once(&mut bytes[..(info.available as usize).clamp(1, 256)])
                .map(Some)
                .map_err(|error| error.code()),
            Ok(_) => Ok(None),
            Err(error) => Err(error.code()),
        }
    }

    fn wait(&mut self, child: Child, ticks: u64) -> Result<Option<Outcome>, i64> {
        match wait_timeout(Some(child), ticks) {
            Ok(outcome) => Ok(Some(outcome)),
            Err(Error::Timeout) => Ok(None),
            Err(error) => Err(error.code()),
        }
    }

    fn kill(&mut self, child: Child) {
        let _ = kill(child);
    }

    fn close_pipe(&mut self, pipe: Pipe) {
        let _ = close(pipe.raw());
    }
}

impl Poll for TerminalClient {
    fn poll(&mut self) -> Result<(), Error> {
        self.poll_input();
        self.poll_jobs();
        Ok(())
    }
}

struct OperatorClient {
    input: Option<InputChannel>,
    operator: Operator,
    epoch: u64,
    held: Option<absd_abi::keyboard::Baseline>,
    dirty: bool,
    next_frame: u64,
}

impl OperatorClient {
    fn new(input: InputChannel) -> Self {
        Self {
            input: Some(input),
            operator: Operator::new_const(),
            epoch: 0,
            held: None,
            dirty: true,
            next_frame: 0,
        }
    }

    fn apply_input(&mut self, applied: Applied) {
        self.epoch = applied.message.focus.epoch;
        self.held = applied.held;
        if let Some(record) = applied.message.physical
            && self.operator.press(applied.active, applied.known, record)
        {
            self.dirty = true;
        }
        self.dirty = true;
    }

    fn poll_input(&mut self) {
        let mut input = self.input.take();
        if let Some(channel) = input.as_mut() {
            channel.poll(|applied| self.apply_input(applied));
        }
        self.input = input;
    }
}

impl Poll for OperatorClient {
    fn poll(&mut self) -> Result<(), Error> {
        self.poll_input();
        Ok(())
    }
}

enum Client {
    Terminal(TerminalClient),
    Operator(OperatorClient),
}

impl Client {
    fn new(config: Config, input: InputChannel, console: Console) -> Self {
        if config.role == 1 {
            Self::Terminal(TerminalClient::new(input, console))
        } else {
            Self::Operator(OperatorClient::new(input))
        }
    }

    fn dirty(&self) -> bool {
        match self {
            Self::Terminal(client) => client.dirty,
            Self::Operator(client) => client.dirty || time() >= client.next_frame,
        }
    }

    fn wait_idle(&mut self) -> Result<(), Error> {
        match self {
            Self::Terminal(client) => {
                let mut handles = [0; 1 + MAX_JOBS];
                let mut count = 0;
                if let Some(input) = &client.input
                    && input.open
                {
                    handles[count] = input.pipe.raw();
                    count += 1;
                }
                for job in client.jobs.iter().flatten() {
                    if let Some(output) = job.output {
                        handles[count] = output.raw();
                        count += 1;
                    }
                }
                if count == 0 {
                    yield_now();
                    return Ok(());
                }
                let ticks = if client.jobs.iter().any(Option::is_some) {
                    JOB_RECHECK_TICKS
                } else {
                    0
                };
                match wait_readable(&handles[..count], ticks) {
                    Ok(_) | Err(Error::Timeout) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Self::Operator(client) => {
                let Some(input) = &client.input else {
                    yield_now();
                    return Ok(());
                };
                if !input.open {
                    yield_now();
                    return Ok(());
                }
                let remaining = absd_user::mwm_session_policy::operator_frame_wait_ticks(
                    client.next_frame,
                    time(),
                );
                match wait_readable(&[input.pipe.raw()], remaining) {
                    Ok(_) | Err(Error::Timeout) => Ok(()),
                    Err(error) => Err(error),
                }
            }
        }
    }

    fn turn(&mut self, sender: &mut FrameSender) -> Result<Option<Exit>, Error> {
        if !self.dirty() {
            self.wait_idle()?;
        }
        self.poll()?;
        if self.dirty() {
            let console = sender.console;
            let session = sender.session;
            let sequence = sender.sequence;
            present(
                self,
                session,
                sequence,
                time,
                |client, tick| {
                    let payload = unsafe { &*core::ptr::addr_of!(FRAME_SCRATCH) };
                    sender.transmit(client, payload, tick)
                },
                |record| line(console, format_args!("{record}")),
            )?;
        }
        match self {
            Self::Terminal(client) => Ok(client.exit),
            Self::Operator(_) => Ok(None),
        }
    }
}

impl FrameClient for Client {
    fn operator_state(&self) -> Option<OperatorState> {
        match self {
            Self::Terminal(_) => None,
            Self::Operator(client) => Some(OperatorState {
                redraws: client.operator.redraws(),
                epoch: client.epoch,
            }),
        }
    }

    fn render(&mut self, tick: u64, state: Option<OperatorState>) -> u64 {
        let payload = unsafe { &mut *core::ptr::addr_of_mut!(FRAME_SCRATCH) };
        match self {
            Self::Terminal(client) => {
                payload.copy_from_slice(client.terminal.canvas().pixels());
                client.dirty = false;
            }
            Self::Operator(client) => {
                let epoch = state.map_or(client.epoch, |state| state.epoch);
                let mut canvas = absd_user::mwm_canvas::Canvas::new_const();
                client
                    .operator
                    .render(&mut canvas, tick, epoch, client.held);
                payload.copy_from_slice(canvas.pixels());
                client.dirty = false;
                client.next_frame = tick.saturating_add(250);
            }
        }
        fnv(payload)
    }
}

impl Poll for Client {
    fn poll(&mut self) -> Result<(), Error> {
        match self {
            Self::Terminal(client) => client.poll(),
            Self::Operator(client) => client.poll(),
        }
    }
}

fn main(start: MultiStart<'_>) -> i32 {
    let [writer, control, input, console] = start.handles else {
        return 90;
    };
    if *console != start.console.raw() {
        return 90;
    }
    let configured = configure(Pipe::from_raw(*control));
    let control_closed = close(*control);
    let result = match (configured, control_closed) {
        (Ok(config), Ok(())) => {
            let sender = FrameSender {
                writer: Pipe::from_raw(*writer),
                console: start.console,
                session: config.session,
                generation: config.generation,
                sequence: 1,
                tail: FrameTail::new(),
            };
            let mut client = Client::new(
                config,
                InputChannel::new(Pipe::from_raw(*input), config.session),
                start.console,
            );
            let mut sender = sender;
            let result = (|| {
                loop {
                    match client.turn(&mut sender)? {
                        Some(Exit::Crash) => unsafe {
                            core::arch::asm!("ud2", options(noreturn));
                        },
                        Some(Exit::Quit) => {
                            sender.complete(&mut client)?;
                            return Ok(());
                        }
                        None => {}
                    }
                }
            })();
            match &mut client {
                Client::Terminal(client) => {
                    if !client.settle_jobs() {
                        // Releasing I/O did not settle the job. Any failed
                        // close is left to kernel teardown.
                        return JOBS_UNREAPED_STATUS;
                    }
                    if let Some(input) = client.input.as_mut() {
                        input.close();
                    }
                }
                Client::Operator(client) => {
                    if let Some(input) = client.input.as_mut() {
                        input.close();
                    }
                }
            }
            result
        }
        _ => {
            let _ = close(*writer);
            Err(Error::Invalid)
        }
    };
    if result.is_ok() {
        0
    } else {
        let _ = start.console.write_str("MWM SESSION CLIENT FAILED\n");
        91
    }
}

#[cfg(test)]
mod job_wake_tests {
    use super::*;
    use absd_user::{FakePipe, install, take};

    #[test]
    fn a_live_job_rechecks_even_when_no_pipe_becomes_ready() {
        let mut terminal = TerminalClient::new(
            InputChannel::new(Pipe::from_raw(2), 17),
            Console::from_raw(4),
        );
        terminal.jobs[0] = Some(Job::new(1, Child::from_raw(40), Pipe::from_raw(5)));
        let mut client = Client::Terminal(terminal);
        install(
            100,
            [(2, FakePipe::new(128)), (5, FakePipe::new(128))].into(),
            std::boxed::Box::new(|_| {}),
        );
        assert!(client.wait_idle().is_ok());
        assert!(
            take().clock > 100,
            "quiet pipes prevented the exact wait retry"
        );
    }
    #[test]
    fn unreaped_job_report_matches_io_release_at_shutdown_deadline() {
        let mut terminal = TerminalClient::new(
            InputChannel::new(Pipe::from_raw(2), 17),
            Console::from_raw(4),
        );
        let child = Child::from_raw(40);
        let mut job = Job::new(1, child, Pipe::from_raw(5));
        job.stop_after_setup_failure(Pipe::from_raw(6));
        terminal.jobs[0] = Some(job);
        install(
            100,
            [(5, FakePipe::new(128)), (6, FakePipe::new(128))].into(),
            std::boxed::Box::new(move |world| {
                world.pending_job = Some(child);
                assert!(world.clock <= 1_100, "never-reaping job hung the terminal");
            }),
        );
        yield_now();
        assert!(!terminal.settle_jobs());
        let world = take();
        assert!(terminal.jobs[0].unwrap().outcome.is_none());
        let console = std::str::from_utf8(&world.console).unwrap();
        let disposition = console
            .lines()
            .find_map(|line| {
                line.strip_prefix("MWM JOB STOP UNREAPED job=1 child=40 outcome=unknown io=")
            })
            .expect("unreaped job report");
        let released = !world.pipes.contains_key(&5) && !world.pipes.contains_key(&6);
        assert_eq!((disposition, released), ("released", true));
        assert!(!console.contains("event=outcome"));
    }
}
