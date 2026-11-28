use crate::mwm_canvas::Canvas;
use absd_abi::program;
use absd_abi::syscall::Outcome;
use core::fmt::Write;

pub const LINE_CAPACITY: usize = 96;
pub const MAX_JOBS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Empty,
    Spawn { program: u64, argument: u64 },
    Jobs,
    Wait,
    Kill(u64),
    Quit,
    CrashWindow,
    Unknown,
}

#[derive(Clone, Copy)]
struct JobInfo {
    number: u64,
    program: u64,
    active: bool,
}

impl JobInfo {
    const fn inactive() -> Self {
        Self {
            number: 0,
            program: 0,
            active: false,
        }
    }
}

pub struct Terminal {
    canvas: Canvas,
    line: [u8; LINE_CAPACITY],
    length: usize,
    overflow: bool,
    jobs: [JobInfo; MAX_JOBS],
    next_job: u64,
}

impl Terminal {
    pub const fn new_const() -> Self {
        Self {
            canvas: Canvas::new_const(),
            line: [0; LINE_CAPACITY],
            length: 0,
            overflow: false,
            jobs: [JobInfo::inactive(); MAX_JOBS],
            next_job: 1,
        }
    }

    pub fn start(&mut self) {
        let _ = self.canvas.write_str("ABSD native terminal\n");
        let _ = self
            .canvas
            .write_str("F6 switches focus. jobs wait kill N quit\n> ");
    }

    pub fn canvas(&self) -> &Canvas {
        &self.canvas
    }

    pub fn canvas_mut(&mut self) -> &mut Canvas {
        &mut self.canvas
    }

    pub fn press(&mut self, usage: u16, modifiers: u8) -> Option<Command> {
        match usage {
            40 => {
                self.canvas.write_byte(b'\n');
                let command = if self.overflow {
                    Command::Unknown
                } else {
                    parse_command(&self.line[..self.length])
                };
                self.line.fill(0);
                self.length = 0;
                self.overflow = false;
                return Some(command);
            }
            42 => {
                if self.overflow {
                    self.overflow = false;
                } else if self.length != 0 {
                    self.length -= 1;
                    self.line[self.length] = 0;
                    self.canvas.backspace();
                }
                return None;
            }
            _ => {}
        }
        let Some(byte) = hid_ascii(usage, modifiers) else {
            return None;
        };
        if self.length == LINE_CAPACITY {
            self.overflow = true;
            return None;
        }
        self.line[self.length] = byte;
        self.length += 1;
        self.canvas.write_byte(byte);
        None
    }

    pub fn job_started(&mut self, program: u64) -> Option<u64> {
        let job = self.jobs.iter_mut().find(|job| !job.active)?;
        let number = self.next_job;
        self.next_job = self.next_job.checked_add(1)?;
        job.number = number;
        job.program = program;
        job.active = true;
        let _ = writeln!(
            self.canvas,
            "shell: started {} as job {number}",
            program::NAMES[program as usize]
        );
        Some(number)
    }

    pub fn job_start_failed(&mut self, number: u64, error: i64) {
        if let Some(job) = self
            .jobs
            .iter_mut()
            .find(|job| job.active && job.number == number)
        {
            job.active = false;
            let _ = writeln!(
                self.canvas,
                "shell: job {number} spawn failed error={error}"
            );
            let _ = self.canvas.write_str("> ");
        }
    }

    pub fn job_output(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.canvas.write_byte(byte);
        }
    }

    pub fn job_finished(&mut self, number: u64, outcome: Outcome) -> bool {
        let Some(job) = self
            .jobs
            .iter_mut()
            .find(|job| job.active && job.number == number)
        else {
            return false;
        };
        job.active = false;
        let _ = writeln!(
            self.canvas,
            "shell: job {number} ({}) {outcome:?}",
            program::NAMES[job.program as usize]
        );
        let _ = self.canvas.write_str("> ");
        true
    }

    pub fn job_wait_failed(&mut self, number: u64, error: i64) {
        if let Some(job) = self
            .jobs
            .iter_mut()
            .find(|job| job.active && job.number == number)
        {
            job.active = false;
            let _ = writeln!(self.canvas, "shell: job {number} wait failed error={error}");
            let _ = self.canvas.write_str("> ");
        }
    }

    pub fn job_note(&mut self, number: u64, note: &str, error: i64) {
        let _ = writeln!(self.canvas, "shell: job {number} {note} error={error}");
        let _ = self.canvas.write_str("> ");
    }

    pub fn show_jobs(&mut self) {
        let mut any = false;
        for job in self.jobs.iter().filter(|job| job.active) {
            any = true;
            let _ = writeln!(
                self.canvas,
                "job {}: {} running",
                job.number,
                program::NAMES[job.program as usize]
            );
        }
        if !any {
            let _ = self.canvas.write_str("shell: no jobs\n");
        }
        let _ = self.canvas.write_str("> ");
    }

    pub fn show_wait(&mut self) {
        let active = self.active_jobs();
        if active == 0 {
            let _ = self.canvas.write_str("wait: no jobs\n");
        } else {
            let _ = writeln!(self.canvas, "wait: {active} jobs still running");
        }
        let _ = self.canvas.write_str("> ");
    }

    pub fn kill_request(&mut self, number: u64) -> bool {
        if self
            .jobs
            .iter()
            .any(|job| job.active && job.number == number)
        {
            let _ = writeln!(self.canvas, "shell: kill requested for job {number}");
            let _ = self.canvas.write_str("> ");
            true
        } else {
            let _ = writeln!(self.canvas, "shell: no job {number}");
            let _ = self.canvas.write_str("> ");
            false
        }
    }

    pub fn active_jobs(&self) -> usize {
        self.jobs.iter().filter(|job| job.active).count()
    }

    pub fn refuse_if_busy(&mut self, command: &str) -> bool {
        let active = self.active_jobs();
        if active == 0 {
            return false;
        }
        let _ = writeln!(self.canvas, "{command}: {active} jobs still running");
        let _ = self.canvas.write_str("> ");
        true
    }

    pub fn unknown_command(&mut self) {
        let _ = self
            .canvas
            .write_str("shell: unknown or invalid command\n> ");
    }
}

pub fn parse_command(bytes: &[u8]) -> Command {
    let mut words = bytes
        .split(|byte| *byte == b' ')
        .filter(|word| !word.is_empty());
    let Some(name) = words.next() else {
        return Command::Empty;
    };
    let rest: [&[u8]; 2] = [words.next().unwrap_or(b""), words.next().unwrap_or(b"")];
    if words.next().is_some() {
        return Command::Unknown;
    }
    match name {
        b"jobs" if rest[0].is_empty() => Command::Jobs,
        b"wait" if rest[0].is_empty() => Command::Wait,
        b"quit" if rest[0].is_empty() => Command::Quit,
        b"crash-window" if rest[0].is_empty() => Command::CrashWindow,
        b"kill" if rest[1].is_empty() => decimal(rest[0])
            .filter(|n| *n != 0)
            .map_or(Command::Unknown, Command::Kill),
        b"hello-b" if rest[0].is_empty() => spawn(program::HELLO_B, 0),
        b"exit7" if rest[0].is_empty() => spawn(program::EXIT7, 0),
        b"fault" if rest[0].is_empty() => spawn(program::FAULT, 0),
        b"sleeper" if rest[1].is_empty() => {
            if rest[0].is_empty() {
                spawn(program::SLEEPER, 0)
            } else {
                decimal(rest[0]).map_or(Command::Unknown, |argument| {
                    spawn(program::SLEEPER, argument)
                })
            }
        }
        _ => Command::Unknown,
    }
}

fn spawn(program: u64, argument: u64) -> Command {
    Command::Spawn { program, argument }
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u64, |value, byte| {
        byte.is_ascii_digit()
            .then(|| value.checked_mul(10)?.checked_add(u64::from(byte - b'0')))
            .flatten()
    })
}

pub fn hid_ascii(usage: u16, modifiers: u8) -> Option<u8> {
    if modifiers & 0xcc != 0 {
        return None;
    }
    let shifted = modifiers & 0x22 != 0;
    Some(match usage {
        4..=29 => {
            let base = b'a' + (usage as u8 - 4);
            if shifted {
                base.to_ascii_uppercase()
            } else {
                base
            }
        }
        30..=38 => {
            if shifted {
                b"!@#$%^&*("[usage as usize - 30]
            } else {
                b'1' + (usage as u8 - 30)
            }
        }
        39 => {
            if shifted {
                b')'
            } else {
                b'0'
            }
        }
        43 => b'\t',
        44 => b' ',
        45 => {
            if shifted {
                b'_'
            } else {
                b'-'
            }
        }
        46 => {
            if shifted {
                b'+'
            } else {
                b'='
            }
        }
        47 => {
            if shifted {
                b'{'
            } else {
                b'['
            }
        }
        48 => {
            if shifted {
                b'}'
            } else {
                b']'
            }
        }
        49 => {
            if shifted {
                b'|'
            } else {
                b'\\'
            }
        }
        51 => {
            if shifted {
                b':'
            } else {
                b';'
            }
        }
        52 => {
            if shifted {
                b'"'
            } else {
                b'\''
            }
        }
        53 => {
            if shifted {
                b'~'
            } else {
                b'`'
            }
        }
        54 => {
            if shifted {
                b'<'
            } else {
                b','
            }
        }
        55 => {
            if shifted {
                b'>'
            } else {
                b'.'
            }
        }
        56 => {
            if shifted {
                b'?'
            } else {
                b'/'
            }
        }
        _ => return None,
    })
}
