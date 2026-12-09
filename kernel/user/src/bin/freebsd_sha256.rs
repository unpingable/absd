//! An unmodified static FreeBSD executable under the user-space FreeBSD
//! personality (docs/FREEBSD.md). The binary is FreeBSD 15.1's `sha256`
//! (sbin/md5), built on FreeBSD with the base clang and lld. Everything
//! FreeBSD is in the library (`absd_user::freebsd*`); this program is the
//! world the child sees: one generated input file and the console.
#![no_std]
#![no_main]

use absd_user::freebsd::{
    Config, EACCES, EBADF, EIO, ENOENT, Host, HostFile, OpenFlags, Supervisor,
};
use absd_user::freebsd_stack::Stack;
use absd_user::{MultiStart, Outcome, declared, frame_stats, freebsd, freebsd_elf};

absd_user::multi_entry!(main);

static IMAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tests/fixtures/freebsd/sha256"
));

const CONFIG: Config = Config {
    trampoline: 0x1f_f000,
    arena: (0x1000_0000, 0x1200_0000),
    stack: Stack {
        top: 0x3000_0000,
        bytes: 128 * 1024,
    },
    frame_budget: 9216,
    end_ticks: 200_000,
    max_requests: 20_000,
};
/// The file the child is asked to hash, generated here: byte i is
/// `(i * 31 + 7) mod 256`. Its digest in the expected output was computed on
/// the host with sha256sum, not by the program under test. One MiB: 4096
/// times the old 256-byte reply payload.
const INPUT_BYTES: u64 = 1 << 20;
const INPUT_PATH: &[u8] = b"/input.bin";
/// Host file ids: the console streams are 0-2, the input file is 3.
const INPUT_ID: u64 = 3;
/// What one piece of a read or write moves: the bound of one supervised copy.
const BUFFER_BYTES: usize = absd_abi::foreign::SUPERVISED_COPY_MAX_BYTES as usize;

struct World<'a> {
    start: &'a MultiStart<'a>,
}

impl Host for World<'_> {
    fn standard(&mut self, fd: u64) -> Option<HostFile> {
        Some(HostFile {
            id: fd,
            stream: true,
        })
    }

    fn open(&mut self, path: &[u8], flags: OpenFlags) -> Result<HostFile, u64> {
        if path != INPUT_PATH {
            return Err(ENOENT);
        }
        if flags.write || flags.truncate || flags.exclusive {
            return Err(EACCES);
        }
        Ok(HostFile {
            id: INPUT_ID,
            stream: false,
        })
    }

    fn read(&mut self, file: u64, offset: u64, out: &mut [u8]) -> Result<usize, u64> {
        match file {
            // Standard input is empty.
            0 => Ok(0),
            INPUT_ID => {
                let count = INPUT_BYTES.saturating_sub(offset).min(out.len() as u64) as usize;
                for (index, byte) in out[..count].iter_mut().enumerate() {
                    *byte = ((offset + index as u64).wrapping_mul(31).wrapping_add(7) & 0xff) as u8;
                }
                Ok(count)
            }
            _ => Err(EBADF),
        }
    }

    fn write(&mut self, file: u64, _offset: u64, bytes: &[u8]) -> Result<usize, u64> {
        match file {
            1 | 2 => self.start.console.write_once(bytes).map_err(|_| EIO),
            _ => Err(EBADF),
        }
    }

    fn size(&mut self, file: u64) -> u64 {
        if file == INPUT_ID { INPUT_BYTES } else { 0 }
    }

    fn close(&mut self, _file: u64) {}
}

/// Runs the child once: its requests, or the step that failed.
fn run_child(
    start: &MultiStart<'_>,
    image: &freebsd_elf::Image,
    buffer: &mut [u8],
) -> Result<u32, &'static str> {
    let mut random = absd_user::random::ChildRandom::new();
    let canary = random.next_child().map_err(|_| "rdrand-unavailable")?;
    let process = freebsd::spawn(
        IMAGE,
        image,
        &[b"sha256", INPUT_PATH],
        &[],
        &canary,
        &CONFIG,
    )
    .map_err(|error| error.word())?;
    let _guard = absd_user::child_guard::ChildGuard::new(process.child);
    let mut world = World { start };
    let mut supervisor = Supervisor::new(&mut world, process, CONFIG, random, buffer);
    let outcome = supervisor.serve();
    for number in supervisor.unanswered() {
        absd_user::cprintln!(start.console, "FREEBSD UNANSWERED call={number}")
            .map_err(|_| "print")?;
    }
    if !supervisor.unanswered().is_empty() {
        return Err("unanswered");
    }
    let (outcome, pc) = outcome?;
    match outcome {
        Outcome::Exited(0) => Ok(supervisor.requests),
        Outcome::Exited(_) => Err("child-status"),
        Outcome::Faulted {
            vector,
            address,
            error,
        } => {
            absd_user::cprintln!(
                start.console,
                "FREEBSD CHILD FAULT vector={vector} address={address:#x} error={error:#x} pc={pc:#x} requests={}",
                supervisor.requests
            )
            .map_err(|_| "print")?;
            for (number, argument, pc) in supervisor.trace.iter().take(supervisor.requests as usize)
            {
                absd_user::cprintln!(
                    start.console,
                    "FREEBSD CALL number={number} arg0={argument:#x} pc={pc:#x}"
                )
                .map_err(|_| "print")?;
            }
            Err("child-faulted")
        }
        _ => Err("child-ended"),
    }
}

/// The child runs twice. The first run also grows this supervisor's own
/// stack to its depth, so the frame count is compared around the second,
/// and each run must print the digest.
fn run(start: &MultiStart<'_>) -> Result<(), &'static str> {
    declared::probes().map_err(|_| "probes")?;
    let image = freebsd_elf::parse(IMAGE).map_err(|_| "elf")?;
    let mut buffer = [0_u8; BUFFER_BYTES];
    run_child(start, &image, &mut buffer)?;
    let baseline = frame_stats().map_err(|_| "frames")?.allocated_frames;
    let requests = run_child(start, &image, &mut buffer)?;
    if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline {
        return Err("frames");
    }
    absd_user::cprintln!(
        start.console,
        "FREEBSD SHA256 NATIVE OK image=freebsd-15.1-static requests={requests} unanswered=0 frames=exact"
    )
    .map_err(|_| "print")?;
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    match run(&start) {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "FREEBSD SHA256 FAILED stage={stage}");
            1
        }
    }
}
