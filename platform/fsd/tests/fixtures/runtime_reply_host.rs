// Ordinary production runtime call after a borrower ends mid-reply.
// Kernel reads/writes are substituted; the runtime and Inbox are real.
extern crate alloc;
#[allow(dead_code)]
#[path = "../../../runtime/src/fsd.rs"]
mod runtime_fsd;
#[allow(dead_code)]
#[path = "../../../runtime/src/fsd_escrow.rs"]
mod fsd_escrow;

#[allow(dead_code)]
#[path = "../../../runtime/src/wire_kind.rs"]
mod wire_kind;
use absd_fs::{Device, Error, Fs, OpenFlags, SECTOR};
use absd_fsd::{
    PipeState, Server,
    proto::{self, Frame, Mount, op},
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Mutex,
};
const REQUEST: u64 = 17;
const REPLY: u64 = 18;
#[derive(Default)]
struct Disk(BTreeMap<u64, [u8; SECTOR]>);
impl Device for Disk {
    fn sectors(&self) -> u64 {
        16384
    }
    fn read(&mut self, sector: u64, bytes: &mut [u8; SECTOR]) -> Result<(), Error> {
        assert!(sector < self.sectors());
        *bytes = self.0.get(&sector).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write(&mut self, sector: u64, bytes: &[u8; SECTOR]) -> Result<(), Error> {
        assert!(sector < self.sectors());
        self.0.insert(sector, *bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
const FILE: &[u8] = b"/home/operator/reply-fixture";
#[allow(dead_code)]
fn serve(server: &mut Server<Disk>, frame: &[u8], seq: u64) -> Vec<u8> {
    serve_on(server, 1, frame, seq)
}
fn serve_on(server: &mut Server<Disk>, channel: usize, frame: &[u8], seq: u64) -> Vec<u8> {
    let pipes = |_| {
        Some(PipeState {
            request_available: 0,
            request_writers: 1,
            reply_available: 0,
            reply_readers: 1,
        })
    };
    let mut reply = server.dispatch(
        channel,
        &frame[proto::HEADER..frame.len() - proto::TRAILER],
        &pipes,
        1,
    );
    proto::stamp_seq(&mut reply, seq);
    reply
}
#[allow(dead_code)]
fn fixture(file: &[u8]) -> Server<Disk> {
    fixture_with_control_mounts(file, vec![Mount::new(b"/var/log", true)])
}
fn fixture_with_control_mounts(file: &[u8], mounts: Vec<Mount>) -> Server<Disk> {
    let mut disk = Disk::default();
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk, true).unwrap();
    fs.mkdir(b"/home").unwrap();
    fs.mkdir(b"/home/operator").unwrap();
    fs.mkdir(b"/tmp").unwrap();
    let handle = fs
        .open(
            FILE,
            OpenFlags {
                read: true,
                write: true,
                create: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(fs.write_at(handle, 0, file).unwrap(), file.len());
    fs.close(handle).unwrap();
    fs.sync().unwrap();
    let mut server = Server::new(fs, 1, mounts);
    let bind = Frame::request(op::BIND)
        .u8(1)
        .u8(0)
        .mounts(&[
            Mount::new(b"/home/operator", true),
            Mount::new(b"/tmp/session-1", true),
        ])
        .finish();
    let reply = server.dispatch(
        0,
        &bind[proto::HEADER..bind.len() - proto::TRAILER],
        &|_| {
            Some(PipeState {
                request_available: 0,
                request_writers: 1,
                reply_available: 0,
                reply_readers: 1,
            })
        },
        1,
    );
    assert_eq!(proto::Reader(&reply[proto::HEADER..]).i64(), Some(0));
    server
}
struct Io {
    server: Option<Server<Disk>>,
    service_channel: usize,
    reply: VecDeque<u8>,
    operations: Vec<u8>,
    ticks: u64,
    quiet_reads: usize,
    withhold: bool,
    complete_reply_delay: u64,
    pause_next_read_reply: bool,
    paused: bool,
    late: VecDeque<u8>,
}
static IO: Mutex<Io> = Mutex::new(Io {
    server: None,
    service_channel: 1,
    reply: VecDeque::new(),
    operations: Vec::new(),
    ticks: 0,
    quiet_reads: 0,
    withhold: false,
    complete_reply_delay: 0,
    pause_next_read_reply: false, paused: false, late: VecDeque::new(),
});
fn accept(bytes: &[u8]) {
    assert!(proto::verify(bytes));
    let seq = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let opcode = bytes[proto::HEADER];
    let mut io = IO.lock().unwrap();
    io.operations.push(opcode);
    let channel = io.service_channel;
    let response = serve_on(io.server.as_mut().unwrap(), channel, bytes, seq);
    if io.withhold { return; }
    if opcode == op::READ_AT && io.pause_next_read_reply {
        io.pause_next_read_reply = false;
        io.reply.extend(&response[..256]);
        io.late.extend(&response[256..]);
    } else { io.reply.extend(response); }
}
fn take(bytes: &mut [u8]) -> usize {
    let mut io = IO.lock().unwrap();
    let count = bytes.len().min(io.reply.len());
    for out in &mut bytes[..count] {
        *out = io.reply.pop_front().unwrap();
    }
    count
}
unsafe fn syscall3(number: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    match number {
        4 => 7,
        13 => {
            assert_eq!((a0, a1), (41, 2));
            42
        }
        1 => {
            assert_eq!(a0, REQUEST);
            let bytes = unsafe { std::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
            accept(bytes);
            bytes.len() as i64
        }
        15 => {
            assert_eq!(a0, REPLY);
            let bytes = unsafe { std::slice::from_raw_parts_mut(a1 as *mut u8, a2 as usize) };
            let mut count = take(bytes);
            if count == 0 {
                let mut io = IO.lock().unwrap();
                if !io.late.is_empty() {
                    io.ticks += 10;
                    let late = std::mem::take(&mut io.late);
                    io.reply.extend(late);
                    drop(io);
                    count = take(bytes);
                }
            }
            assert!(
                count > 0,
                "ordinary SYS_READ would block: complete parent reply is retained behind the old partial head"
            );
            count as i64
        }
        21 => {
            let record = unsafe { std::slice::from_raw_parts(a1 as *const u64, 3) };
            let length = usize::try_from(record[1]).unwrap();
            assert!(length > 0 && length <= 1024);
            let result = match a2 {
                0 => read_within(a0, unsafe { std::slice::from_raw_parts_mut(record[0] as *mut u8, length) }, record[2]),
                1 => write_within(a0, unsafe { std::slice::from_raw_parts(record[0] as *const u8, length) }, record[2]),
                _ => panic!("unexpected timed-transfer direction {a2}"),
            };
            result.map(|count| count as i64).unwrap_or_else(|error| error)
        }
        other => panic!("unexpected kernel boundary {other}"),
    }
}
fn ticks() -> u64 {
    IO.lock().unwrap().ticks
}
fn write_within(handle: u64, bytes: &[u8], budget: u64) -> Result<usize, i64> {
    assert_eq!(handle, REQUEST);
    assert!(budget > 0);
    accept(bytes);
    Ok(bytes.len())
}
fn read_within(handle: u64, bytes: &mut [u8], budget: u64) -> Result<usize, i64> {
    assert_eq!(handle, REPLY);
    assert!(budget > 0);
    let count = take(bytes);
    if count > 0 {
        let mut io = IO.lock().unwrap();
        io.ticks += io.complete_reply_delay;
        io.complete_reply_delay = 0;
        return Ok(count);
    }
    let mut io = IO.lock().unwrap();
    if !io.late.is_empty() && io.paused {
        let late = std::mem::take(&mut io.late);
        io.reply.extend(late);
        drop(io);
        return Ok(take(bytes));
    }
    if !io.late.is_empty() { io.paused = true; }
    io.ticks += budget;
    io.quiet_reads += 1;
    Err(-110)
}
unsafe fn __absd_std_stderr_write(_: *const u8, _: usize) -> i64 {
    panic!("unexpected mandatory startup refusal")
}
fn __absd_std_exit(_: i32) -> ! {
    panic!("unexpected process exit")
}

