//! The memory-object experiment's three-process test (docs/MEMORY-OBJECTS.md,
//! `make memory-object-test`). One image, two roles, told apart by the
//! start vector: init starts the manager as the external workload (input
//! pipe, console); the manager starts two peers of the same catalog
//! program, each with a read-only handle to the object, a command pipe and
//! a reply pipe.
//!
//! With the input `creator-exit` the manager runs the second scenario
//! instead: a child creates the object, starts one peer and exits while the
//! peer still has it mapped.
//!
//! The manager's output is compared byte for byte by the host, so it prints
//! no PID, address or count that could differ between boots.
#![no_std]
#![no_main]

use absd_abi::memory::{
    MEM_MAP_FIXED, MEM_MAPPING_MAPPED, MEM_MAPPING_REVOKED, MEM_PROT_READ, MEM_PROT_WRITE,
    MEM_REVOKE_HOLDER, MEM_SCOPE_CREATOR, MEM_STATE_LIVE, MapRequest, RevokeRequest,
};
use absd_abi::program::EXTERNAL_WORKLOAD;
use absd_abi::syscall::{Outcome, RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy};
use absd_user::child_guard::wait_probe;
use absd_user::{Child, MultiStart, Pipe, close, duplicate, getpid, spawn_many_copy, wait};
use core::fmt::Write as _;

absd_user::multi_entry!(main);

/// Raw wrappers for the private memory-object calls (kernel feature
/// `memory-object-experiment`, docs/MEMORY-OBJECTS.md). Every wrapper
/// returns the kernel's signed result unchanged: the experiment's test
/// program checks exact refusal codes.
/// Kept in this file, not in the user library: init is built from the
/// library and its measured-source binding covers every library file.
mod mem {
    use absd_abi::memory::{
        MAPPING_INFO_BYTES, MapRequest, MappingInfo, OBJECT_INFO_BYTES, ObjectInfo, RevokeRequest,
        SYS_MEM_CREATE, SYS_MEM_INFO, SYS_MEM_MAP, SYS_MEM_MAPPINGS, SYS_MEM_PROTECT,
        SYS_MEM_REVOKE, SYS_MEM_UNMAP,
    };
    use absd_user::syscall3;

    /// A handle (positive) with every right, or a refusal.
    pub fn create(pages: u64, scope: u64) -> i64 {
        unsafe { syscall3(SYS_MEM_CREATE, pages, scope, 0) }
    }

    /// The mapping's address (positive), or a refusal.
    pub fn map(handle: u64, request: MapRequest) -> i64 {
        let bytes = request.to_bytes();
        unsafe { syscall3(SYS_MEM_MAP, handle, bytes.as_ptr() as u64, 0) }
    }

    /// `map` with the request record at a caller-chosen address, for tests of
    /// the kernel's refusal of records inside shared memory.
    pub fn map_raw(handle: u64, request: u64) -> i64 {
        unsafe { syscall3(SYS_MEM_MAP, handle, request, 0) }
    }

    pub fn unmap(address: u64, pages: u64) -> i64 {
        unsafe { syscall3(SYS_MEM_UNMAP, address, pages, 0) }
    }

    pub fn protect(address: u64, pages: u64, protection: u64) -> i64 {
        unsafe { syscall3(SYS_MEM_PROTECT, address, pages, protection) }
    }

    pub fn info(handle: u64) -> Result<ObjectInfo, i64> {
        let mut bytes = [0u8; OBJECT_INFO_BYTES];
        match unsafe { syscall3(SYS_MEM_INFO, handle, bytes.as_mut_ptr() as u64, 0) } {
            0 => Ok(ObjectInfo::from_bytes(bytes)),
            refusal => Err(refusal),
        }
    }

    /// `info` with the result buffer at a caller-chosen address.
    pub fn info_raw(handle: u64, out: u64) -> i64 {
        unsafe { syscall3(SYS_MEM_INFO, handle, out, 0) }
    }

    /// Objects, mapping records and shared frames in the whole system.
    pub fn global() -> Result<[u64; 3], i64> {
        let mut bytes = [0u8; OBJECT_INFO_BYTES];
        match unsafe { syscall3(SYS_MEM_INFO, 0, bytes.as_mut_ptr() as u64, 0) } {
            0 => Ok(ObjectInfo::global_counts(bytes)),
            refusal => Err(refusal),
        }
    }

    pub fn mapping(handle: u64, nth: u64) -> Result<MappingInfo, i64> {
        let mut bytes = [0u8; MAPPING_INFO_BYTES];
        match unsafe { syscall3(SYS_MEM_MAPPINGS, handle, nth, bytes.as_mut_ptr() as u64) } {
            0 => Ok(MappingInfo::from_bytes(bytes)),
            refusal => Err(refusal),
        }
    }

    pub fn revoke(handle: u64, request: RevokeRequest) -> i64 {
        let bytes = request.to_bytes();
        unsafe { syscall3(SYS_MEM_REVOKE, handle, bytes.as_ptr() as u64, 0) }
    }
}

#[allow(dead_code)]
#[cfg(any(
    feature = "runtime-memory-smp",
    feature = "executable-memory-experiment"
))]
#[path = "../runtime_memory_protocol.rs"]
mod runtime_memory_protocol;

#[cfg(feature = "runtime-memory-smp")]
#[path = "mem_object_test/runtime_smp.rs"]
mod runtime_smp;

#[cfg(feature = "executable-memory-experiment")]
mod exec {
    use absd_abi::executable::{
        MEM_SEAL_FOR_EXEC, MEM_SEAL_WRITE, ProtectRequest, SYS_EXEC_PROTECT, SYS_MEM_SEAL,
    };
    use absd_user::syscall3;

    pub fn protect(subject: u64, address: u64, pages: u64, protection: u64) -> i64 {
        let request = ProtectRequest {
            subject,
            address,
            pages,
            protection,
        }
        .to_bytes();
        unsafe { syscall3(SYS_EXEC_PROTECT, 0, request.as_ptr() as u64, 0) }
    }

    pub fn seal(memory: u64) -> i64 {
        unsafe { syscall3(SYS_MEM_SEAL, memory, MEM_SEAL_WRITE | MEM_SEAL_FOR_EXEC, 0) }
    }
}

const PAGE: u64 = 4096;
const PAGES: u64 = 4;
const R: u64 = MEM_PROT_READ;
const RW: u64 = MEM_PROT_READ | MEM_PROT_WRITE;
/// Ticks to wait for a peer before calling the test failed.
const PATIENCE: u64 = 2000;

const RIGHTS: i64 = -1;
const NOT_FOUND: i64 = -2;
const FAULT: i64 = -14;
const OCCUPIED: i64 = -17;
const INVALID: i64 = -22;
const STALE: i64 = -116;

fn request(first_page: u64, pages: u64, protection: u64, flags: u64, address: u64) -> MapRequest {
    MapRequest {
        first_page,
        pages,
        address,
        protection,
        flags,
    }
}

fn read_word(address: u64) -> u64 {
    unsafe { (address as *const u64).read_volatile() }
}

fn write_word(address: u64, value: u64) {
    unsafe { (address as *mut u64).write_volatile(value) }
}

fn read_exact(pipe: Pipe, bytes: &mut [u8]) -> bool {
    let mut done = 0;
    while done < bytes.len() {
        match pipe.read_timeout(&mut bytes[done..], PATIENCE) {
            Ok(0) | Err(_) => return false,
            Ok(count) => done += count,
        }
    }
    true
}

// ---------------------------------------------------------------- peer

/// Commands are one byte; every reply is one little-endian signed word.
fn peer(handle: u64, commands: Pipe, replies: Pipe) -> i32 {
    let mut base = 0u64;
    loop {
        let mut command = [0u8; 1];
        if !read_exact(commands, &mut command) {
            return 70;
        }
        let reply: i64 = match command[0] {
            b'p' => getpid() as i64,
            // Map the whole object read-only.
            b'm' => {
                let mapped = mem::map(handle, request(0, PAGES, R, 0, 0));
                if mapped > 0 {
                    base = mapped as u64;
                    0
                } else {
                    mapped
                }
            }
            // The pattern word of the last page.
            b'r' => read_word(base + (PAGES - 1) * PAGE) as i64,
            // Self-upgrade attempts: both must be refused for want of rights.
            b'u' => mem::protect(base, PAGES, RW),
            b'w' => mem::map(handle, request(0, 1, RW, 0, 0)),
            // After revocation: the handle is stale for every use.
            b'i' => mem::info(handle).err().unwrap_or(0),
            b'M' => mem::map(handle, request(0, 1, R, 0, 0)),
            b'P' => mem::protect(base, PAGES, R),
            // The kernel refuses buffers inside the shared mapping.
            b'k' => {
                let first = absd_user::frame_stats_raw(base);
                // A pipe write whose source is shared memory: had the kernel
                // copied it, eight stray bytes would also break the replies.
                let second = unsafe {
                    absd_user::syscall3(absd_abi::syscall::SYS_WRITE, replies.raw(), base + PAGE, 8)
                };
                let third = mem::info_raw(handle, base);
                let fourth = mem::map_raw(handle, base);
                if (first, second, third, fourth) == (FAULT, FAULT, FAULT, FAULT) {
                    FAULT
                } else {
                    1
                }
            }
            // Give the range up and leave cleanly.
            b'x' => {
                let unmapped = mem::unmap(base, PAGES);
                let _ = replies.write_all(&unmapped.to_le_bytes());
                return if unmapped == 0 { 0 } else { 71 };
            }
            // Touch the old mapping: after revocation this is a page fault.
            b't' => {
                let _ = replies.write_all(&0i64.to_le_bytes());
                let value = read_word(base);
                // Not reached when the mapping was revoked.
                return 72 + (value & 1) as i32;
            }
            _ => return 73,
        };
        if replies.write_all(&reply.to_le_bytes()).is_err() {
            return 74;
        }
    }
}

// ------------------------------------------------------------- manager

struct Peer {
    child: Child,
    commands: Pipe,
    replies: Pipe,
}

impl Peer {
    fn ask(&self, command: u8) -> Result<i64, &'static str> {
        self.commands
            .write_all(&[command])
            .map_err(|_| "command write")?;
        let mut reply = [0u8; 8];
        if !read_exact(self.replies, &mut reply) {
            return Err("peer reply");
        }
        Ok(i64::from_le_bytes(reply))
    }
}

fn start_peer(handle: u64) -> Result<Peer, &'static str> {
    let commands = Pipe::create().map_err(|_| "command pipe")?;
    let replies = Pipe::create().map_err(|_| "reply pipe")?;
    // The child gets read-only authority over the object: no write, no
    // manage, no grant.
    let child = spawn_many_copy(
        EXTERNAL_WORKLOAD,
        &[
            SpawnHandleCopy::new(handle, RIGHT_READ),
            SpawnHandleCopy::new(commands.raw(), RIGHT_READ),
            SpawnHandleCopy::new(replies.raw(), RIGHT_WRITE),
        ],
    )
    .map_err(|_| "spawn peer")?;
    // Keep only the manager's ends.
    let command_writer = duplicate(commands.raw(), RIGHT_WRITE).map_err(|_| "command end")?;
    let reply_reader = duplicate(replies.raw(), RIGHT_READ).map_err(|_| "reply end")?;
    close(commands.raw()).map_err(|_| "command close")?;
    close(replies.raw()).map_err(|_| "reply close")?;
    Ok(Peer {
        child,
        commands: Pipe::from_raw(command_writer),
        replies: Pipe::from_raw(reply_reader),
    })
}

fn expect(what: &'static str, got: i64, wanted: i64) -> Result<(), &'static str> {
    if got == wanted { Ok(()) } else { Err(what) }
}

fn pattern(round: u64, page: u64) -> u64 {
    0x4d45_4d4f_0000_0000 | (round << 8) | page
}

fn fill(base: u64, round: u64) {
    for page in 0..PAGES {
        write_word(base + page * PAGE, pattern(round, page));
    }
}

fn both_read(a: &Peer, b: &Peer, round: u64) -> Result<(), &'static str> {
    let wanted = pattern(round, PAGES - 1) as i64;
    expect("peer A pattern", a.ask(b'r')?, wanted)?;
    expect("peer B pattern", b.ask(b'r')?, wanted)
}

fn manager(mut out: absd_user::Console) -> Result<(), &'static str> {
    let me = getpid();
    // 1. Create, map read-write, write the first pattern.
    let handle = mem::create(PAGES, MEM_SCOPE_CREATOR);
    if handle <= 0 {
        return Err("create");
    }
    let handle = handle as u64;
    let base = mem::map(handle, request(0, PAGES, RW, 0, 0));
    if base <= 0 {
        return Err("map");
    }
    let base = base as u64;
    fill(base, 1);
    let info = mem::info(handle).map_err(|_| "info")?;
    if (info.pages, info.scope, info.state) != (PAGES, MEM_SCOPE_CREATOR, MEM_STATE_LIVE)
        || (info.handles, info.mappings) != (1, 1)
        || info.custodian_pid != me
    {
        return Err("initial info");
    }
    let [objects, records, frames] = mem::global().map_err(|_| "global")?;
    if (objects, records) != (1, 1) || frames < PAGES {
        return Err("initial global counts");
    }
    let _ = writeln!(
        out,
        "MEMOBJ 1 created mapped handles=1 mappings=1 scope=creator"
    );

    // 2. Two peers map read-only and see the same bytes.
    let a = start_peer(handle)?;
    let b = start_peer(handle)?;
    let a_pid = a.ask(b'p')? as u64;
    let b_pid = b.ask(b'p')? as u64;
    expect("peer A map", a.ask(b'm')?, 0)?;
    expect("peer B map", b.ask(b'm')?, 0)?;
    both_read(&a, &b, 1)?;
    let info = mem::info(handle).map_err(|_| "info")?;
    if (info.handles, info.mappings) != (3, 3) {
        return Err("three holders");
    }
    let _ = writeln!(out, "MEMOBJ 2 peers mapped read-only handles=3 mappings=3");

    // 3. A read-only holder cannot upgrade itself.
    expect("self-upgrade by protect", a.ask(b'u')?, RIGHTS)?;
    expect("self-upgrade by map", a.ask(b'w')?, RIGHTS)?;
    let _ = writeln!(out, "MEMOBJ 3 self-upgrade refused protect=-1 map=-1");

    // 4. Writes by the manager are seen by both.
    fill(base, 2);
    both_read(&a, &b, 2)?;
    let _ = writeln!(out, "MEMOBJ 4 second pattern seen by both");

    // The kernel refuses buffers inside shared memory, for a peer and for
    // the manager, and hostile fixed placements.
    expect("peer buffers in shared memory", b.ask(b'k')?, FAULT)?;
    expect(
        "manager info into shared memory",
        mem::info_raw(handle, base),
        FAULT,
    )?;
    let private = absd_user::map(1).map_err(|_| "private page")? as u64;
    for (address, wanted) in [
        (0xffff_8000_0000_0000u64, INVALID),
        (0x0010_0000, INVALID),
        (absd_abi::layout::USER_IMAGE_MIN, INVALID),
        (absd_abi::layout::USER_STACK_BASE - PAGE, INVALID),
        (private + 1, INVALID),
        (private, OCCUPIED),
        (base, OCCUPIED),
    ] {
        for protection in [0, R, RW] {
            expect(
                "hostile fixed placement",
                mem::map(handle, request(0, 1, protection, MEM_MAP_FIXED, address)),
                wanted,
            )?;
        }
    }
    // The private page is still private and intact, and not unmappable as
    // a shared record; the shared range is not unmappable as private.
    write_word(private, 7);
    expect("shared unmap of private", mem::unmap(private, 1), INVALID)?;
    if absd_user::unmap(base as *mut u8, PAGES).is_ok() || read_word(private) != 7 {
        return Err("private and shared ranges confused");
    }
    absd_user::unmap(private as *mut u8, 1).map_err(|_| "private unmap")?;
    // No executable request exists.
    expect(
        "executable request",
        mem::map(handle, request(0, 1, 4 | R, 0, 0)),
        INVALID,
    )?;
    // Protection none keeps the bytes.
    expect("protect none", mem::protect(base, PAGES, 0), 0)?;
    expect("protect back", mem::protect(base, PAGES, RW), 0)?;
    if read_word(base) != pattern(2, 0) {
        return Err("contents lost across protection none");
    }
    let _ = writeln!(
        out,
        "MEMOBJ 4h hostile requests refused fault=-14 invalid=-22 occupied=-17"
    );

    // 5. Revoke A alone.
    let before = mem::global().map_err(|_| "global")?;
    let mut a_incarnation = None;
    for nth in 0..3 {
        let record = mem::mapping(handle, nth).map_err(|_| "mappings")?;
        if record.mapper_pid == a_pid {
            a_incarnation = Some(record.mapper_incarnation);
        }
    }
    expect(
        "past the last record",
        mem::mapping(handle, 3).err().unwrap_or(0),
        NOT_FOUND,
    )?;
    let a_incarnation = a_incarnation.ok_or("peer A record")?;
    let revoke = |pid, incarnation| {
        mem::revoke(
            handle,
            RevokeRequest {
                scope: MEM_REVOKE_HOLDER,
                pid,
                incarnation,
            },
        )
    };
    expect(
        "revoke self",
        revoke(me, info.custodian_incarnation),
        INVALID,
    )?;
    expect("revoke A", revoke(a_pid, a_incarnation), 0)?;
    let mut seen = (false, false);
    for nth in 0..3 {
        let record = mem::mapping(handle, nth).map_err(|_| "mappings")?;
        if record.mapper_pid == a_pid {
            seen.0 = record.state == MEM_MAPPING_REVOKED;
        } else if record.mapper_pid == b_pid {
            seen.1 = record.state == MEM_MAPPING_MAPPED;
        }
    }
    if seen != (true, true) || mem::global().map_err(|_| "global")? != before {
        return Err("records after revocation");
    }
    let _ = writeln!(
        out,
        "MEMOBJ 5 revoked A records: A=revoked B=mapped frames unchanged"
    );

    // 6. B is undisturbed.
    fill(base, 3);
    expect(
        "peer B third pattern",
        b.ask(b'r')?,
        pattern(3, PAGES - 1) as i64,
    )?;
    let _ = writeln!(out, "MEMOBJ 6 third pattern seen by B");

    // 7. A's handle is stale, its record is dead, and its next touch faults.
    expect("stale info", a.ask(b'i')?, STALE)?;
    expect("stale map", a.ask(b'M')?, STALE)?;
    expect("protect of a revoked record", a.ask(b'P')?, INVALID)?;
    expect("touch acknowledged", a.ask(b't')?, 0)?;
    match wait(Some(a.child)).map_err(|_| "wait A")? {
        Outcome::Faulted { vector: 14, .. } => {}
        _ => return Err("peer A did not page-fault"),
    }
    let _ = writeln!(out, "MEMOBJ 7 A stale info=-116 map=-116 touch=page-fault");

    // 8. B and the manager leave in order; the object ends with nothing left.
    expect("peer B unmap", b.ask(b'x')?, 0)?;
    match wait(Some(b.child)).map_err(|_| "wait B")? {
        Outcome::Exited(0) => {}
        _ => return Err("peer B outcome"),
    }
    for pipe in [a.commands, a.replies, b.commands, b.replies] {
        close(pipe.raw()).map_err(|_| "pipe close")?;
    }
    expect("manager unmap", mem::unmap(base, PAGES), 0)?;
    close(handle).map_err(|_| "handle close")?;
    if mem::global().map_err(|_| "global")? != [0, 0, 0] {
        return Err("objects left");
    }
    let _ = writeln!(out, "MEMOBJ 8 ended objects=0 mappings=0 frames=0");
    let _ = writeln!(out, "MEMOBJ OK");
    Ok(())
}

// ------------------------------------------------- second scenario

/// The creator of the second scenario: makes the object, starts one peer on
/// the manager's pipes, and exits on the manager's word with the object
/// mapped and its handle open.
fn creator(commands: u64, replies: u64, go: Pipe) -> i32 {
    let handle = mem::create(PAGES, MEM_SCOPE_CREATOR);
    if handle <= 0 {
        return 80;
    }
    let base = mem::map(handle as u64, request(0, PAGES, RW, 0, 0));
    if base <= 0 {
        return 81;
    }
    fill(base as u64, 1);
    if spawn_many_copy(
        EXTERNAL_WORKLOAD,
        &[
            SpawnHandleCopy::new(handle as u64, RIGHT_READ),
            SpawnHandleCopy::new(commands, RIGHT_READ),
            SpawnHandleCopy::new(replies, RIGHT_WRITE),
        ],
    )
    .is_err()
    {
        return 82;
    }
    let mut word = [0u8; 1];
    if !read_exact(go, &mut word) {
        return 83;
    }
    0
}

fn creator_exit(mut out: absd_user::Console) -> Result<(), &'static str> {
    let commands = Pipe::create().map_err(|_| "command pipe")?;
    let replies = Pipe::create().map_err(|_| "reply pipe")?;
    let go = Pipe::create().map_err(|_| "go pipe")?;
    let child = spawn_many_copy(
        EXTERNAL_WORKLOAD,
        &[
            SpawnHandleCopy::new(commands.raw(), RIGHT_READ),
            SpawnHandleCopy::new(replies.raw(), RIGHT_WRITE),
            SpawnHandleCopy::new(go.raw(), RIGHT_READ),
            SpawnHandleCopy::new(go.raw(), RIGHT_READ),
        ],
    )
    .map_err(|_| "spawn creator")?;
    let command_writer = duplicate(commands.raw(), RIGHT_WRITE).map_err(|_| "command end")?;
    let reply_reader = duplicate(replies.raw(), RIGHT_READ).map_err(|_| "reply end")?;
    let go_writer = duplicate(go.raw(), RIGHT_WRITE).map_err(|_| "go end")?;
    for pipe in [commands, replies, go] {
        close(pipe.raw()).map_err(|_| "pipe close")?;
    }
    // The creator's child answers on the same pipes; the manager holds no
    // handle to it, only the pipes.
    let peer = Peer {
        child,
        commands: Pipe::from_raw(command_writer),
        replies: Pipe::from_raw(reply_reader),
    };
    expect("peer map", peer.ask(b'm')?, 0)?;
    expect(
        "peer pattern",
        peer.ask(b'r')?,
        pattern(1, PAGES - 1) as i64,
    )?;
    let [objects, records, frames] = mem::global().map_err(|_| "global")?;
    if (objects, records) != (1, 2) || frames < PAGES {
        return Err("counts while the creator lives");
    }
    let _ = writeln!(
        out,
        "MEMOBJ X1 creator and peer mapped objects=1 mappings=2"
    );

    // The creator exits with the object mapped by its child.
    Pipe::from_raw(go_writer)
        .write_all(b"g")
        .map_err(|_| "go")?;
    match wait_probe(peer.child, 5_000).map_err(|_| "creator wait or cleanup")? {
        Outcome::Exited(0) => {}
        _ => return Err("creator outcome"),
    }
    if mem::global().map_err(|_| "global")?[2] != 0 {
        return Err("frames outlived the creator");
    }
    let _ = writeln!(out, "MEMOBJ X2 creator exited frames=0");

    // The peer is alive; its handle is stale and its next touch faults.
    expect("stale info", peer.ask(b'i')?, STALE)?;
    expect("stale map", peer.ask(b'M')?, STALE)?;
    expect("touch acknowledged", peer.ask(b't')?, 0)?;
    // The peer was the last writer of the replies: end of stream means it
    // is gone. An exit status would have been preceded by nothing either,
    // so the kernel's fault record in the serial log is what the host
    // judges for the manner of its end.
    let mut rest = [0u8; 8];
    match peer.replies.read_timeout(&mut rest, PATIENCE) {
        Ok(0) => {}
        _ => return Err("peer survived its touch"),
    }
    let mut left = [1u64; 3];
    for _ in 0..50 {
        left = mem::global().map_err(|_| "global")?;
        if left == [0, 0, 0] {
            break;
        }
        absd_user::sleep(2);
    }
    if left != [0, 0, 0] {
        return Err("objects left");
    }
    let _ = writeln!(
        out,
        "MEMOBJ X3 peer stale info=-116 map=-116 touched and ended"
    );
    let _ = writeln!(out, "MEMOBJ X4 ended objects=0 mappings=0 frames=0");
    let _ = writeln!(out, "MEMOBJ OK");
    Ok(())
}

#[cfg(feature = "executable-memory-experiment")]
fn exec_fault_probe(commands: Pipe) -> i32 {
    use absd_abi::executable::{PROTECT_NONE, PROTECT_READ_ONLY};

    let mut command = [0u8; 1];
    if !read_exact(commands, &mut command) {
        return 75;
    }
    let Ok(private) = absd_user::map(1) else {
        return 76;
    };
    let private = private as u64;
    if private != absd_abi::layout::USER_HEAP_BASE {
        return 77;
    }
    write_word(private, 42);
    if read_word(private) != 42 {
        return 78;
    }
    let selector = match command[0] {
        b'n' => PROTECT_NONE,
        b'r' => PROTECT_READ_ONLY,
        _ => return 79,
    };
    if unsafe { absd_user::syscall3(absd_abi::syscall::SYS_PROTECT, private, 1, selector) } != 0 {
        return 80;
    }
    if command[0] == b'n' {
        let _ = read_word(private);
    } else {
        write_word(private, 43);
    }
    81
}

#[cfg(feature = "executable-memory-experiment")]
fn expect_exec_fault(command: u8, expected_error: u64) -> Result<(), &'static str> {
    let commands = Pipe::create().map_err(|_| "fault probe pipe")?;
    let child = spawn_many_copy(
        EXTERNAL_WORKLOAD,
        &[
            SpawnHandleCopy::new(commands.raw(), RIGHT_READ),
            SpawnHandleCopy::execute_memory(),
        ],
    )
    .map_err(|_| "fault probe spawn")?;
    commands
        .write_all(&[command])
        .map_err(|_| "fault probe command")?;
    let outcome = wait_probe(child, 5_000).map_err(|_| "fault probe wait or cleanup")?;
    close(commands.raw()).map_err(|_| "fault probe close")?;
    match outcome {
        Outcome::Faulted {
            vector: 14,
            address,
            error,
        } if address == absd_abi::layout::USER_HEAP_BASE && error == expected_error => Ok(()),
        _ => Err("fault probe outcome"),
    }
}

#[cfg(feature = "executable-memory-experiment")]
fn exec_memory(mut out: absd_user::Console) -> Result<(), &'static str> {
    use absd_abi::executable::{EXEC_PROT_EXEC, EXEC_PROT_READ};

    const RX: u64 = EXEC_PROT_READ | EXEC_PROT_EXEC;
    const CODE: [u8; 6] = [0xb8, 0x2a, 0, 0, 0, 0xc3];
    // A zero handle gives a side-effect-free availability check.
    let probe = unsafe {
        absd_user::syscall3(
            absd_abi::executable::SYS_MEM_SEAL,
            0,
            absd_abi::executable::MEM_SEAL_WRITE,
            0,
        )
    };
    if probe == absd_abi::syscall::ERROR_NOT_IMPLEMENTED {
        let _ = writeln!(out, "EXECMEM REFUSED seal=-38");
        return Ok(());
    }
    expect("seal probe", probe, absd_abi::syscall::ERROR_BAD_HANDLE)?;
    let private = absd_user::map(1).map_err(|_| "private map")? as u64;
    unsafe { core::ptr::copy_nonoverlapping(CODE.as_ptr(), private as *mut u8, CODE.len()) };
    absd_user::protect(private as *mut u8, 1, true).map_err(|_| "private RW to RX")?;
    let entry = || unsafe {
        let function: extern "C" fn() -> u32 = core::mem::transmute(private as usize);
        function()
    };
    if entry() != 42 {
        return Err("private result");
    }
    absd_user::protect(private as *mut u8, 1, false).map_err(|_| "private RX to RW")?;
    absd_user::protect(private as *mut u8, 1, true).map_err(|_| "private RW to RX again")?;
    if entry() != 42 || unsafe { (private as *const u8).read_volatile() } != CODE[0] {
        return Err("private contents");
    }
    let protect_narrow = |selector| unsafe {
        absd_user::syscall3(absd_abi::syscall::SYS_PROTECT, private, 1, selector)
    };
    use absd_abi::executable::{PROTECT_NONE, PROTECT_READ_ONLY};
    expect("private RX to RO", protect_narrow(PROTECT_READ_ONLY), 0)?;
    if unsafe { (private as *const u8).read_volatile() } != CODE[0] {
        return Err("private RO contents");
    }
    expect("private RO to NONE", protect_narrow(PROTECT_NONE), 0)?;
    expect_exec_fault(b'n', 4)?;
    expect("private NONE to RO", protect_narrow(PROTECT_READ_ONLY), 0)?;
    if unsafe { (private as *const u8).read_volatile() } != CODE[0] {
        return Err("private NONE to RO contents");
    }
    expect_exec_fault(b'r', 7)?;
    absd_user::protect(private as *mut u8, 1, false).map_err(|_| "private RO to RW")?;
    if read_word(private) & 0xff != u64::from(CODE[0]) {
        return Err("private restored read");
    }
    write_word(private + 16, 42);
    if read_word(private + 16) != 42 {
        return Err("private restored write");
    }
    absd_user::protect(private as *mut u8, 1, true).map_err(|_| "private restored RW to RX")?;
    if entry() != 42 {
        return Err("private restored result");
    }
    expect("private RX to NONE", protect_narrow(PROTECT_NONE), 0)?;
    absd_user::unmap(private as *mut u8, 1).map_err(|_| "private NONE unmap")?;
    let _ = writeln!(out, "EXECMEM private result=42");
    let _ = writeln!(out, "EXECMEM private NONE read fault=14 error=0x4");
    let _ = writeln!(out, "EXECMEM private RO write fault=14 error=0x7");
    let _ = writeln!(out, "EXECMEM private restored read-write OK");
    let _ = writeln!(out, "EXECMEM private RO NONE restore unmap OK");

    let memory = mem::create(1, MEM_SCOPE_CREATOR);
    if memory <= 0 {
        return Err("shared create");
    }
    let memory = memory as u64;
    let shared = mem::map(memory, request(0, 1, RW, 0, 0));
    if shared <= 0 {
        return Err("shared map");
    }
    let shared = shared as u64;
    unsafe { core::ptr::copy_nonoverlapping(CODE.as_ptr(), shared as *mut u8, CODE.len()) };
    expect("shared seal", exec::seal(memory), 0)?;
    expect("shared RX", exec::protect(memory, shared, 1, RX), 0)?;
    let shared_entry = || unsafe {
        let function: extern "C" fn() -> u32 = core::mem::transmute(shared as usize);
        function()
    };
    if shared_entry() != 42 {
        return Err("shared result");
    }
    expect(
        "shared RW refused",
        exec::protect(memory, shared, 1, RW),
        RIGHTS,
    )?;
    expect("shared unmap", mem::unmap(shared, 1), 0)?;
    close(memory).map_err(|_| "shared close")?;
    let _ = writeln!(out, "EXECMEM shared result=42");
    let _ = writeln!(out, "EXECMEM OK");
    Ok(())
}

fn external(input_raw: u64, mut out: absd_user::Console) -> i32 {
    let mut word = [0u8; 16];
    let input = Pipe::from_raw(input_raw);
    let mut length = 0;
    while length < word.len() {
        match input.read_once(&mut word[length..]) {
            Ok(0) | Err(_) => break,
            Ok(count) => length += count,
        }
    }
    #[cfg(feature = "runtime-memory-smp")]
    for (name, scenario) in [
        (b"runtime-smp-1".as_slice(), 1),
        (b"runtime-smp-2".as_slice(), 2),
        (b"runtime-smp-3".as_slice(), 3),
        (b"runtime-smp-4".as_slice(), 4),
        (b"runtime-smp-5".as_slice(), 5),
    ] {
        if word[..length].starts_with(name) {
            return match runtime_smp::run(scenario, out) {
                Ok(()) => 0,
                Err(what) => {
                    let _ = writeln!(out, "RUNTIME FAILED {what}");
                    1
                }
            };
        }
    }
    #[cfg(feature = "executable-memory-experiment")]
    let run = if word[..length].starts_with(b"exec-memory") {
        exec_memory(out)
    } else if word[..length].starts_with(b"creator-exit") {
        creator_exit(out)
    } else {
        manager(out)
    };
    #[cfg(not(feature = "executable-memory-experiment"))]
    let run = {
        if word[..length].starts_with(b"creator-exit") {
            creator_exit(out)
        } else {
            manager(out)
        }
    };
    match run {
        Ok(()) => 0,
        Err(what) => {
            let _ = writeln!(out, "MEMOBJ FAILED {what}");
            1
        }
    }
}

fn main(start: MultiStart<'_>) -> i32 {
    match start.handles {
        // Started by init for runtime SMP: input, console, role copy.
        #[cfg(feature = "runtime-memory-smp")]
        [input_raw, console, _role]
            if runtime_memory_protocol::runtime_manager_entry(
                start.handles,
                start.console.raw(),
            ) && *console == start.console.raw() =>
        {
            external(*input_raw, start.console)
        }
        // Started by the manager of the second scenario.
        [commands, replies, go, _] => creator(*commands, *replies, Pipe::from_raw(*go)),
        #[cfg(feature = "runtime-memory-smp")]
        [commands, replies, go, console, _marker]
            if runtime_memory_protocol::creator_entry(start.handles, start.console.raw())
                && *console == start.console.raw() =>
        {
            runtime_smp::creator(*commands, *replies, Pipe::from_raw(*go), &start.console)
        }
        #[cfg(feature = "runtime-memory-smp")]
        [handle, commands, replies, _marker, console]
            if runtime_memory_protocol::runtime_peer_entry(start.handles, start.console.raw())
                && *console == start.console.raw() =>
        {
            runtime_smp::peer(*handle, Pipe::from_raw(*commands), Pipe::from_raw(*replies))
        }
        // Started by the manager: object, commands, replies.
        [handle, commands, replies] => {
            peer(*handle, Pipe::from_raw(*commands), Pipe::from_raw(*replies))
        }
        #[cfg(feature = "executable-memory-experiment")]
        [commands] => exec_fault_probe(Pipe::from_raw(*commands)),
        // Ordinary launch from init: input, console.
        [input_raw, console] if *console == start.console.raw() => {
            external(*input_raw, start.console)
        }
        _ => 90,
    }
}
