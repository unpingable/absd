//! Foreign wire version 3 guest fixture (docs/FOREIGN-WIRE.md). A low-base
//! declared child with an arbitrary personality tag issues `SYSCALL` with
//! numbers the kernel interprets under versions 1 and 2 (60, 231) and others.
//! The supervisor checks every request field, that a reply under another tag,
//! convention or wire version is refused, that a reply changes exactly the
//! registers it names, that a restart re-issues the call, that its verdict
//! ends the child, and that a child whose supervisor is gone is ended by the
//! kernel instead of resumed. While the first call is parked it also
//! exercises the supervised copy: bytes in and out of the child, and the
//! refusals that copy nothing.
#![no_std]
#![no_main]

use absd_abi::declared_image::{
    Begin, Kind, Load, Permissions, Region, SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS,
    VERSION_LOW_BASE,
};
use absd_abi::foreign::{
    CONVENTION_A64_SVC0, CONVENTION_X64_SYSCALL_SYSV, ForeignReplyV2, ForeignReplyV3,
    ForeignRequestV2, ForeignRequestV3, ForeignSelector, REQUEST_KIND_TRAP,
};
use absd_abi::foreign::{
    SUPERVISED_COPY_FROM_CHILD, SUPERVISED_COPY_MAX_BYTES, SUPERVISED_COPY_TO_CHILD, SupervisedCopy,
};
use absd_user::{Error, MultiStart, Outcome, declared, foreign, frame_stats, wait_timeout};

absd_user::multi_entry!(main);

/// tests/fixtures/foreign-v3/child.S, assembled at 2 MiB.
static CHILD: [u8; 123] = [
    0xb8, 0x04, 0x00, 0x00, 0x00, 0xbf, 0x11, 0x00, 0x00, 0x00, 0xbe, 0x22, 0x00, 0x00, 0x00, 0xba,
    0x33, 0x00, 0x00, 0x00, 0x41, 0xba, 0x44, 0x00, 0x00, 0x00, 0x41, 0xb8, 0x55, 0x00, 0x00, 0x00,
    0x41, 0xb9, 0x66, 0x00, 0x00, 0x00, 0xf9, 0x0f, 0x05, 0x72, 0x4c, 0x48, 0x83, 0xf8, 0x05, 0x75,
    0x46, 0x48, 0x81, 0xfa, 0x34, 0x12, 0x00, 0x00, 0x75, 0x3d, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0xba,
    0x33, 0x00, 0x00, 0x00, 0xf8, 0x0f, 0x05, 0x73, 0x2e, 0x48, 0x83, 0xf8, 0x16, 0x75, 0x28, 0x48,
    0x83, 0xfa, 0x33, 0x75, 0x22, 0x31, 0xdb, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xff, 0xc3,
    0x48, 0x83, 0xf8, 0x07, 0x75, 0x11, 0x83, 0xfb, 0x01, 0x75, 0x0c, 0xb8, 0x01, 0x00, 0x00, 0x00,
    0xbf, 0x09, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x0f, 0x0b, 0xeb, 0xfe,
];

const TEXT: u64 = 0x20_0000;
const STACK: (u64, u64) = (0x3000_0000, 0x3000_2000);
const BUDGET: u64 = 64;
const TICKS: u64 = 60_000;
/// Opaque to the kernel; chosen to be neither the Linux nor the native value.
const TAG: u32 = 0x4253_4446;
const SUPERVISED: u64 = SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS;
/// The four `SYSCALL` instructions of the child.
const TRAPS: [u64; 4] = [TEXT + 0x27, TEXT + 0x45, TEXT + 0x5c, TEXT + 0x75];
/// The child's `spin` label: a loop with no trap in it.
const SPIN: u64 = TEXT + 0x79;

fn regions() -> [Region; 2] {
    [
        Region {
            start: TEXT,
            end: TEXT + 4096,
            initial_start: TEXT,
            permissions: Permissions::READ_EXECUTE,
            kind: Kind::Image,
            content_address: TEXT,
            content_bytes: CHILD.len() as u64,
        },
        Region {
            start: STACK.0,
            end: STACK.1,
            initial_start: STACK.0,
            permissions: Permissions::READ_WRITE,
            kind: Kind::Stack,
            content_address: 0,
            content_bytes: 0,
        },
    ]
}

fn begin(selector: u64) -> Begin {
    Begin {
        version: VERSION_LOW_BASE,
        region_count: 2,
        entry: TEXT,
        stack_pointer: STACK.1 - 128,
        initial_thread_pointer: 0,
        frame_budget: BUDGET,
        supervision: SUPERVISED,
        foreign_wire_version: selector,
    }
}

fn spawn() -> Result<absd_user::Child, &'static str> {
    let descriptors = regions();
    let selector = ForeignSelector::v3(CONVENTION_X64_SYSCALL_SYSV as u8, TAG);
    let token = declared::begin(&begin(selector), &descriptors).map_err(|_| "begin")?;
    declared::load(
        token,
        &Load {
            region_index: 0,
            content_offset: 0,
            source_address: CHILD.as_ptr() as u64,
            bytes: CHILD.len() as u64,
        },
    )
    .map_err(|_| "load")?;
    declared::commit(token).map_err(|_| "commit")
}

fn next(child: absd_user::Child) -> Result<ForeignRequestV3, &'static str> {
    loop {
        match foreign::read(child.raw()) {
            Ok(request) => return Ok(request),
            Err(Error::Again) => absd_user::yield_now(),
            Err(_) => return Err("read"),
        }
    }
}

/// One request, checked field by field against the trap that made it.
fn expect(
    child: absd_user::Child,
    id: u64,
    trap: u64,
    number: u64,
    args: [u64; 6],
) -> Result<ForeignRequestV3, &'static str> {
    let request = next(child)?;
    let pid = absd_user::info(Some(child)).map_err(|_| "info")?.pid;
    if request.convention != CONVENTION_X64_SYSCALL_SYSV
        || request.tag != u64::from(TAG)
        || request.pid != pid
        || request.incarnation == 0
        || request.request_id != id
        || request.kind != REQUEST_KIND_TRAP
        || request.thread != 0
        || request.trap_pc != trap
        || request.next_pc != trap + 2
        || request.number != number
        || request.args != args
    {
        return Err("request-fields");
    }
    Ok(request)
}

/// One raw supervised copy, so the fixture can send what the library's
/// wrappers never would.
fn raw_copy(child: absd_user::Child, address: u64, copy: SupervisedCopy) -> Result<(), Error> {
    let record = copy.to_bytes();
    let code = unsafe {
        absd_user::syscall3(
            absd_abi::syscall::SYS_SUPERVISED_MEMORY,
            child.raw(),
            address,
            record.as_ptr() as u64,
        )
    };
    if code < 0 {
        Err(Error::from_code(code))
    } else {
        Ok(())
    }
}

/// The supervised copy while the child is parked on `request`: whole
/// ranges across a page boundary in both directions, then refusals, each
/// of which must leave the child's memory as it was.
/// The copy stage's buffers, made once by `run`.
struct Scratch {
    pattern: [u8; 8192],
    stack: [u8; 8192],
    back: [u8; 5000],
}

fn copies(
    child: absd_user::Child,
    request: &ForeignRequestV3,
    scratch: &mut Scratch,
) -> Result<(), &'static str> {
    let Scratch {
        pattern,
        stack,
        back,
    } = scratch;
    let id = request.request_id;
    let mut text = [0_u8; CHILD.len()];
    foreign::copy_from_child(child.raw(), id, TEXT, &mut text).map_err(|_| "copy-text")?;
    if text != CHILD {
        return Err("copy-text-bytes");
    }
    for (index, byte) in pattern.iter_mut().enumerate() {
        *byte = (index * 7 + 3) as u8;
    }
    // Both stack pages in one call, then back across the boundary at an odd offset.
    foreign::copy_to_child(child.raw(), id, STACK.0, &pattern[..]).map_err(|_| "copy-out")?;
    foreign::copy_from_child(child.raw(), id, STACK.0 + 1001, &mut back[..])
        .map_err(|_| "copy-back")?;
    if back[..] != pattern[1001..6001] {
        return Err("copy-back-bytes");
    }
    let good = SupervisedCopy {
        operation: SUPERVISED_COPY_TO_CHILD,
        bytes: 32,
        request_id: id,
        buffer: back.as_ptr() as u64,
    };
    let refusals: [(u64, SupervisedCopy, Error); 4] = [
        (
            STACK.0,
            SupervisedCopy {
                bytes: SUPERVISED_COPY_MAX_BYTES + 1,
                ..good
            },
            Error::Invalid,
        ),
        (
            STACK.0,
            SupervisedCopy {
                request_id: id + 1,
                ..good
            },
            Error::Stale,
        ),
        // Read-execute text.
        (TEXT, good, Error::Fault),
        // A supervisor buffer that is not the supervisor's user memory.
        (
            STACK.0,
            SupervisedCopy {
                buffer: 0xffff_8000_0000_0000,
                ..good
            },
            Error::Fault,
        ),
    ];
    for (address, copy, expected) in refusals {
        if raw_copy(child, address, copy) != Err(expected) {
            return Err("copy-refusal");
        }
    }
    let expected: [u8; 32] = back[..32].try_into().unwrap();
    let from = SupervisedCopy {
        operation: SUPERVISED_COPY_FROM_CHILD,
        buffer: back.as_mut_ptr() as u64,
        ..good
    };
    // The last 16 stack bytes are a legal first page; the next page is absent.
    if raw_copy(child, STACK.1 - 16, good) != Err(Error::Fault) {
        return Err("copy-late-to-refusal");
    }
    if next(child)? != *request {
        return Err("copy-refusal-moved-request");
    }
    foreign::copy_from_child(child.raw(), id, STACK.1 - 16, &mut stack[..16])
        .map_err(|_| "copy-late-to-readback")?;
    if stack[..16] != pattern[8176..8192] {
        return Err("copy-late-to-sentinel");
    }
    if raw_copy(child, STACK.1 - 16, from) != Err(Error::Fault) {
        return Err("copy-late-from-refusal");
    }
    if next(child)? != *request {
        return Err("copy-refusal-moved-request");
    }
    if back[..32] != expected {
        return Err("copy-late-from-sentinel");
    }
    foreign::copy_from_child(child.raw(), id, TEXT, &mut text).map_err(|_| "copy-text-again")?;
    foreign::copy_from_child(child.raw(), id, STACK.0, &mut stack[..]).map_err(|_| "copy-stack")?;
    if text != CHILD || stack != pattern {
        return Err("refused-copy-wrote");
    }

    raw_copy(child, STACK.0 + 4080, good).map_err(|_| "copy-late-to-retry")?;
    foreign::copy_from_child(child.raw(), id, STACK.0 + 4080, &mut stack[..32])
        .map_err(|_| "copy-late-to-retry-read")?;
    if stack[..32] != expected {
        return Err("copy-late-to-retry-bytes");
    }
    for (index, byte) in back[..32].iter_mut().enumerate() {
        *byte = expected[index] ^ 0xff;
    }
    foreign::copy_from_child(child.raw(), id, STACK.0 + 4080, &mut back[..32])
        .map_err(|_| "copy-late-from-retry")?;
    if back[..32] != expected {
        return Err("copy-late-from-retry-bytes");
    }
    if raw_copy(child, STACK.0, SupervisedCopy { bytes: 0, ..good }).is_err() {
        return Err("copy-empty");
    }
    Ok(())
}

/// Declarations no kernel may admit: a convention it cannot run and
/// selector words that are not one.
fn refusals() -> Result<(), &'static str> {
    let descriptors = regions();
    for selector in [
        ForeignSelector::v3(CONVENTION_A64_SVC0 as u8, TAG),
        ForeignSelector::v3(0, TAG),
        ForeignSelector::v3(CONVENTION_X64_SYSCALL_SYSV as u8, TAG) | 1 << 16,
        3,
        4,
    ] {
        if declared::begin(&begin(selector), &descriptors).is_ok() {
            return Err("selector-accepted");
        }
    }
    Ok(())
}

fn contract(scratch: &mut Scratch) -> Result<(), &'static str> {
    let child = spawn()?;
    // A: nothing but the exact reply moves the child.
    let a = expect(child, 1, TRAPS[0], 4, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66])?;
    let good = ForeignReplyV3::resume_with(&a, 5, 0x1234, false);
    let version_two = ForeignReplyV2::for_request(
        &ForeignRequestV2::new(a.pid, a.incarnation, a.request_id, a.number, a.args),
        5,
    );
    if absd_user::linux::reply_v2(child.raw(), &version_two).is_ok() {
        return Err("v2-reply-accepted");
    }
    for wrong in [
        ForeignReplyV3 { tag: 1, ..good },
        ForeignReplyV3 {
            tag: u64::from(TAG) + 1,
            ..good
        },
        ForeignReplyV3 {
            convention: CONVENTION_A64_SVC0,
            ..good
        },
        ForeignReplyV3 {
            request_id: 2,
            ..good
        },
        ForeignReplyV3 {
            incarnation: a.incarnation + 1,
            ..good
        },
        ForeignReplyV3 { set: 8, ..good },
        ForeignReplyV3 { carry: 2, ..good },
        ForeignReplyV3 {
            verdict: absd_abi::foreign::VERDICT_END_THREAD,
            ..good
        },
        ForeignReplyV3::resume_at(&a, 0xffff_8000_0020_0000),
        ForeignReplyV3::resume_at(&a, 0x1000),
        ForeignReplyV3::resume_at(&a, absd_abi::layout::USER_IMAGE_MIN),
    ] {
        if foreign::reply(child.raw(), &wrong).is_ok() {
            return Err("wrong-reply-accepted");
        }
    }
    if next(child)? != a {
        return Err("refused-reply-moved-request");
    }
    copies(child, &a, scratch)?;
    foreign::reply(child.raw(), &good).map_err(|_| "reply-a")?;
    if foreign::reply(child.raw(), &good).is_ok() {
        return Err("duplicate-reply-accepted");
    }
    // B: 60 arrives as data; carry set, RDX left alone.
    let b = expect(child, 2, TRAPS[1], 60, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66])?;
    let mut word = [0_u8; 8];
    if foreign::copy_from_child(child.raw(), a.request_id, STACK.0, &mut word) != Err(Error::Stale)
    {
        return Err("answered-request-copied");
    }
    let mut reply = ForeignReplyV3::resume(&b, 22);
    reply.set |= absd_abi::foreign::REPLY_SET_CARRY;
    reply.carry = 1;
    foreign::reply(child.raw(), &reply).map_err(|_| "reply-b")?;
    // C: 231 arrives as data; restart, then answer the re-issued call.
    let c = expect(
        child,
        3,
        TRAPS[2],
        231,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )?;
    foreign::reply(child.raw(), &ForeignReplyV3::resume_at(&c, c.trap_pc))
        .map_err(|_| "restart")?;
    let again = expect(
        child,
        4,
        TRAPS[2],
        231,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )?;
    foreign::reply(child.raw(), &ForeignReplyV3::resume(&again, 7)).map_err(|_| "reply-c")?;
    // D: the verdict, not a call number, ends the child.
    let d = expect(child, 5, TRAPS[3], 1, [9, 0x22, 0x33, 0x44, 0x55, 0x66])?;
    foreign::reply(child.raw(), &ForeignReplyV3::end(&d, 42)).map_err(|_| "end")?;
    if foreign::reply(child.raw(), &ForeignReplyV3::end(&d, 42)).is_ok() {
        return Err("reply-after-end-accepted");
    }
    match wait_timeout(Some(child), TICKS) {
        Ok(Outcome::Exited(42)) => Ok(()),
        Ok(_) => Err("end-outcome"),
        Err(_) => Err("end-wait"),
    }
}

/// With its supervisor gone a version 3 child cannot be answered, and the
/// kernel knows no call that would let it leave: it is ended.
fn supervisor_loss() -> Result<(), &'static str> {
    let child = spawn()?;
    expect(child, 1, TRAPS[0], 4, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66])?;
    absd_user::close(child.raw()).map_err(|_| "close")?;
    match wait_timeout(None, TICKS) {
        Ok(Outcome::Killed) => {}
        Ok(_) => return Err("loss-outcome"),
        Err(_) => return Err("loss-wait"),
    }
    // The same for a child that was answered and will never trap again: it
    // is runnable, not parked, when its supervisor goes.
    let child = spawn()?;
    let request = expect(child, 1, TRAPS[0], 4, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66])?;
    foreign::reply(child.raw(), &ForeignReplyV3::resume_at(&request, SPIN))
        .map_err(|_| "reply-spin")?;
    absd_user::close(child.raw()).map_err(|_| "close-spin")?;
    match wait_timeout(None, TICKS) {
        Ok(Outcome::Killed) => Ok(()),
        Ok(_) => Err("spin-loss-outcome"),
        Err(_) => Err("spin-loss-wait"),
    }
}

fn run(start: &MultiStart<'_>) -> Result<(), &'static str> {
    declared::probes().map_err(|_| "probes")?;
    let mut scratch = Scratch {
        pattern: [0; 8192],
        stack: [0; 8192],
        back: [0; 5000],
    };
    // A first run grows this supervisor's own stack to its depth; the
    // second is the one whose frames must come back exactly.
    contract(&mut scratch)?;
    let baseline = frame_stats().map_err(|_| "frames")?;
    refusals()?;
    contract(&mut scratch)?;
    if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline.allocated_frames {
        return Err("contract-leak");
    }
    supervisor_loss()?;
    if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline.allocated_frames {
        return Err("loss-leak");
    }
    absd_user::cprintln!(
        start.console,
        "FOREIGN V3 NATIVE OK requests=5 forwarded=4,60,231,1 wrong_replies=refused carry=clear,set rdx=set,kept restart=reissued end=42 copy=8192,refusals=6,late_pages=atomic,retry=both,stale supervisor_loss=ended,ended-runnable frames=exact"
    )
    .map_err(|_| "print")?;
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    match run(&start) {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "FOREIGN V3 FAILED stage={stage}");
            1
        }
    }
}
