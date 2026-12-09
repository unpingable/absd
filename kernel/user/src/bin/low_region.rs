//! #155 F1 guest regression (docs/LOW-REGION.md): a supervised low-base
//! declared child whose writable regions cover the kernel's own identity
//! addresses overwrites all of them from ring 3, runs across timer
//! interrupts, makes a supervised call with low buffers, and exits. The
//! system must keep running and every frame must come back.
#![no_std]
#![no_main]

use absd_abi::declared_image::{
    Begin, Kind, Load, Permissions, Region, SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS, VERSION,
    VERSION_LOW_BASE,
};
use absd_abi::foreign::{ForeignReplyV2, ForeignRequestV2};
use absd_abi::layout::{LOW_REGION_END, LOW_REGION_MIN, USER_IMAGE_MIN};
use absd_user::{Error, MultiStart, Outcome, declared, frame_stats, wait_timeout};

absd_user::multi_entry!(main);

/// tests/fixtures/low-region/attack.S, assembled at 2 MiB.
static CHILD: [u8; 170] = [
    0x9c, 0x81, 0x0c, 0x24, 0x00, 0x00, 0x04, 0x00, 0x9d, 0x48, 0xb8, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0xbf, 0x00, 0x10, 0x20, 0x00, 0xb9, 0x00, 0xfe, 0x23, 0x00, 0xfc, 0xf3, 0x48,
    0xab, 0xbf, 0x00, 0x00, 0x10, 0x00, 0xb9, 0x00, 0x00, 0x02, 0x00, 0xf3, 0x48, 0xab, 0xb9, 0x00,
    0x00, 0x00, 0x80, 0xff, 0xc9, 0x75, 0xfc, 0xbe, 0x00, 0x00, 0x10, 0x00, 0xb9, 0x00, 0x00, 0x02,
    0x00, 0x48, 0x39, 0x06, 0x75, 0x58, 0x48, 0x83, 0xc6, 0x08, 0xff, 0xc9, 0x75, 0xf3, 0xbe, 0x00,
    0x10, 0x20, 0x00, 0xb9, 0x00, 0xfe, 0x23, 0x00, 0x48, 0x39, 0x06, 0x75, 0x41, 0x48, 0x83, 0xc6,
    0x08, 0xff, 0xc9, 0x75, 0xf3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xbe,
    0x00, 0x00, 0x50, 0x00, 0xba, 0x10, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x83, 0xf8, 0x10, 0x75,
    0x1d, 0x48, 0xb8, 0x46, 0x4f, 0x4c, 0x4c, 0x4f, 0x57, 0x4f, 0x4b, 0x48, 0x39, 0x04, 0x25, 0x00,
    0x01, 0x50, 0x00, 0x75, 0x09, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05, 0xb8, 0x3c,
    0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05,
];

const TEXT: u64 = 0x20_0000;
const KERNEL_LOW: (u64, u64) = (0x10_0000, 0x20_0000);
const KERNEL_HIGH: (u64, u64) = (0x20_1000, 0x140_0000);
const STACK: (u64, u64) = (0x3000_0000, 0x3000_2000);
const BUFFER: u64 = 0x50_0000;
const ANSWER: u64 = 0x50_0100;
const BUDGET: u64 = 5_200;
const TICKS: u64 = 60_000;
/// Timer ticks that must pass while one child spins in ring 3.
const MIN_TICKS: u64 = 10;

fn region(start: u64, end: u64, permissions: Permissions, kind: Kind) -> Region {
    Region {
        start,
        end,
        initial_start: start,
        permissions,
        kind,
        content_address: 0,
        content_bytes: 0,
    }
}

fn regions() -> [Region; 4] {
    let mut text = region(TEXT, TEXT + 4096, Permissions::READ_EXECUTE, Kind::Image);
    text.content_address = TEXT;
    text.content_bytes = CHILD.len() as u64;
    [
        text,
        region(
            KERNEL_LOW.0,
            KERNEL_LOW.1,
            Permissions::READ_WRITE,
            Kind::Image,
        ),
        region(
            KERNEL_HIGH.0,
            KERNEL_HIGH.1,
            Permissions::READ_WRITE,
            Kind::Image,
        ),
        region(STACK.0, STACK.1, Permissions::READ_WRITE, Kind::Stack),
    ]
}

fn begin(version: u64, supervision: u64, wire: u64, count: usize) -> Begin {
    Begin {
        version,
        region_count: count as u64,
        entry: TEXT,
        stack_pointer: STACK.1 - 128,
        initial_thread_pointer: 0,
        frame_budget: BUDGET,
        supervision,
        foreign_wire_version: wire,
    }
}

const SUPERVISED: u64 = SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS;

/// Every declaration that must not produce a child.
fn refusals() -> Result<(), &'static str> {
    let low = regions();
    // Version 1 never accepts a low address.
    if declared::begin(&begin(VERSION, SUPERVISED, 2, 4), &low).is_ok() {
        return Err("v1-low-accepted");
    }
    // A low-base image must be supervised.
    if declared::begin(&begin(VERSION_LOW_BASE, 0, 0, 4), &low).is_ok() {
        return Err("unsupervised-low-accepted");
    }
    // One address space has one region.
    let mut mixed = low;
    mixed[2] = region(
        USER_IMAGE_MIN,
        USER_IMAGE_MIN + 4096,
        Permissions::READ_WRITE,
        Kind::Image,
    );
    if declared::begin(&begin(VERSION_LOW_BASE, SUPERVISED, 2, 4), &mixed).is_ok() {
        return Err("mixed-accepted");
    }
    // The null guard, the end of the region and the kernel alias.
    for (start, end) in [
        (0, 4096),
        (LOW_REGION_MIN - 4096, LOW_REGION_MIN + 4096),
        (LOW_REGION_END - 4096, LOW_REGION_END + 4096),
        (0xffff_8000_0010_0000, 0xffff_8000_0010_1000),
    ] {
        let mut outside = low;
        outside[2] = region(start, end, Permissions::READ_WRITE, Kind::Image);
        if declared::begin(&begin(VERSION_LOW_BASE, SUPERVISED, 2, 4), &outside).is_ok() {
            return Err("outside-accepted");
        }
    }
    Ok(())
}

fn next(child: absd_user::Child) -> Result<ForeignRequestV2, Error> {
    let mut request = ForeignRequestV2::new(1, 1, 1, 0, [0; 6]);
    loop {
        match absd_user::linux::read_v2(child.raw(), &mut request) {
            Ok(()) => return Ok(request),
            Err(Error::Again) => absd_user::yield_now(),
            Err(error) => return Err(error),
        }
    }
}

fn attack() -> Result<u64, &'static str> {
    let descriptors = regions();
    let token = declared::begin(&begin(VERSION_LOW_BASE, SUPERVISED, 2, 4), &descriptors)
        .map_err(|_| "begin")?;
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
    let child = declared::commit(token).map_err(|_| "commit")?;
    let started = absd_user::time();
    // The child's one supervised call arrives only after it has overwritten
    // the kernel's identity range and run across timer ticks.
    let request = next(child).map_err(|_| "request")?;
    // This supervisor only yields meanwhile, so the ticks that passed were
    // timer interrupts taken while the child's split root was loaded or
    // about to be reloaded.
    let ticks = absd_user::time() - started;
    if ticks < MIN_TICKS {
        return Err("too-few-timer-ticks");
    }
    if request.number != 1 || request.args[1] != BUFFER || request.args[2] != 16 {
        return Err("request-shape");
    }
    let mut seen = [0_u8; 16];
    absd_user::linux::read_memory(child.raw(), request.request_id, BUFFER, &mut seen)
        .map_err(|_| "read-low-memory")?;
    if seen != [0x66; 16] {
        return Err("low-memory-content");
    }
    // The alias and the ordinary region are not this child's memory.
    for address in [0xffff_8000_0050_0000, USER_IMAGE_MIN] {
        if absd_user::linux::read_memory(child.raw(), request.request_id, address, &mut seen)
            .is_ok()
        {
            return Err("foreign-address-readable");
        }
    }
    let mut reply = ForeignReplyV2::for_request(&request, 16);
    reply.destination = ANSWER;
    reply.payload_len = 8;
    reply.payload[..8].copy_from_slice(b"FOLLOWOK");
    absd_user::linux::reply_v2(child.raw(), &reply).map_err(|_| "reply")?;
    match wait_timeout(Some(child), TICKS) {
        Ok(Outcome::Exited(0)) => Ok(ticks),
        Ok(Outcome::Exited(_)) => Err("child-detected-corruption"),
        Ok(_) => Err("child-faulted"),
        Err(_) => Err("wait"),
    }
}

fn run(start: &MultiStart<'_>) -> Result<(), &'static str> {
    declared::probes().map_err(|_| "probes")?;
    let baseline = frame_stats().map_err(|_| "frames")?;
    refusals()?;
    if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline.allocated_frames {
        return Err("refusal-leak");
    }
    let mut ticks = 0;
    for _ in 0..2 {
        ticks += attack()?;
        if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline.allocated_frames {
            return Err("attack-leak");
        }
    }
    absd_user::cprintln!(
        start.console,
        "LOW REGION NATIVE OK children=2 overwritten=[0x100000,0x1400000) ticks={} frames=exact",
        ticks
    )
    .map_err(|_| "print")?;
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    // The split-root thunks, too, must not hand the kernel a set RFLAGS.AC;
    // the child sets it for itself (attack.S).
    absd_user::set_alignment_check(true);
    match run(&start) {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "LOW REGION FAILED stage={stage}");
            1
        }
    }
}
