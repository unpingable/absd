#![no_std]
#![no_main]

use absd_abi::declared_image::{
    Begin, Kind, Load, Permissions, Region, SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS,
    VERSION_LOW_BASE,
};
use absd_abi::foreign::{
    CONVENTION_X64_SYSCALL_SYSV, ForeignRequestV3, ForeignSelector, REQUEST_KIND_TRAP,
};
use absd_abi::syscall::{RIGHT_WRITE, SPAWN_PARENT_BOUND_V1, SpawnHandleCopy};
use absd_user::{
    Error, MultiStart, Outcome, declared, foreign, frame_stats, program, wait_timeout,
};

absd_user::multi_entry!(main);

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
const TAG: u32 = 0x4253_4446;
const TICKS: u64 = 60_000;

fn spawn() -> Result<absd_user::Child, &'static str> {
    let descriptors = [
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
    ];
    let token = declared::begin(
        &Begin {
            version: VERSION_LOW_BASE,
            region_count: 2,
            entry: TEXT,
            stack_pointer: STACK.1 - 128,
            initial_thread_pointer: 0,
            frame_budget: 64,
            supervision: SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS,
            foreign_wire_version: ForeignSelector::v3(CONVENTION_X64_SYSCALL_SYSV as u8, TAG),
        },
        &descriptors,
    )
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

fn bound_root(start: &MultiStart<'_>) -> Result<(), &'static str> {
    if start.handles.len() != 1 {
        return Err("root-handles");
    }
    let child = spawn()?;
    let request = next(child)?;
    if request.convention != CONVENTION_X64_SYSCALL_SYSV
        || request.tag != u64::from(TAG)
        || request.request_id != 1
        || request.kind != REQUEST_KIND_TRAP
        || request.thread != 0
        || request.trap_pc != TEXT + 0x27
        || request.next_pc != TEXT + 0x29
        || request.number != 4
        || request.args != [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
        || request.pid == 0
        || request.incarnation == 0
    {
        return Err("request");
    }
    absd_user::cprintln!(
        start.console,
        "FOREIGN BOUND CHILD pid={} incarnation={}",
        request.pid,
        request.incarnation
    )
    .map_err(|_| "print-child")
}

fn outer(start: &MultiStart<'_>) -> Result<(), &'static str> {
    if start.handles.len() != 2 {
        return Err("outer-handles");
    }
    declared::probes().map_err(|_| "probes")?;
    let baseline = frame_stats().map_err(|_| "baseline")?.allocated_frames;
    let console = SpawnHandleCopy::console(start.console.raw(), RIGHT_WRITE);
    let root = absd_user::spawn_many_copy(
        program::EXTERNAL_WORKLOAD | SPAWN_PARENT_BOUND_V1,
        &[console],
    )
    .map_err(|_| "spawn-root")?;
    if wait_timeout(Some(root), TICKS).map_err(|_| "wait-root")? != Outcome::Exited(0) {
        return Err("root-status");
    }
    if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline {
        return Err("rollback");
    }
    absd_user::cprintln!(start.console, "FOREIGN BOUND NATIVE OK").map_err(|_| "print-native")
}

fn main(start: MultiStart<'_>) -> i32 {
    let result = if start.handles.len() == 1 {
        bound_root(&start)
    } else {
        outer(&start)
    };
    match result {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "FOREIGN BOUND FAILED stage={stage}");
            1
        }
    }
}
