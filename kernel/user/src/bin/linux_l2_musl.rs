#![no_std]
#![no_main]

use absd_abi::declared_image::{
    Begin, Kind, Load, Mutation, Permissions, REGION_MUTATION_BACK, REGION_MUTATION_RELEASE,
    Region, SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS,
};
use absd_abi::foreign::{CONVENTION_X64_SYSCALL_SYSV, ForeignSelector};
use absd_abi::layout::USER_STACK_TOP;
use absd_abi::syscall::PERSONALITY_LINUX;
use absd_user::linux_elf::{LOAD_BASE, MAX_LOADS};
use absd_user::linux_stack::STACK_BYTES;
use absd_user::linux_syscalls::{
    COPY_PIECE, Iovec, ServiceState, SupervisedMemory, end_request, linux_reply, next_request,
    signal_mask, writev,
};
use absd_user::{
    Error, MultiStart, Outcome, declared, foreign, frame_stats, time, timeout_before, wait_timeout,
};

absd_user::multi_entry!(main);

static IMAGE: &[u8] = include_bytes!(env!("ABSD_MUSL_IMAGE_EMBED"));
const BUILD_ID: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
const TICKS: u64 = 200_000;

fn declarations(image: &absd_user::linux_elf::Image) -> [Region; 9] {
    let mut regions = [Region::EMPTY; 9];
    regions[..MAX_LOADS].copy_from_slice(image.regions());
    let stack_start = USER_STACK_TOP - STACK_BYTES as u64;
    regions[4] = Region {
        start: stack_start,
        end: USER_STACK_TOP,
        initial_start: stack_start,
        permissions: Permissions::READ_WRITE,
        kind: Kind::Stack,
        content_address: 0,
        content_bytes: 0,
    };
    regions[5] = Region {
        start: image.image_end,
        end: image.image_end + 8192,
        initial_start: image.image_end + 8192,
        permissions: Permissions::READ_WRITE,
        kind: Kind::Heap,
        content_address: 0,
        content_bytes: 0,
    };
    regions[6] = Region {
        start: image.image_end + 8192,
        end: image.image_end + 12288,
        initial_start: image.image_end + 12288,
        permissions: Permissions::NONE,
        kind: Kind::Guard,
        content_address: 0,
        content_bytes: 0,
    };
    regions[7] = Region {
        start: LOAD_BASE + 0x600000,
        end: LOAD_BASE + 0x611000,
        initial_start: LOAD_BASE + 0x611000,
        permissions: Permissions::READ_WRITE,
        kind: Kind::Anonymous,
        content_address: 0,
        content_bytes: 0,
    };
    regions[8] = Region {
        start: stack_start - 4096,
        end: stack_start,
        initial_start: stack_start,
        permissions: Permissions::NONE,
        kind: Kind::Guard,
        content_address: 0,
        content_bytes: 0,
    };
    regions
}

fn run_child(start: &MultiStart<'_>, random: [u8; 16]) -> Result<Outcome, Error> {
    let image = absd_user::linux_elf::parse(IMAGE, &BUILD_ID).map_err(|_| Error::Invalid)?;
    let mut encoded = [0_u8; STACK_BYTES];
    let stack = absd_user::linux_stack::encode(
        &image,
        &[],
        &[b"PATH=/usr/bin:/bin"],
        b"./musl_startup",
        &random,
        &mut encoded,
    )
    .map_err(|_| Error::Invalid)?;
    let mut regions = declarations(&image);
    regions[4].content_address = USER_STACK_TOP - STACK_BYTES as u64 + stack.content_offset as u64;
    regions[4].content_bytes = stack.content_bytes as u64;
    let token = declared::begin(
        &Begin {
            version: 1,
            region_count: regions.len() as u64,
            entry: image.entry,
            stack_pointer: stack.stack_pointer,
            initial_thread_pointer: 0,
            frame_budget: 323,
            supervision: SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS,
            foreign_wire_version: ForeignSelector::v3(
                CONVENTION_X64_SYSCALL_SYSV as u8,
                PERSONALITY_LINUX as u32,
            ),
        },
        &regions,
    )?;
    for (index, source) in image.sources().iter().enumerate() {
        let mut offset = 0;
        while offset < source.bytes {
            let bytes = (source.bytes - offset).min(65536);
            declared::load(
                token,
                &Load {
                    region_index: index as u64,
                    content_offset: offset,
                    source_address: IMAGE.as_ptr() as u64 + source.file_offset + offset,
                    bytes,
                },
            )?;
            offset += bytes;
        }
    }
    declared::load(
        token,
        &Load {
            region_index: 4,
            content_offset: 0,
            source_address: encoded.as_ptr() as u64 + stack.content_offset as u64,
            bytes: stack.content_bytes as u64,
        },
    )?;
    let child = declared::commit(token)?;
    let _guard = absd_user::child_guard::ChildGuard::new(child);
    let deadline = time().saturating_add(TICKS + 1);
    let initial_break = image.image_end;
    let mut current_break = initial_break;
    let mut next_anonymous = LOAD_BASE + 0x600000;
    let mut mask = 0_u64;
    let mut service = ServiceState::new();
    let mut scratch = [0_u8; COPY_PIECE];
    loop {
        let request = match next_request(child, deadline) {
            Ok(request) => request,
            Err(Error::Timeout) => return wait_timeout(Some(child), timeout_before(deadline)?),
            Err(error) => return Err(error),
        };
        if matches!(request.number, 60 | 231) {
            end_request(child, &request)?;
            return wait_timeout(Some(child), timeout_before(deadline)?);
        }
        let mut memory = SupervisedMemory::new(child.raw(), request.request_id, deadline);
        let result = service.result(request.request_id, || {
            Ok(match request.number {
                12 if request.args[0] == 0 => current_break,
                12 if request.args[0] == current_break + 0x2000 => {
                    declared::mutate(
                        child,
                        &Mutation {
                            version: 1,
                            operation: REGION_MUTATION_BACK,
                            region_index: 5,
                            address: current_break,
                            pages: 2,
                        },
                        request.request_id,
                    )?;
                    current_break += 0x2000;
                    current_break
                }
                12 => -12_i64 as u64,
                9 if request.args[0] == initial_break
                    && request.args[1] == 4096
                    && request.args[2] == 0
                    && request.args[3] == 0x32
                    && request.args[4] == u64::MAX
                    && request.args[5] == 0 =>
                {
                    declared::mutate(
                        child,
                        &Mutation {
                            version: 1,
                            operation: REGION_MUTATION_RELEASE,
                            region_index: 5,
                            address: initial_break,
                            pages: 1,
                        },
                        request.request_id,
                    )?;
                    initial_break
                }
                9 if request.args[0] == 0
                    && request.args[1] == 4096
                    && request.args[2] == 3
                    && request.args[3] == 0x22
                    && request.args[4] == u64::MAX
                    && request.args[5] == 0 =>
                {
                    declared::mutate(
                        child,
                        &Mutation {
                            version: 1,
                            operation: REGION_MUTATION_BACK,
                            region_index: 7,
                            address: next_anonymous,
                            pages: 1,
                        },
                        request.request_id,
                    )?;
                    let address = next_anonymous;
                    next_anonymous += 4096;
                    address
                }
                9 => -22_i64 as u64,
                11 if request.args[1] == 4096 => {
                    declared::mutate(
                        child,
                        &Mutation {
                            version: 1,
                            operation: REGION_MUTATION_RELEASE,
                            region_index: 7,
                            address: request.args[0],
                            pages: 1,
                        },
                        request.request_id,
                    )?;
                    0
                }
                11 => -22_i64 as u64,
                14 if request.args[3] == 8 => {
                    match signal_mask(
                        &mut memory,
                        mask,
                        request.args[0],
                        request.args[1],
                        request.args[2],
                    ) {
                        Ok((result, next)) => {
                            mask = next;
                            result
                        }
                        Err(error) => error as u64,
                    }
                }
                14 => -22_i64 as u64,
                158 if request.args[0] == 0x1002 => {
                    declared::set_supervised_thread_pointer(
                        child,
                        request.args[1],
                        request.request_id,
                    )?;
                    0
                }
                218 => 1,
                1 if request.args[0] == 1 => {
                    let source = [Iovec {
                        address: request.args[1],
                        bytes: request.args[2] as usize,
                    }];
                    match writev(&mut memory, &source, &mut scratch, |bytes| {
                        start
                            .console
                            .write_count(bytes)
                            .map_err(|error| error.code())
                    }) {
                        Ok(count) => count,
                        Err(error) => error as u64,
                    }
                }
                _ => -38_i64 as u64,
            })
        })?;
        service.commit_reply(
            request.request_id,
            || {
                timeout_before(deadline)?;
                foreign::reply(child.raw(), &linux_reply(&request, result))
            },
            || {},
        )?;
    }
}

fn run(start: &MultiStart<'_>) -> Result<(), &'static str> {
    // One draw per child: no AT_RANDOM word is reused by this launcher.
    let mut children = absd_user::random::ChildRandom::new();
    let Ok(random) = children.next_child() else {
        absd_user::cprintln!(start.console, "MUSL RDRAND REFUSED").map_err(|_| "print")?;
        return Ok(());
    };
    if run_child(start, random).map_err(|_| "warmup")? != Outcome::Exited(0) {
        return Err("warmup-status");
    }
    let baseline = frame_stats().map_err(|_| "baseline")?.allocated_frames;
    let random = children.next_child().map_err(|_| "random")?;
    if run_child(start, random).map_err(|_| "child")? != Outcome::Exited(0) {
        return Err("child-status");
    }
    if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline {
        return Err("rollback");
    }
    absd_user::cprintln!(
        start.console,
        "MUSL NATIVE OK random_a={} random_b={}",
        u64::from_le_bytes(random[..8].try_into().unwrap()),
        u64::from_le_bytes(random[8..].try_into().unwrap())
    )
    .map_err(|_| "print")?;
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    match run(&start) {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "MUSL FAILED stage={stage}");
            1
        }
    }
}
