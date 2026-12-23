#![no_std]
#![no_main]

use absd_abi::declared_image::{
    Begin, Kind, Load, Permissions, Region, SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS,
};
use absd_abi::foreign::{CONVENTION_X64_SYSCALL_SYSV, ForeignSelector};
use absd_abi::layout::USER_STACK_TOP;
use absd_abi::syscall::PERSONALITY_LINUX;
use absd_user::linux_elf::MAX_LOADS;
use absd_user::linux_stack::STACK_BYTES;
use absd_user::linux_syscalls::{
    COPY_PIECE, Iovec, ServiceState, SupervisedMemory, decode_iovecs, end_request, linux_reply,
    next_request, read_child, readv, snapshot_read, writev,
};
use absd_user::{
    Error, MultiStart, Outcome, declared, foreign, frame_stats, time, timeout_before, wait_timeout,
};

absd_user::multi_entry!(main);

static IMAGE: &[u8] = include_bytes!(env!("ABSD_LINUX_L2_BULK_IMAGE"));
const BUILD_ID: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
const TICKS: u64 = 200_000;

fn declarations(image: &absd_user::linux_elf::Image) -> [Region; 5] {
    let mut regions = [Region::EMPTY; 5];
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
    regions
}

fn run_child(start: &MultiStart<'_>) -> Result<Outcome, Error> {
    let image = absd_user::linux_elf::parse(IMAGE, &BUILD_ID).map_err(|_| Error::Invalid)?;
    let mut encoded = [0_u8; STACK_BYTES];
    let stack = absd_user::linux_stack::encode_execfn(
        &image,
        &[b"PATH=/usr/bin:/bin"],
        b"./linux_l2_bulk",
        &[0x5a; 16],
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
            frame_budget: 128,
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
    let mut file_open = false;
    let mut file_fd = 0;
    let mut file_offset = 0_usize;
    let mut writable = absd_user::linux_file::WritableFile::new();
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
                2 => {
                    let mut name = [0_u8; 32];
                    match read_child(&mut memory, request.args[0], &mut name) {
                        Err(error) => error as u64,
                        Ok(()) => {
                            let end = name
                                .iter()
                                .position(|byte| *byte == 0)
                                .unwrap_or(name.len());
                            match absd_user::linux_file::open(&name[..end], request.args[1]) {
                                Ok(fd) => {
                                    file_open = true;
                                    file_fd = fd;
                                    file_offset = 0;
                                    fd as u64
                                }
                                Err(error) => error as u64,
                            }
                        }
                    }
                }
                8 if request.args[0] == file_fd as u64 && file_open => {
                    let file_bytes = if file_fd == absd_user::linux_file::WRITABLE_FD {
                        writable.len()
                    } else {
                        absd_user::linux_file::BYTES.len()
                    };
                    match absd_user::linux_syscalls::seek(
                        file_offset as u64,
                        request.args[1] as i64,
                        request.args[2],
                        file_bytes as u64,
                    ) {
                        Ok(next) => next,
                        Err(error) => error as u64,
                    }
                }
                8 => -9_i64 as u64,
                3 if request.args[0] == file_fd as u64 && file_open => {
                    file_open = false;
                    0
                }
                3 => -9_i64 as u64,
                0 if request.args[0] == file_fd as u64 && file_open => {
                    let source = if file_fd == absd_user::linux_file::WRITABLE_FD {
                        writable.bytes()
                    } else {
                        absd_user::linux_file::BYTES
                    };
                    match snapshot_read(
                        &mut memory,
                        request.args[1],
                        request.args[2],
                        file_offset as u64,
                        source,
                    ) {
                        Ok(count) => count,
                        Err(error) => error as u64,
                    }
                }
                0 => -9_i64 as u64,
                1 if matches!(request.args[0], 1 | 2) => {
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
                1 if file_open
                    && file_fd == absd_user::linux_file::WRITABLE_FD
                    && request.args[0] == absd_user::linux_file::WRITABLE_FD as u64 =>
                {
                    let source = [Iovec {
                        address: request.args[1],
                        bytes: request.args[2] as usize,
                    }];
                    let mut destination_offset = file_offset;
                    match writev(&mut memory, &source, &mut scratch, |bytes| {
                        let count = writable.write(destination_offset, bytes)?;
                        destination_offset += count;
                        Ok(count)
                    }) {
                        Ok(count) => count,
                        Err(error) => error as u64,
                    }
                }
                1 => -9_i64 as u64,
                19 if request.args[0] != file_fd as u64 || !file_open => -9_i64 as u64,
                19 => {
                    let mut table = [0_u8; 256];
                    let mut iovecs = [Iovec::EMPTY; 16];
                    match decode_iovecs(
                        &mut memory,
                        request.args[1],
                        request.args[2],
                        &mut table,
                        &mut iovecs,
                    ) {
                        Err(error) => error as u64,
                        Ok(count) => {
                            let mut source_offset = file_offset;
                            match readv(&mut memory, &iovecs[..count], &mut scratch, |output| {
                                let count = if file_fd == absd_user::linux_file::WRITABLE_FD {
                                    writable.read(source_offset, output)
                                } else {
                                    absd_user::linux_file::read(source_offset, output)
                                };
                                source_offset += count;
                                Ok(count)
                            }) {
                                Ok(count) => count,
                                Err(error) => error as u64,
                            }
                        }
                    }
                }
                20 if matches!(request.args[0], 1 | 2) => {
                    let mut table = [0_u8; 256];
                    let mut iovecs = [Iovec::EMPTY; 16];
                    match decode_iovecs(
                        &mut memory,
                        request.args[1],
                        request.args[2],
                        &mut table,
                        &mut iovecs,
                    ) {
                        Err(error) => error as u64,
                        Ok(count) => {
                            match writev(&mut memory, &iovecs[..count], &mut scratch, |bytes| {
                                start
                                    .console
                                    .write_count(bytes)
                                    .map_err(|error| error.code())
                            }) {
                                Ok(count) => count,
                                Err(error) => error as u64,
                            }
                        }
                    }
                }
                20 if file_open
                    && file_fd == absd_user::linux_file::WRITABLE_FD
                    && request.args[0] == absd_user::linux_file::WRITABLE_FD as u64 =>
                {
                    let mut table = [0_u8; 256];
                    let mut iovecs = [Iovec::EMPTY; 16];
                    match decode_iovecs(
                        &mut memory,
                        request.args[1],
                        request.args[2],
                        &mut table,
                        &mut iovecs,
                    ) {
                        Err(error) => error as u64,
                        Ok(count) => {
                            let mut destination_offset = file_offset;
                            match writev(&mut memory, &iovecs[..count], &mut scratch, |bytes| {
                                let count = writable.write(destination_offset, bytes)?;
                                destination_offset += count;
                                Ok(count)
                            }) {
                                Ok(count) => count,
                                Err(error) => error as u64,
                            }
                        }
                    }
                }
                20 => -9_i64 as u64,
                _ => -38_i64 as u64,
            })
        })?;
        service.commit_reply(
            request.request_id,
            || {
                timeout_before(deadline)?;
                foreign::reply(child.raw(), &linux_reply(&request, result))
            },
            || {
                if matches!(request.number, 0 | 19) && result as i64 >= 0 {
                    file_offset += result as usize;
                } else if request.number == 8 && result as i64 >= 0 {
                    file_offset = result as usize;
                } else if matches!(request.number, 1 | 20)
                    && file_open
                    && file_fd == absd_user::linux_file::WRITABLE_FD
                    && request.args[0] == absd_user::linux_file::WRITABLE_FD as u64
                    && result as i64 >= 0
                {
                    file_offset += result as usize;
                }
            },
        )?;
    }
}

enum RunError {
    Stage(&'static str),
    Rollback { baseline: u64, after: u64 },
}

impl From<&'static str> for RunError {
    fn from(stage: &'static str) -> Self {
        Self::Stage(stage)
    }
}

fn run(start: &MultiStart<'_>) -> Result<(), RunError> {
    declared::probes().map_err(|_| "probes")?;
    if run_child(start).map_err(|_| "warmup")? != Outcome::Exited(0) {
        return Err(RunError::Stage("warmup-status"));
    }
    let baseline = frame_stats().map_err(|_| "baseline")?.allocated_frames;
    if run_child(start).map_err(|_| "child")? != Outcome::Exited(0) {
        return Err(RunError::Stage("child-status"));
    }
    let after = frame_stats().map_err(|_| "frames")?.allocated_frames;
    if after != baseline {
        return Err(RunError::Rollback { baseline, after });
    }
    absd_user::cprintln!(start.console, "LINUX L2 BULK NATIVE OK").map_err(|_| "print")?;
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    match run(&start) {
        Ok(()) => 0,
        Err(RunError::Stage(stage)) => {
            let _ = absd_user::cprintln!(start.console, "LINUX L2 BULK FAILED stage={stage}");
            1
        }
        Err(RunError::Rollback { baseline, after }) => {
            let _ = absd_user::cprintln!(
                start.console,
                "LINUX L2 BULK FAILED stage=rollback baseline={baseline} after={after}"
            );
            1
        }
    }
}
