#![no_std]
#![no_main]

use absd_abi::declared_image::{
    Begin, Kind, Load, Mutation, Permissions, REGION_MUTATION_RELEASE, Region,
    SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS,
};
use absd_abi::foreign::{ForeignReplyV2, ForeignRequestV2};
use absd_abi::layout::USER_STACK_TOP;
use absd_abi::syscall::{RIGHT_KILL, RIGHT_READ, RIGHT_WAIT, RIGHT_WRITE};
use absd_user::linux::ServicedRequest;
use absd_user::linux_elf::{LOAD_BASE, MAX_LOADS};
use absd_user::linux_stack::STACK_BYTES;
use absd_user::{Child, Error, MultiStart, Outcome, Pipe, declared, frame_stats, wait_timeout};

absd_user::multi_entry!(main);

static TRANSFER_IMAGE: &[u8] = include_bytes!(env!("ABSD_TRANSFER_IMAGE_EMBED"));
static TRANSFER_LOSS_IMAGE: &[u8] = include_bytes!(env!("ABSD_TRANSFER_LOSS_IMAGE_EMBED"));
static TRANSFER_RELEASE_IMAGE: &[u8] = include_bytes!(env!("ABSD_TRANSFER_RELEASE_IMAGE_EMBED"));
static TRANSFER_ERROR_IMAGE: &[u8] = include_bytes!(env!("ABSD_TRANSFER_ERROR_IMAGE_EMBED"));
static TRANSFER_SPIN_IMAGE: &[u8] = include_bytes!(env!("ABSD_TRANSFER_SPIN_IMAGE_EMBED"));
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
        end: LOAD_BASE + 0x610000,
        initial_start: LOAD_BASE + 0x610000,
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

fn next_v2(child: Child) -> Result<ForeignRequestV2, Error> {
    let mut request = ForeignRequestV2::new(1, 1, 1, 0, [0; 6]);
    for _ in 0..10_000 {
        match absd_user::linux::read_v2(child.raw(), &mut request) {
            Ok(()) => return Ok(request),
            Err(Error::Again) => absd_user::yield_now(),
            Err(error) => return Err(error),
        }
    }
    Err(Error::Timeout)
}

fn run_case(start: &MultiStart<'_>, image_bytes: &[u8], mode: u64) -> Result<Outcome, Error> {
    let image = absd_user::linux_elf::parse(image_bytes, &BUILD_ID).map_err(|_| Error::Invalid)?;
    let mut encoded = [0_u8; STACK_BYTES];
    let stack = absd_user::linux_stack::encode(
        &image,
        &[],
        &[b"PATH=/usr/bin:/bin"],
        b"./transfer",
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
            frame_budget: 323,
            supervision: SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS,
            foreign_wire_version: 2,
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
                    source_address: image_bytes.as_ptr() as u64 + source.file_offset + offset,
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
    let mut guard = absd_user::child_guard::ChildGuard::new(child);
    let independent = absd_user::duplicate(child.raw(), (RIGHT_WAIT | RIGHT_KILL) as u64)?;
    guard.set_lifecycle(Child::from_raw(independent));
    let pipe = Pipe::create()?;
    let broken_writer = if mode == 3 {
        let broken = Pipe::create()?;
        let reader = absd_user::duplicate(broken.raw(), RIGHT_READ as u64)?;
        let writer = absd_user::duplicate(broken.raw(), RIGHT_WRITE as u64)?;
        absd_user::close(broken.raw())?;
        absd_user::close(reader)?;
        writer
    } else {
        0
    };
    let wait_ticks = if mode == 1 && image_bytes.as_ptr() == TRANSFER_SPIN_IMAGE.as_ptr() {
        100
    } else {
        TICKS
    };
    let initial_break = image.image_end;
    let mut current_break = initial_break;
    let mut offset = 0_u64;
    let mut serviced = ServicedRequest::new();
    let mut service_result = 0_u64;
    let mut service_payload = [0_u8; 256];
    let mut request_five = None;
    let mut native_writes = 0_u64;
    let mut sendfile_offset = 0_usize;
    let outcome = 'requests: loop {
        let mut request = match next_v2(child) {
            Ok(request) => request,
            Err(Error::Timeout) => break wait_timeout(Some(child), TICKS),
            Err(error) => break 'requests Err(error),
        };
        if request.number == 60 {
            break wait_timeout(Some(child), TICKS);
        }
        if request.request_id == 5 {
            request_five = Some(request);
        }
        if request.request_id == 6 {
            let previous = request_five.ok_or(Error::Invalid)?;
            let mut stale = ForeignReplyV2::for_request(&previous, 0);
            stale.destination = previous.args[1];
            stale.payload_len = 1;
            stale.payload[0] = 0xff;
            if absd_user::linux::reply_v2(child.raw(), &stale) != Err(Error::Stale) {
                break 'requests Err(Error::Invalid);
            }
        }
        if request.request_id == 4 {
            let mut stale = [0_u8; 1];
            if absd_user::linux::read_memory(child.raw(), 3, request.args[1], &mut stale)
                != Err(Error::Stale)
            {
                break 'requests Err(Error::Invalid);
            }
        }
        if mode == 1 && request.request_id == 9 {
            absd_user::close(child.raw())?;
            absd_user::kill(Child::from_raw(independent))?;
            break wait_timeout(Some(Child::from_raw(independent)), wait_ticks);
        }
        let repeat = matches!(request.request_id, 2 | 3 | 6 | 9 | 10 | 11);
        let mut payload = [0_u8; 256];
        let mut result = 0_u64;
        for pass in 0..=usize::from(repeat) {
            if pass == 1 {
                let expected = request.request_id;
                request = match next_v2(child) {
                    Ok(repeated) => repeated,
                    Err(error) => break 'requests Err(error),
                };
                if request.request_id != expected {
                    break 'requests Err(Error::Invalid);
                }
            }
            let first_service = serviced.begin(request.request_id);
            payload = if first_service {
                [0_u8; 256]
            } else {
                service_payload
            };
            result = if !first_service {
                service_result
            } else {
                match request.number {
                    12 if request.args[0] == 0 => current_break,
                    12 if request.args[0] == current_break + 0x2000 => {
                        let mutation = Mutation {
                            version: 1,
                            operation: absd_abi::declared_image::REGION_MUTATION_BACK,
                            region_index: 5,
                            address: current_break,
                            pages: 2,
                        };
                        if let Err(error) = declared::mutate(child, &mutation, request.request_id) {
                            break 'requests Err(error);
                        }
                        current_break += 0x2000;
                        current_break
                    }
                    12 => -12_i64 as u64,
                    9 if request.args[0] == initial_break + 4096
                        && request.args[1] == 4096
                        && request.args[2] == 0
                        && request.args[3] == 0x32
                        && request.args[4] == u64::MAX
                        && request.args[5] == 0 =>
                    {
                        let mutation = Mutation {
                            version: 1,
                            operation: REGION_MUTATION_RELEASE,
                            region_index: 5,
                            address: request.args[0],
                            pages: 1,
                        };
                        if let Err(error) = declared::mutate(child, &mutation, request.request_id) {
                            break 'requests Err(error);
                        }
                        request.args[0]
                    }
                    0 if request.args[0] == 0 => {
                        let count = (request.args[2] as usize).min(256);
                        match absd_user::linux::read_memory(
                            child.raw(),
                            request.request_id,
                            request.args[1],
                            &mut payload[..count],
                        ) {
                            Ok(_) => {
                                for (index, byte) in payload[..count].iter_mut().enumerate() {
                                    *byte = (offset
                                        .wrapping_add(index as u64)
                                        .wrapping_mul(37)
                                        .wrapping_add(11))
                                        as u8;
                                }
                                count as u64
                            }
                            Err(Error::Fault) => -14_i64 as u64,
                            Err(error) => break 'requests Err(error),
                        }
                    }
                    1 if request.args[0] == 1 => {
                        let count = (request.args[2] as usize).min(256);
                        if let Err(error) = absd_user::linux::read_memory(
                            child.raw(),
                            request.request_id,
                            request.args[1],
                            &mut payload[..count],
                        ) {
                            break 'requests Err(error);
                        }
                        let writer = if mode == 3 && request.request_id >= 12 {
                            Pipe::from_raw(broken_writer)
                        } else {
                            pipe
                        };
                        match writer.write_once(&payload[..count]) {
                            Ok(written) => {
                                native_writes += 1;
                                written as u64
                            }
                            Err(error) => error.code() as u64,
                        }
                    }
                    40 if request.args[0] == 1 && request.args[1] == 0 && request.args[2] == 0 => {
                        let count = (request.args[3] as usize)
                            .min(256)
                            .min(256 - sendfile_offset);
                        if count == 0 {
                            0
                        } else {
                            for (index, byte) in payload[..count].iter_mut().enumerate() {
                                *byte = (offset
                                    .wrapping_add(sendfile_offset as u64)
                                    .wrapping_add(index as u64)
                                    .wrapping_mul(37)
                                    .wrapping_add(11))
                                    as u8;
                            }
                            let writer = if mode == 3 && request.request_id >= 12 {
                                Pipe::from_raw(broken_writer)
                            } else {
                                pipe
                            };
                            if request.request_id < 12 {
                                let filler = [0xa5_u8; 688];
                                if let Err(error) = writer.write_all(&filler) {
                                    break 'requests Err(error);
                                }
                            }
                            match writer.write_once(&payload[..count]) {
                                Ok(written) => {
                                    sendfile_offset += written;
                                    native_writes += 1;
                                    written as u64
                                }
                                Err(error) => error.code() as u64,
                            }
                        }
                    }
                    0 | 1 => -9_i64 as u64,
                    _ => -38_i64 as u64,
                }
            };
            service_result = result;
            service_payload = payload;
            if first_service && mode == 2 && request.request_id == 3 {
                let mutation = Mutation {
                    version: 1,
                    operation: REGION_MUTATION_RELEASE,
                    region_index: 5,
                    address: initial_break,
                    pages: 1,
                };
                if let Err(error) = declared::mutate(child, &mutation, request.request_id) {
                    break 'requests Err(error);
                }
            }
        }
        if request.number == 0 && result == -14_i64 as u64 {
            serviced.commit(request.request_id);
            let reply = ForeignReplyV2::for_request(&request, result);
            if let Err(error) = absd_user::linux::reply_v2(child.raw(), &reply) {
                break 'requests Err(error);
            }
            continue;
        }
        let payload_len = if request.number == 0 && result as i64 >= 0 {
            result as usize
        } else {
            0
        };
        let mut reply = ForeignReplyV2::for_request(&request, result);
        reply.destination = request.args[1];
        reply.payload_len = payload_len as u64;
        if payload_len != 0 {
            reply.payload = payload;
        }
        match absd_user::linux::reply_v2(child.raw(), &reply) {
            Ok(()) => {
                if request.number == 0 && result as i64 >= 0 {
                    offset += result;
                }
                serviced.commit(request.request_id);
            }
            Err(Error::Fault) => {
                result = -14_i64 as u64;
                let reply = ForeignReplyV2::for_request(&request, result);
                if let Err(error) = absd_user::linux::reply_v2(child.raw(), &reply) {
                    let _ = absd_user::cprintln!(
                        start.console,
                        "TRANSFER EFAULT ERROR code={}",
                        error.code()
                    );
                    break 'requests Err(error);
                }
                serviced.commit(request.request_id);
                continue;
            }
            Err(error) => {
                let _ = absd_user::cprintln!(
                    start.console,
                    "TRANSFER REPLY ERROR code={}",
                    error.code()
                );
                break 'requests Err(error);
            }
        }
        if absd_user::linux::reply_v2(child.raw(), &reply) != Err(Error::Stale) {
            break 'requests Err(Error::Invalid);
        }
    };
    if outcome != Ok(Outcome::Exited(0)) && !(mode == 1 && outcome == Ok(Outcome::Killed)) {
        return outcome;
    }
    if mode != 1 && (native_writes != 3 || sendfile_offset != 40) {
        return Err(Error::Invalid);
    }
    if mode != 1 {
        let mut stream = [0_u8; 1024];
        let mut total = 0;
        while total < stream.len() {
            let want = (stream.len() - total).min(256);
            let count = pipe.read_timeout(&mut stream[total..total + want], TICKS)?;
            if count == 0 {
                return Err(Error::Invalid);
            }
            total += count;
        }
        let expected_offset = if mode == 2 { 0 } else { 256 };
        for (index, byte) in stream[..296].iter().enumerate() {
            let source = expected_offset + index % 256;
            if *byte != (source * 37 + 11) as u8 {
                return Err(Error::Invalid);
            }
        }
        if stream[296..984].iter().any(|byte| *byte != 0xa5) {
            return Err(Error::Invalid);
        }
        for (index, byte) in stream[984..].iter().enumerate() {
            if *byte != ((expected_offset + 256 + index) * 37 + 11) as u8 {
                return Err(Error::Invalid);
            }
        }
    }
    absd_user::close(pipe.raw())?;
    if mode == 3 {
        absd_user::close(broken_writer)?;
    }
    outcome
}

fn run(start: &MultiStart<'_>) -> Result<(), &'static str> {
    declared::probes().map_err(|_| "probes")?;
    for (index, (image, mode)) in [
        (TRANSFER_IMAGE, 0),
        (TRANSFER_LOSS_IMAGE, 1),
        (TRANSFER_RELEASE_IMAGE, 2),
        (TRANSFER_ERROR_IMAGE, 3),
        (TRANSFER_IMAGE, 0),
        (TRANSFER_LOSS_IMAGE, 1),
        (TRANSFER_RELEASE_IMAGE, 2),
        (TRANSFER_ERROR_IMAGE, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let baseline = (index >= 4)
            .then(|| frame_stats().map(|stats| stats.allocated_frames))
            .transpose()
            .map_err(|_| "baseline")?;
        match run_case(start, image, mode) {
            Ok(Outcome::Exited(0)) if mode != 1 => {}
            Ok(Outcome::Killed) if mode == 1 => {}
            Ok(outcome) => {
                let _ = absd_user::cprintln!(
                    start.console,
                    "TRANSFER STATUS ERROR index={} mode={} {:?}",
                    index,
                    mode,
                    outcome
                );
                return Err("transfer-status");
            }
            Err(error) => {
                let _ = absd_user::cprintln!(
                    start.console,
                    "TRANSFER CASE ERROR index={} mode={} code={}",
                    index,
                    mode,
                    error.code()
                );
                return Err("transfer-case");
            }
        }
        if let Some(baseline) = baseline {
            if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline {
                return Err("rollback");
            }
        }
    }
    let baseline = frame_stats().map_err(|_| "spin-baseline")?.allocated_frames;
    match run_case(start, TRANSFER_SPIN_IMAGE, 1) {
        Ok(Outcome::Killed) => {}
        Ok(_) => return Err("spin-status"),
        Err(_) => return Err("spin-error"),
    }
    if frame_stats().map_err(|_| "spin-frames")?.allocated_frames != baseline {
        return Err("spin-rollback");
    }
    absd_user::cprintln!(
        start.console,
        "TRANSFER NATIVE OK requests=10 stale=atomic duplicate=refused controller_loss=ended sendfile=40 write_errors=EPIPE controller_spin=ended"
    )
    .map_err(|_| "print")?;
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    match run(&start) {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "TRANSFER FAILED stage={stage}");
            1
        }
    }
}
