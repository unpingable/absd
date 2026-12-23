#![no_std]
#![no_main]

use absd_abi::declared_image::{
    Begin, Kind, Load, Mutation, Permissions, REGION_MUTATION_BACK, REGION_MUTATION_RELEASE,
    RIGHT_FOREIGN, RIGHT_SUPERVISE_REGIONS, RIGHT_SUPERVISE_TP, Region, SUPERVISION_CAPABILITY,
    SUPERVISION_RIGHTS,
};
use absd_abi::foreign::{ForeignReplyV2, ForeignRequestV2};
use absd_abi::layout::{USER_IMAGE_MIN, USER_REGION_BASE, USER_STACK_TOP};
use absd_user::linux_elf::{LOAD_BASE, MAX_LOADS};
use absd_user::linux_stack::STACK_BYTES;
use absd_user::{
    Error, MultiStart, Outcome, declared, frame_stats, time, timeout_before, wait_timeout,
};

absd_user::multi_entry!(main);

static IMAGE: &[u8] = include_bytes!(env!("ABSD_DECLARED_IMAGE_EMBED"));
static PUBLICATION_IMAGE: &[u8] = include_bytes!(env!("ABSD_PUBLICATION_IMAGE_EMBED"));
static SUPERVISED_TP_IMAGE: &[u8] = include_bytes!(env!("ABSD_SUPERVISED_TP_IMAGE_EMBED"));
static MEMORY_OPS_IMAGE: &[u8] = include_bytes!(env!("ABSD_MEMORY_OPS_IMAGE_EMBED"));
static MEMORY_FAULT_IMAGE: &[u8] = include_bytes!(env!("ABSD_MEMORY_FAULT_IMAGE_EMBED"));
static MEMORY_STRESS_IMAGE: &[u8] = include_bytes!(env!("ABSD_MEMORY_STRESS_IMAGE_EMBED"));
static PARENT_TP_BYTES: [u8; 8] = *b"PATH=/us";
const BUILD_ID: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
const TICKS: u64 = 5_000;

fn declarations(
    image: &absd_user::linux_elf::Image,
    stack: &absd_user::linux_stack::InitialStack,
) -> [Region; 9] {
    let mut regions = [Region::EMPTY; 9];
    regions[..MAX_LOADS].copy_from_slice(image.regions());
    let stack_start = USER_STACK_TOP - STACK_BYTES as u64;
    regions[4] = Region {
        start: stack_start,
        end: USER_STACK_TOP,
        initial_start: stack_start,
        permissions: Permissions::READ_WRITE,
        kind: Kind::Stack,
        content_address: stack_start + stack.content_offset as u64,
        content_bytes: stack.content_bytes as u64,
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

fn load_content(
    token: u64,
    image_bytes: &[u8],
    image: &absd_user::linux_elf::Image,
    encoded: &[u8; STACK_BYTES],
    stack: &absd_user::linux_stack::InitialStack,
) -> Result<(), Error> {
    for (index, source) in image.sources().iter().enumerate() {
        let mut offset = 0u64;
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
    )
}

fn spawn(
    descriptors: &[Region],
    image: &absd_user::linux_elf::Image,
    encoded: &[u8; STACK_BYTES],
    stack: &absd_user::linux_stack::InitialStack,
) -> Result<Outcome, Error> {
    let token = declared::begin(
        &Begin {
            version: 1,
            region_count: descriptors.len() as u64,
            entry: image.entry,
            stack_pointer: stack.stack_pointer,
            initial_thread_pointer: LOAD_BASE + 0x2000,
            frame_budget: 323,
            supervision: 0,
            foreign_wire_version: 0,
        },
        descriptors,
    )?;
    load_content(token, IMAGE, image, encoded, stack)?;
    let child = declared::commit(token)?;
    wait_timeout(Some(child), TICKS)
}

fn spawn_supervised(
    descriptors: &[Region],
    image: &absd_user::linux_elf::Image,
    encoded: &[u8; STACK_BYTES],
    stack: &absd_user::linux_stack::InitialStack,
) -> Result<Outcome, Error> {
    let token = declared::begin(
        &Begin {
            version: 1,
            region_count: descriptors.len() as u64,
            entry: image.entry,
            stack_pointer: stack.stack_pointer,
            initial_thread_pointer: LOAD_BASE + 0x2000,
            frame_budget: 323,
            supervision: SUPERVISION_CAPABILITY | RIGHT_FOREIGN,
            foreign_wire_version: 2,
        },
        descriptors,
    )
    .map_err(|_| Error::Unknown(3))?;
    load_content(token, PUBLICATION_IMAGE, image, encoded, stack).map_err(|_| Error::Unknown(4))?;
    let child = declared::commit(token).map_err(|_| Error::Unknown(5))?;
    if absd_user::duplicate(child.raw(), RIGHT_SUPERVISE_TP) != Err(Error::Rights) {
        return Err(Error::Unknown(1));
    }
    if absd_user::duplicate(child.raw(), RIGHT_FOREIGN) != Err(Error::Rights) {
        return Err(Error::Unknown(2));
    }
    wait_timeout(Some(child), TICKS).map_err(|_| Error::Unknown(6))
}

fn next_v2(child: absd_user::Child, deadline: u64) -> Result<ForeignRequestV2, Error> {
    let mut request = ForeignRequestV2::new(1, 1, 1, 0, [0; 6]);
    for _ in 0..10_000 {
        timeout_before(deadline)?;
        match absd_user::linux::read_v2(child.raw(), &mut request) {
            Ok(()) => return Ok(request),
            Err(Error::Again) => absd_user::yield_now(),
            Err(error) => return Err(error),
        }
    }
    Err(Error::Timeout)
}

fn spawn_supervised_tp(
    descriptors: &[Region],
    image: &absd_user::linux_elf::Image,
    encoded: &[u8; STACK_BYTES],
    stack: &absd_user::linux_stack::InitialStack,
) -> Result<Outcome, Error> {
    let token = declared::begin(
        &Begin {
            version: 1,
            region_count: descriptors.len() as u64,
            entry: image.entry,
            stack_pointer: stack.stack_pointer,
            initial_thread_pointer: LOAD_BASE + 0x2000,
            frame_budget: 323,
            supervision: SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS,
            foreign_wire_version: 2,
        },
        descriptors,
    )?;
    load_content(token, SUPERVISED_TP_IMAGE, image, encoded, stack)?;
    let child = declared::commit(token)?;
    let _guard = absd_user::child_guard::ChildGuard::with_cleanup(child, 1_000);
    let deadline = time().saturating_add(TICKS + 1);
    let mut thread_pointer = LOAD_BASE + 0x2000;
    loop {
        let request = match next_v2(child, deadline) {
            Ok(request) => request,
            Err(Error::Timeout) => return wait_timeout(Some(child), timeout_before(deadline)?),
            Err(_) => return Err(Error::Unknown(10)),
        };
        if request.number == 60 {
            return wait_timeout(Some(child), timeout_before(deadline)?);
        }
        if request.number != 70 {
            return Err(Error::Unknown(request.number as i64));
        }
        let result = match request.args[0] {
            0 => {
                declared::set_supervised_thread_pointer(child, thread_pointer, request.request_id)
                    .map_err(|_| Error::Unknown(11))?;
                absd_abi::syscall::THREAD_POINTER_V1 as u64
            }
            1 if request.args[1] == 1 => -22_i64 as u64,
            1 => {
                thread_pointer = request.args[1];
                declared::set_supervised_thread_pointer(child, thread_pointer, request.request_id)
                    .map_err(|_| Error::Unknown(11))?;
                0
            }
            2 => thread_pointer,
            _ => return Err(Error::Invalid),
        };
        let reply = ForeignReplyV2::for_request(&request, result);
        timeout_before(deadline)?;
        absd_user::linux::reply_v2(child.raw(), &reply).map_err(|_| Error::Unknown(12))?;
        if absd_user::linux::reply_v2(child.raw(), &reply) != Err(Error::Stale) {
            return Err(Error::Unknown(13));
        }
    }
}

fn spawn_memory(
    _start: &MultiStart<'_>,
    descriptors: &[Region],
    image_bytes: &[u8],
    image: &absd_user::linux_elf::Image,
    encoded: &[u8; STACK_BYTES],
    stack: &absd_user::linux_stack::InitialStack,
    mode: u64,
    repeat_pairs: u64,
) -> Result<Outcome, Error> {
    let token = declared::begin(
        &Begin {
            version: 1,
            region_count: descriptors.len() as u64,
            entry: image.entry,
            stack_pointer: stack.stack_pointer,
            initial_thread_pointer: LOAD_BASE + 0x2000,
            frame_budget: 323 + repeat_pairs,
            supervision: SUPERVISION_CAPABILITY
                | if mode == 3 {
                    SUPERVISION_RIGHTS & !RIGHT_SUPERVISE_REGIONS
                } else {
                    SUPERVISION_RIGHTS
                },
            foreign_wire_version: 2,
        },
        descriptors,
    )?;
    load_content(token, image_bytes, image, encoded, stack)?;
    let child = declared::commit(token)?;
    let _guard = absd_user::child_guard::ChildGuard::with_cleanup(child, 1_000);
    let deadline = time().saturating_add(TICKS + 1);
    if mode != 3 && absd_user::duplicate(child.raw(), RIGHT_SUPERVISE_REGIONS) != Err(Error::Rights)
    {
        return Err(Error::Invalid);
    }
    let initial_break = image.image_end;
    let mut current_break = initial_break;
    let mut next_anonymous = LOAD_BASE + 0x600000;
    let mutation = |request: &ForeignRequestV2, operation, region_index, address, pages| {
        declared::mutate(
            child,
            &Mutation {
                version: 1,
                operation,
                region_index,
                address,
                pages,
            },
            request.request_id,
        )
    };
    loop {
        let request = match next_v2(child, deadline) {
            Ok(request) => request,
            Err(Error::Timeout) => return wait_timeout(Some(child), timeout_before(deadline)?),
            Err(error) => return Err(error),
        };
        if mode != 3 && request.request_id == 1 {
            let stale = Mutation {
                version: 1,
                operation: REGION_MUTATION_BACK,
                region_index: 5,
                address: initial_break,
                pages: 1,
            };
            if declared::mutate(child, &stale, request.request_id + 1) != Err(Error::Stale) {
                return Err(Error::Invalid);
            }
        }
        if request.number == 60 {
            return wait_timeout(Some(child), timeout_before(deadline)?);
        }
        if mode == 3 && request.number == 12 && request.args[0] != 0 {
            let denied = mutation(&request, REGION_MUTATION_BACK, 5, current_break, 2);
            if denied != Err(Error::Rights) {
                return Err(Error::Invalid);
            }
            absd_user::kill(child)?;
            return wait_timeout(Some(child), timeout_before(deadline)?);
        }
        let result = match request.number {
            12 if request.args[0] == 0 => current_break,
            12 if request.args[0] == current_break + 0x2000 => {
                if mode == 4 {
                    for mapped in [0, 1] {
                        declared::fail_mutation_after(mapped)?;
                        let before = frame_stats()?;
                        let result = mutation(&request, REGION_MUTATION_BACK, 5, current_break, 2);
                        if result != Err(Error::NoMemory)
                            || frame_stats()?.allocated_frames != before.allocated_frames
                        {
                            return Err(Error::Invalid);
                        }
                    }
                    mutation(&request, REGION_MUTATION_BACK, 5, current_break, 2)?;
                } else {
                    mutation(&request, REGION_MUTATION_BACK, 5, current_break, 2)?;
                }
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
                match mutation(&request, REGION_MUTATION_RELEASE, 5, initial_break, 1) {
                    Ok(()) => initial_break,
                    Err(error) => error.code() as u64,
                }
            }
            9 if request.args[0] == 0
                && request.args[2] == 3
                && request.args[3] == 0x22
                && request.args[4] == u64::MAX
                && request.args[5] == 0
                && request.args[1] % 4096 == 0 =>
            {
                let pages = request.args[1] / 4096;
                if mode == 5 && pages == 16 {
                    declared::fail_mutation_after(1)?;
                    let before = frame_stats()?;
                    if mutation(&request, REGION_MUTATION_BACK, 7, 0, pages) != Err(Error::NoMemory)
                        || frame_stats()?.allocated_frames != before.allocated_frames
                    {
                        return Err(Error::Invalid);
                    }
                }
                mutation(&request, REGION_MUTATION_BACK, 7, 0, pages)?;
                let address = next_anonymous;
                next_anonymous += request.args[1];
                address
            }
            9 if request.args[0] == initial_break
                && request.args[1] == 4096
                && request.args[2] == 3
                && request.args[3] == 0x32
                && request.args[4] == u64::MAX
                && request.args[5] == 0 =>
            {
                match mutation(&request, REGION_MUTATION_BACK, 5, initial_break, 1) {
                    Ok(()) => initial_break,
                    Err(error) => error.code() as u64,
                }
            }
            9 => -22_i64 as u64,
            11 if request.args[1] % 4096 == 0 => {
                mutation(
                    &request,
                    REGION_MUTATION_RELEASE,
                    7,
                    request.args[0],
                    request.args[1] / 4096,
                )?;
                0
            }
            11 => -22_i64 as u64,
            _ => return Err(Error::Invalid),
        };
        let backed = request.number == 12 && request.args[0] != 0
            || request.number == 9 && request.args[0] == 0;
        let released = request.number == 11
            || request.number == 9 && request.args[0] == initial_break && request.args[2] == 0;
        if mode == 1 && backed || mode == 2 && released {
            absd_user::kill(child)?;
            return wait_timeout(Some(child), timeout_before(deadline)?);
        }
        timeout_before(deadline)?;
        absd_user::linux::reply_v2(child.raw(), &ForeignReplyV2::for_request(&request, result))?;
    }
}

fn memory_case(
    start: &MultiStart<'_>,
    image_bytes: &[u8],
    mode: u64,
    repeat_pairs: u64,
) -> Result<Outcome, Error> {
    let image = absd_user::linux_elf::parse(image_bytes, &BUILD_ID).map_err(|_| Error::Invalid)?;
    let mut encoded = [0u8; STACK_BYTES];
    let stack = absd_user::linux_stack::encode(
        &image,
        &[],
        &[b"PATH=/usr/bin:/bin"],
        b"./memory_ops",
        &[0x5a; 16],
        &mut encoded,
    )
    .map_err(|_| Error::Invalid)?;
    let mut regions = declarations(&image, &stack);
    regions[7].end = regions[7].start + (17 + repeat_pairs) * 4096;
    regions[7].initial_start = regions[7].end;
    spawn_memory(
        start,
        &regions,
        image_bytes,
        &image,
        &encoded,
        &stack,
        mode,
        repeat_pairs,
    )
}

fn spawn_fixed_stack_fault(
    descriptors: &[Region],
    image: &absd_user::linux_elf::Image,
    encoded: &[u8; STACK_BYTES],
    stack: &absd_user::linux_stack::InitialStack,
) -> Result<Outcome, Error> {
    let token = declared::begin(
        &Begin {
            version: 1,
            region_count: descriptors.len() as u64,
            entry: image.entry,
            stack_pointer: USER_STACK_TOP - STACK_BYTES as u64,
            initial_thread_pointer: 0,
            frame_budget: 323,
            supervision: 0,
            foreign_wire_version: 0,
        },
        descriptors,
    )?;
    load_content(token, IMAGE, image, encoded, stack)?;
    let child = declared::commit(token)?;
    wait_timeout(Some(child), TICKS)
}

fn run(start: &MultiStart<'_>) -> Result<(), &'static str> {
    declared::probes().map_err(|_| "probes")?;
    let image = absd_user::linux_elf::parse(IMAGE, &BUILD_ID).map_err(|_| "parse")?;
    let mut encoded = [0u8; STACK_BYTES];
    let stack = absd_user::linux_stack::encode(
        &image,
        &[],
        &[b"PATH=/usr/bin:/bin"],
        b"./declared_image",
        &[0x5a; 16],
        &mut encoded,
    )
    .map_err(|_| "stack")?;
    let regions = declarations(&image, &stack);
    let baseline = frame_stats().map_err(|_| "baseline")?;

    let mut low = regions;
    low[0].start = USER_REGION_BASE;
    if declared::begin(
        &Begin {
            version: 1,
            region_count: 9,
            entry: image.entry,
            stack_pointer: stack.stack_pointer,
            initial_thread_pointer: 0,
            frame_budget: 323,
            supervision: 0,
            foreign_wire_version: 0,
        },
        &low,
    ) != Err(Error::Invalid)
    {
        return Err("low-address-refusal");
    }
    let mut seventeen = [Region::EMPTY; 17];
    seventeen[..9].copy_from_slice(&regions);
    for index in 8..17 {
        let start = USER_IMAGE_MIN + 0x200000 + (index - 8) as u64 * 8192;
        seventeen[index] = Region {
            start,
            end: start + 4096,
            initial_start: start + 4096,
            permissions: Permissions::NONE,
            kind: Kind::Guard,
            content_address: 0,
            content_bytes: 0,
        };
    }
    let begin = |count| Begin {
        version: 1,
        region_count: count,
        entry: image.entry,
        stack_pointer: stack.stack_pointer,
        initial_thread_pointer: 0,
        frame_budget: 323,
        supervision: 0,
        foreign_wire_version: 0,
    };
    if declared::begin(&begin(17), &seventeen) != Err(Error::Invalid) {
        return Err("seventeen-refusal");
    }
    let token = match declared::begin(&begin(9), &regions) {
        Ok(token) => token,
        Err(error) => {
            let _ =
                absd_user::cprintln!(start.console, "DECLARED BEGIN ERROR code={}", error.code());
            return Err("incomplete-begin");
        }
    };
    if declared::commit(token) != Err(Error::Invalid) {
        return Err("incomplete-commit");
    }
    let after = frame_stats().map_err(|_| "incomplete-frames")?;
    if after.allocated_frames != baseline.allocated_frames {
        return Err("incomplete-rollback");
    }
    let token = declared::begin(&begin(9), &regions).map_err(|_| "bad-load-begin")?;
    if declared::load(
        token,
        &Load {
            region_index: 0,
            content_offset: 1,
            source_address: IMAGE.as_ptr() as u64,
            bytes: 1,
        },
    ) != Err(Error::Invalid)
    {
        return Err("bad-load-refusal");
    }
    let after = frame_stats().map_err(|_| "bad-load-frames")?;
    if after.allocated_frames != baseline.allocated_frames {
        return Err("bad-load-rollback");
    }

    let mut allocations = 0u64;
    loop {
        declared::fail_allocations(allocations).map_err(|_| "allocation-injection")?;
        match declared::begin(&begin(9), &regions) {
            Ok(token) => {
                declared::abort(token).map_err(|_| "allocation-success-abort")?;
                break;
            }
            Err(Error::NoMemory) => {
                let after = frame_stats().map_err(|_| "allocation-failure-frames")?;
                if after.allocated_frames != baseline.allocated_frames {
                    return Err("allocation-failure-rollback");
                }
                allocations += 1;
                if allocations > 256 {
                    return Err("allocation-failure-coverage");
                }
            }
            Err(_) => return Err("allocation-failure-error"),
        }
    }
    let after = frame_stats().map_err(|_| "allocation-success-frames")?;
    if after.allocated_frames != baseline.allocated_frames {
        return Err("allocation-success-rollback");
    }

    if declared::thread_pointer().map_err(|_| "native-initial-tp")? != 0 {
        return Err("native-initial-tp-value");
    }
    declared::set_thread_pointer(PARENT_TP_BYTES.as_ptr() as u64).map_err(|_| "native-set-tp")?;
    if declared::fs_word0() != u64::from_le_bytes(*b"PATH=/us") {
        return Err("native-fs-value");
    }
    if spawn(&regions, &image, &encoded, &stack).map_err(|_| "nine-spawn")? != Outcome::Exited(0) {
        return Err("nine-status");
    }
    if declared::thread_pointer().map_err(|_| "native-after-tp")? != PARENT_TP_BYTES.as_ptr() as u64
        || declared::fs_word0() != u64::from_le_bytes(*b"PATH=/us")
    {
        return Err("native-after-tp-value");
    }
    if spawn(&seventeen[..16], &image, &encoded, &stack).map_err(|_| "sixteen-spawn")?
        != Outcome::Exited(0)
    {
        return Err("sixteen-status");
    }
    if declared::fs_word0() != u64::from_le_bytes(*b"PATH=/us") {
        return Err("native-final-fs-value");
    }
    let mut fixed = regions;
    let stack_start = USER_STACK_TOP - STACK_BYTES as u64;
    fixed[8] = Region {
        start: stack_start - 4096,
        end: stack_start,
        initial_start: stack_start,
        permissions: Permissions::READ_WRITE,
        kind: Kind::Heap,
        content_address: 0,
        content_bytes: 0,
    };
    if !matches!(
        spawn_fixed_stack_fault(&fixed, &image, &encoded, &stack)
            .map_err(|_| "fixed-stack-spawn")?,
        Outcome::Faulted { vector: 14, .. }
    ) {
        return Err("fixed-stack-growth");
    }
    let publication_image = absd_user::linux_elf::parse(PUBLICATION_IMAGE, &BUILD_ID)
        .map_err(|_| "publication-parse")?;
    let mut publication_encoded = [0u8; STACK_BYTES];
    let publication_stack = absd_user::linux_stack::encode(
        &publication_image,
        &[],
        &[b"PATH=/usr/bin:/bin"],
        b"./declared_image",
        &[0x5a; 16],
        &mut publication_encoded,
    )
    .map_err(|_| "publication-stack")?;
    let publication_regions = declarations(&publication_image, &publication_stack);
    match spawn_supervised(
        &publication_regions,
        &publication_image,
        &publication_encoded,
        &publication_stack,
    ) {
        Ok(Outcome::Faulted { vector: 6, .. }) => {}
        Ok(_) => return Err("supervised-reap"),
        Err(Error::Unknown(1)) => return Err("supervised-dup-tp"),
        Err(Error::Unknown(2)) => return Err("supervised-dup-foreign"),
        Err(Error::Unknown(3)) => return Err("supervised-begin"),
        Err(Error::Unknown(4)) => return Err("supervised-load"),
        Err(Error::Unknown(5)) => return Err("supervised-commit"),
        Err(Error::Unknown(6)) => return Err("supervised-wait"),
        Err(_) => return Err("supervised-spawn"),
    }
    let tp_image = absd_user::linux_elf::parse(SUPERVISED_TP_IMAGE, &BUILD_ID)
        .map_err(|_| "tp-image-parse")?;
    let mut tp_encoded = [0u8; STACK_BYTES];
    let tp_stack = absd_user::linux_stack::encode(
        &tp_image,
        &[],
        &[b"PATH=/usr/bin:/bin"],
        b"./declared_image",
        &[0x5a; 16],
        &mut tp_encoded,
    )
    .map_err(|_| "tp-image-stack")?;
    let tp_regions = declarations(&tp_image, &tp_stack);
    let tp_started = absd_user::time();
    match spawn_supervised_tp(&tp_regions, &tp_image, &tp_encoded, &tp_stack) {
        Ok(Outcome::Exited(0)) => {}
        Ok(_) => return Err("supervised-tp-status"),
        Err(Error::Unknown(10)) => return Err("supervised-tp-read"),
        Err(Error::Unknown(11)) => return Err("supervised-tp-set"),
        Err(Error::Unknown(12)) => return Err("supervised-tp-reply"),
        Err(Error::Unknown(13)) => return Err("supervised-tp-stale"),
        Err(error) => {
            let _ =
                absd_user::cprintln!(start.console, "SUPERVISED TP ERROR code={}", error.code());
            return Err("supervised-tp");
        }
    }
    let tp_ticks = absd_user::time() - tp_started;
    if memory_case(start, MEMORY_OPS_IMAGE, 0, 0).map_err(|_| "memory-warmup")?
        != Outcome::Exited(0)
    {
        return Err("memory-warmup-status");
    }
    let memory_started = absd_user::time();
    match memory_case(start, MEMORY_STRESS_IMAGE, 0, 1024) {
        Ok(Outcome::Exited(0)) => {}
        Ok(_) => return Err("memory-stress-status"),
        Err(error) => {
            let _ =
                absd_user::cprintln!(start.console, "MEMORY STRESS ERROR code={}", error.code());
            return Err("memory-stress");
        }
    }
    let memory_ticks = absd_user::time() - memory_started;
    let memory_baseline = frame_stats().map_err(|_| "memory-baseline")?;
    match memory_case(start, MEMORY_OPS_IMAGE, 0, 0) {
        Ok(Outcome::Exited(0)) => {}
        Ok(_) => return Err("memory-ops-status"),
        Err(error) => {
            let _ = absd_user::cprintln!(start.console, "MEMORY OPS ERROR code={}", error.code());
            return Err("memory-ops");
        }
    }
    if !matches!(
        memory_case(start, MEMORY_FAULT_IMAGE, 0, 0).map_err(|_| "memory-fault")?,
        Outcome::Faulted { vector: 14, .. }
    ) {
        return Err("memory-fault-status");
    }
    if memory_case(start, MEMORY_OPS_IMAGE, 4, 0).map_err(|_| "memory-allocation-rollback")?
        != Outcome::Exited(0)
    {
        return Err("memory-allocation-rollback-status");
    }
    if memory_case(start, MEMORY_OPS_IMAGE, 5, 0).map_err(|_| "memory-anonymous-rollback")?
        != Outcome::Exited(0)
    {
        return Err("memory-anonymous-rollback-status");
    }
    for mode in [1, 2, 3] {
        if memory_case(start, MEMORY_OPS_IMAGE, mode, 0).map_err(|_| "memory-kill")?
            != Outcome::Killed
        {
            return Err("memory-kill-status");
        }
    }
    let after = frame_stats().map_err(|_| "final-frames")?;
    if after.allocated_frames != memory_baseline.allocated_frames {
        return Err("final-rollback");
    }
    absd_user::cprintln!(
        start.console,
        "DECLARED IMAGE NATIVE OK regions=9,16 rollback=exact tp=isolated tp_pairs=1024 tp_ticks={} tp_per_op={} memory_pairs=1024 memory_ticks={} memory_per_op={}",
        tp_ticks,
        tp_ticks / 2048,
        memory_ticks,
        memory_ticks / 2048
    )
    .map_err(|_| "print")?;
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    match run(&start) {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "DECLARED IMAGE FAILED stage={stage}");
            1
        }
    }
}
