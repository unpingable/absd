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
    COPY_PIECE, Iovec, ServiceState, SupervisedMemory, decode_iovecs, end_request, linux_reply,
    next_request, read_child, readv, signal_mask, snapshot_read, write_child, writev,
};
use absd_user::{
    Child, Error, MultiStart, Outcome, declared, foreign, frame_stats, time, timeout_before,
    wait_timeout,
};

absd_user::multi_entry!(main);

static IMAGE: &[u8] = include_bytes!(env!("ABSD_LINUX_L2_BUSYBOX"));
const BUILD_ID: [u8; 20] = [
    0x31, 0xc1, 0x46, 0xfe, 0x31, 0xab, 0x41, 0x75, 0xcd, 0xaa, 0xab, 0x21, 0xa6, 0x5e, 0x83, 0xed,
    0x7c, 0x66, 0xc9, 0x70,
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
        end: LOAD_BASE + 0x612000,
        initial_start: LOAD_BASE + 0x612000,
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

fn expected_events(mode: u64) -> u32 {
    const BRK: u32 = 1;
    const FIXED_RELEASE: u32 = 2;
    const BACK: u32 = 4;
    const RELEASE: u32 = 8;
    const READ: u32 = 16;
    const OUTPUT: u32 = 32;
    const OPEN: u32 = 64;
    const CLOSE: u32 = 128;
    const SEEK: u32 = 256;
    const WRITEV: u32 = 512;
    const GETCWD: u32 = 1024;
    const FCNTL: u32 = 2048;
    const IOCTL: u32 = 4096;
    const UNAME: u32 = 8192;
    match mode {
        0 => 0,
        1 => BRK | FIXED_RELEASE | BACK | RELEASE | OUTPUT,
        2 => OUTPUT | OPEN | CLOSE,
        3 => OUTPUT | OPEN,
        4 => BACK | RELEASE | READ | OUTPUT | OPEN | CLOSE,
        5 => BRK | FIXED_RELEASE | BACK | RELEASE | WRITEV | GETCWD | IOCTL | OUTPUT,
        6 => BRK | FIXED_RELEASE | BACK | RELEASE | READ | OPEN | CLOSE | WRITEV | IOCTL | OUTPUT,
        7 => {
            BRK | FIXED_RELEASE
                | BACK
                | RELEASE
                | READ
                | OPEN
                | CLOSE
                | SEEK
                | WRITEV
                | IOCTL
                | OUTPUT
        }
        8 => BRK | FIXED_RELEASE | BACK | RELEASE | READ | OPEN | CLOSE | WRITEV | IOCTL | OUTPUT,
        9 => OUTPUT,
        10 | 11 => WRITEV | IOCTL | OUTPUT,
        12 => WRITEV | FCNTL | IOCTL | OUTPUT,
        13 | 14 => UNAME | WRITEV | IOCTL | OUTPUT,
        _ => u32::MAX,
    }
}

fn finish(child: Child, events: u32, mode: u64, deadline: u64) -> Result<Outcome, Error> {
    let outcome = wait_timeout(Some(child), timeout_before(deadline)?);
    if events == expected_events(mode) {
        outcome
    } else {
        Err(Error::Invalid)
    }
}

fn run_child(start: &MultiStart<'_>, random: [u8; 16], mode: u64) -> Result<Outcome, Error> {
    let image = match absd_user::linux_elf::parse(IMAGE, &BUILD_ID) {
        Ok(image) => image,
        Err(error) => {
            let _ = absd_user::cprintln!(start.console, "L2 ELF ERROR {:?}", error);
            return Err(Error::Invalid);
        }
    };
    let args: &[&[u8]] = match mode {
        0 => &[b"true"],
        1 => &[b"echo", b"LINUX L2 OK"],
        2 | 4 => &[b"cat", b"granted.txt"],
        3 => &[b"cat", b"absd-fixture-does-not-exist"],
        5 => &[b"pwd"],
        6 => &[b"wc", b"-c", b"granted.txt"],
        7 => &[b"head", b"-n", b"1", b"granted.txt"],
        8 => &[b"sha256sum", b"granted.txt"],
        9 => &[b"basename", b"/one/two.txt"],
        10 => &[b"dirname", b"/one/two.txt"],
        11 => &[b"env"],
        12 => &[b"printf", b"L2 %s\\n", b"printf"],
        13 => &[b"uname"],
        14 => &[b"uname", b"-a"],
        _ => return Err(Error::Invalid),
    };
    let execfn = b"./busybox.static";
    let mut encoded = [0_u8; STACK_BYTES];
    let stack = absd_user::linux_stack::encode(
        &image,
        args,
        &[b"PATH=/usr/bin:/bin"],
        execfn,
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
            frame_budget: 325,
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
    let mut file_open = false;
    let mut file_fd = 0;
    let mut file_offset = 0_usize;
    let mut writable = absd_user::linux_file::WritableFile::new();
    let mut events = 0_u32;
    let mut mask = 0_u64;
    let mut service = ServiceState::new();
    let mut scratch = [0_u8; COPY_PIECE];
    loop {
        let request = match next_request(child, deadline) {
            Ok(request) => request,
            Err(Error::Timeout) => {
                return finish(child, events, mode, deadline);
            }
            Err(error) => return Err(error),
        };
        if matches!(request.number, 60 | 231) {
            end_request(child, &request)?;
            return finish(child, events, mode, deadline);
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
                    events |= 1;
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
                    events |= 2;
                    initial_break
                }
                9 if request.args[0] == 0
                    && request.args[1] != 0
                    && request.args[1] % 4096 == 0
                    && request.args[2] == 3
                    && request.args[3] == 0x22
                    && request.args[4] == u64::MAX
                    && request.args[5] == 0 =>
                {
                    if cfg!(absd_negative_full) && mode == 4 && request.args[1] == 65536 {
                        -22_i64 as u64
                    } else {
                        declared::mutate(
                            child,
                            &Mutation {
                                version: 1,
                                operation: REGION_MUTATION_BACK,
                                region_index: 7,
                                address: next_anonymous,
                                pages: request.args[1] / 4096,
                            },
                            request.request_id,
                        )?;
                        events |= 4;
                        let address = next_anonymous;
                        next_anonymous += request.args[1];
                        address
                    }
                }
                9 => -22_i64 as u64,
                11 if request.args[1] != 0 && request.args[1] % 4096 == 0 => {
                    declared::mutate(
                        child,
                        &Mutation {
                            version: 1,
                            operation: REGION_MUTATION_RELEASE,
                            region_index: 7,
                            address: request.args[0],
                            pages: request.args[1] / 4096,
                        },
                        request.request_id,
                    )?;
                    events |= 8;
                    0
                }
                11 => -22_i64 as u64,
                2 => {
                    let mut name = [0_u8; 32];
                    match read_child(&mut memory, request.args[0], &mut name) {
                        Err(error) => error as u64,
                        Ok(()) => {
                            let end = name
                                .iter()
                                .position(|byte| *byte == 0)
                                .unwrap_or(name.len());
                            events |= 64;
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
                        Ok(next) => {
                            events |= 256;
                            next
                        }
                        Err(error) => error as u64,
                    }
                }
                8 => -9_i64 as u64,
                3 if request.args[0] == file_fd as u64 && file_open => {
                    file_open = false;
                    events |= 128;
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
                        Ok(count) => {
                            events |= 16;
                            count
                        }
                        Err(error) => error as u64,
                    }
                }
                0 => -9_i64 as u64,
                40 if request.args[0] == 1
                    && request.args[1] == 3
                    && request.args[2] == 0
                    && file_open =>
                {
                    if mode == 4 {
                        -22_i64 as u64
                    } else {
                        let count = (request.args[3] as usize).min(scratch.len());
                        match absd_user::linux_file::sendfile(
                            file_open,
                            file_fd,
                            &mut file_offset,
                            &mut scratch[..count],
                            |bytes| {
                                start
                                    .console
                                    .write_once(bytes)
                                    .map_err(|error| error.code())
                            },
                        ) {
                            Ok(written) => {
                                events |= 32;
                                written as u64
                            }
                            Err(error) => error as u64,
                        }
                    }
                }
                40 => -38_i64 as u64,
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
                102 | 104 => 1000,
                105 | 106 if request.args[0] == 1000 => 0,
                105 | 106 => -1_i64 as u64,
                218 => 1,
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
                        Ok(count) => {
                            events |= 32;
                            count
                        }
                        Err(error) => error as u64,
                    }
                }
                1 if matches!(request.args[0], 1 | 2) => {
                    if mode == 4 && request.args[0] == 1 {
                        -28_i64 as u64
                    } else {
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
                            Ok(count) => {
                                events |= 32;
                                count
                            }
                            Err(error) => error as u64,
                        }
                    }
                }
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
                                Ok(count) => {
                                    events |= 16;
                                    count
                                }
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
                                Ok(count) => {
                                    events |= 32 | 512;
                                    count
                                }
                                Err(error) => error as u64,
                            }
                        }
                    }
                }
                20 if !matches!(request.args[0], 1 | 2) => -9_i64 as u64,
                20 => {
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
                                Ok(count) => {
                                    events |= 32 | 512;
                                    count
                                }
                                Err(error) => error as u64,
                            }
                        }
                    }
                }
                72 if !matches!(request.args[0], 1 | 2) => -9_i64 as u64,
                72 if request.args[1] == 3 => {
                    events |= 2048;
                    0x8001
                }
                72 => -22_i64 as u64,
                16 if !matches!(request.args[0], 1 | 2) => -9_i64 as u64,
                16 if request.args[1] == 0x5413 => {
                    events |= 4096;
                    -25_i64 as u64
                }
                16 => -25_i64 as u64,
                63 => {
                    let record = absd_user::linux_syscalls::utsname();
                    match write_child(&mut memory, request.args[0], &record) {
                        Ok(()) => {
                            events |= 8192;
                            0
                        }
                        Err(error) => error as u64,
                    }
                }
                79 => {
                    let mut cwd = [0_u8; 2];
                    match absd_user::linux_syscalls::root_getcwd(request.args[1], &mut cwd)
                        .and_then(|count| {
                            write_child(&mut memory, request.args[0], &cwd)?;
                            Ok(count)
                        }) {
                        Ok(count) => {
                            events |= 1024;
                            count as u64
                        }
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

fn run(start: &MultiStart<'_>) -> Result<(), &'static str> {
    // One draw per child: no AT_RANDOM word is reused by this launcher.
    let mut children = absd_user::random::ChildRandom::new();
    if children.next_child().is_err() {
        absd_user::cprintln!(start.console, "MUSL RDRAND REFUSED").map_err(|_| "print")?;
        return Ok(());
    }
    declared::probes().map_err(|_| "probes")?;
    for mode in 0..15 {
        let expected = if matches!(mode, 3 | 4) { 1 } else { 0 };
        let random = children.next_child().map_err(|_| "random")?;
        match run_child(start, random, mode) {
            Ok(Outcome::Exited(status)) if status == expected => {}
            Ok(outcome) => {
                let _ = absd_user::cprintln!(
                    start.console,
                    "L2 WARMUP STATUS mode={} {:?}",
                    mode,
                    outcome
                );
                return Err("warmup-status");
            }
            Err(error) => {
                let _ = absd_user::cprintln!(
                    start.console,
                    "L2 WARMUP ERROR mode={} code={}",
                    mode,
                    error.code()
                );
                return Err("warmup");
            }
        }
    }
    for mode in 0..16 {
        let actual_mode = if mode == 15 { 2 } else { mode };
        let expected = if matches!(actual_mode, 3 | 4) { 1 } else { 0 };
        let baseline = frame_stats().map_err(|_| "baseline")?.allocated_frames;
        let random = children.next_child().map_err(|_| "random")?;
        if run_child(start, random, actual_mode).map_err(|_| "child")? != Outcome::Exited(expected)
        {
            return Err("child-status");
        }
        if frame_stats().map_err(|_| "frames")?.allocated_frames != baseline {
            return Err("rollback");
        }
        let message = match mode {
            0 => "LINUX L2 TRUE OK",
            1 => "LINUX L2 ECHO OK",
            2 => "LINUX L2 CAT OK",
            3 => "LINUX L2 CAT MISSING OK",
            4 => "LINUX L2 CAT FULL OK",
            5 => "LINUX L2 PWD OK",
            6 => "LINUX L2 WC OK",
            7 => "LINUX L2 HEAD OK",
            8 => "LINUX L2 SHA256SUM OK",
            9 => "LINUX L2 BASENAME OK",
            10 => "LINUX L2 DIRNAME OK",
            11 => "LINUX L2 ENV OK",
            12 => "LINUX L2 PRINTF OK",
            13 => "LINUX L2 UNAME OK",
            14 => "LINUX L2 UNAME ALL OK",
            _ => "LINUX L2 CAT AGAIN OK",
        };
        absd_user::cprintln!(start.console, "{message}").map_err(|_| "print")?;
    }
    Ok(())
}

fn main(start: MultiStart<'_>) -> i32 {
    match run(&start) {
        Ok(()) => 0,
        Err(stage) => {
            let _ = absd_user::cprintln!(start.console, "LINUX L2 FAILED stage={stage}");
            1
        }
    }
}
