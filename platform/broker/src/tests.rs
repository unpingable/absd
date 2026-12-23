//! Host tests: every startup-record refusal the parser names, request and
//! reply round trips, and reply demultiplexing across slots and fragments.

use std::vec::Vec;

use super::*;

fn record(roles: &[(u8, u8)], args: &[&[u8]]) -> Vec<u8> {
    let mut bytes = STARTUP_MAGIC.to_vec();
    bytes.extend_from_slice(&(roles.len() as u16).to_le_bytes());
    for &(role, index) in roles {
        bytes.push(role);
        bytes.push(index);
    }
    bytes.extend_from_slice(&(args.len() as u16).to_le_bytes());
    for arg in args {
        bytes.extend_from_slice(&(arg.len() as u16).to_le_bytes());
        bytes.extend_from_slice(arg);
    }
    bytes
}

/// The worker vector of the specification with `k` slots:
/// [startup, input, block, step, request, reply, k x (in, out, err), console].
fn worker_roles(k: u8) -> Vec<(u8, u8)> {
    let mut roles = std::vec![
        (role::STDIN, 1),
        (role::BLOCK, 2),
        (role::STEP, 3),
        (role::REQUEST, 4),
        (role::REPLY, 5),
    ];
    for slot in 0..k {
        roles.push((role::SLOT_STDIN, 6 + 3 * slot));
        roles.push((role::SLOT_STDOUT, 7 + 3 * slot));
        roles.push((role::SLOT_STDERR, 8 + 3 * slot));
    }
    roles
}

#[test]
fn worker_record_parses() {
    let bytes = record(&worker_roles(8), &[]);
    let startup = parse_startup(&bytes, 6 + 24 + 1).unwrap();
    assert_eq!(startup.stdin, Some(1));
    assert_eq!(startup.block, Some(2));
    assert_eq!(startup.step, Some(3));
    assert_eq!(startup.request, Some(4));
    assert_eq!(startup.reply, Some(5));
    assert_eq!(startup.stderr, None);
    assert_eq!(startup.slot_count, 8);
    assert_eq!(startup.slots[7], SlotIndexes { stdin: 27, stdout: 28, stderr: 29 });
    assert_eq!(startup.argc, 0);
    assert_eq!(startup.args().count(), 0);
}

#[test]
fn child_record_parses_with_argv() {
    // [startup, stdin, stderr, block, console]
    let bytes = record(
        &[(role::STDIN, 1), (role::STDERR, 2), (role::BLOCK, 3)],
        &[b"7", b"", b"two words"],
    );
    let startup = parse_startup(&bytes, 5).unwrap();
    assert_eq!(startup.stderr, Some(2));
    assert_eq!(startup.slot_count, 0);
    let args: Vec<&[u8]> = startup.args().collect();
    assert_eq!(args, [&b"7"[..], b"", b"two words"]);
}

#[test]
fn child_record_with_stdout_role() {
    // [startup, stdin, stdout, stderr, console]: the stdout role names the
    // pipe the console already is.
    let bytes = record(&[(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3)], &[b"x"]);
    let startup = parse_startup(&bytes, 5).unwrap();
    assert_eq!(startup.stdout, Some(2));
    assert_eq!(startup.stderr, Some(3));
    assert!(parse_startup(&record(&[(role::STDOUT, 1), (role::STDOUT, 2), (role::STDERR, 3)], &[]), 5).is_err());
}

fn with_env(mut bytes: Vec<u8>, entries: &[&[u8]]) -> Vec<u8> {
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for entry in entries {
        bytes.extend_from_slice(&(entry.len() as u16).to_le_bytes());
        bytes.extend_from_slice(entry);
    }
    bytes
}

#[test]
fn environment_section() {
    let roles = [(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3)];
    let base = record(&roles, &[b"a"]);
    assert_eq!(parse_startup(&base, 5).unwrap().env().count(), 0);
    let bytes = with_env(base.clone(), &[b"PULSE_LOAD_SUPPORT_CONFIG=/etc/p.toml", b"EMPTY=", b"EQ=a=b"]);
    let startup = parse_startup(&bytes, 5).unwrap();
    let env: Vec<(&[u8], &[u8])> = startup.env().map(split_env).collect();
    assert_eq!(env, [
        (&b"PULSE_LOAD_SUPPORT_CONFIG"[..], &b"/etc/p.toml"[..]),
        (b"EMPTY", b""),
        (b"EQ", b"a=b"),
    ]);
    assert_eq!(startup.args().collect::<Vec<_>>(), [&b"a"[..]]);
    // An empty section is fine; a truncated count is not.
    assert!(parse_startup(&with_env(base.clone(), &[]), 5).is_ok());
    let mut half = base.clone();
    half.push(0);
    assert!(parse_startup(&half, 5).is_err());
    for bad in [&b"NOEQUALS"[..], b"=value", b"K=\0", b""] {
        assert!(parse_startup(&with_env(base.clone(), &[bad]), 5).is_err(), "{bad:?}");
    }
    assert!(parse_startup(&with_env(base.clone(), &[b"K=1", b"K=2"]), 5).is_err());
    let long = [b'x'; MAX_ENV_ENTRY + 1];
    let mut entry = b"K=".to_vec();
    entry.extend_from_slice(&long[..MAX_ENV_ENTRY - 2]);
    assert!(parse_startup(&with_env(base.clone(), &[&entry]), 5).is_ok());
    entry.push(b'x');
    assert!(parse_startup(&with_env(base.clone(), &[&entry]), 5).is_err());
    let keys: Vec<Vec<u8>> = (0..33).map(|i| std::format!("K{i}=v").into_bytes()).collect();
    let refs: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
    assert!(parse_startup(&with_env(base.clone(), &refs[..32]), 5).is_ok());
    assert!(parse_startup(&with_env(base.clone(), &refs), 5).is_err());
    let mut trailing = with_env(base, &[b"K=v"]);
    trailing.push(0);
    assert!(parse_startup(&trailing, 5).is_err());
}

#[test]
fn slot_roles_may_interleave_but_pair_in_order() {
    let roles = [
        (role::STDIN, 1),
        (role::REQUEST, 2),
        (role::REPLY, 3),
        (role::SLOT_STDERR, 4),
        (role::SLOT_STDIN, 5),
        (role::SLOT_STDOUT, 6),
        (role::SLOT_STDIN, 7),
        (role::SLOT_STDOUT, 8),
        (role::SLOT_STDERR, 9),
    ];
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 11).unwrap();
    assert_eq!(startup.slots[0], SlotIndexes { stdin: 5, stdout: 6, stderr: 4 });
    assert_eq!(startup.slots[1], SlotIndexes { stdin: 7, stdout: 8, stderr: 9 });
}

#[test]
fn record_refusals() {
    let good = [(role::STDIN, 1), (role::STDERR, 2), (role::BLOCK, 3)];
    assert!(parse_startup(&record(&good, &[]), 5).is_ok());
    // Too few handles for the record shape.
    assert!(parse_startup(&record(&good[..2], &[]), 4).is_err());
    // Wrong magic, truncated, trailing.
    let mut bytes = record(&good, &[]);
    bytes[7] = b'2';
    assert!(parse_startup(&bytes, 5).is_err());
    let bytes = record(&good, &[b"abc"]);
    for cut in 0..bytes.len() {
        assert!(parse_startup(&bytes[..cut], 5).is_err(), "cut {cut}");
    }
    let mut bytes = record(&good, &[]);
    bytes.push(0);
    assert!(parse_startup(&bytes, 5).is_err());
    // Index 0 (startup), the console, out of range, duplicate index.
    assert!(parse_startup(&record(&[(role::STDIN, 0), (role::STDERR, 2), (role::BLOCK, 3)], &[]), 5).is_err());
    assert!(parse_startup(&record(&[(role::STDIN, 1), (role::STDERR, 2), (role::BLOCK, 4)], &[]), 5).is_err());
    assert!(parse_startup(&record(&[(role::STDIN, 1), (role::STDERR, 2), (role::BLOCK, 9)], &[]), 5).is_err());
    assert!(parse_startup(&record(&[(role::STDIN, 1), (role::STDERR, 1), (role::BLOCK, 3)], &[]), 5).is_err());
    // A position left unnamed.
    assert!(parse_startup(&record(&good[..2], &[]), 5).is_err());
    // Unknown roles.
    for unknown in [0u8, 13, 255] {
        assert!(parse_startup(&record(&[(role::STDIN, 1), (unknown, 2), (role::BLOCK, 3)], &[]), 5).is_err());
    }
    // The NIC, with or without a broker channel, at most once.
    let nic = [(role::STDIN, 1), (role::BLOCK, 2), (role::STEP, 3), (role::NIC, 4)];
    let bytes = record(&nic, &[]);
    let startup = parse_startup(&bytes, 6).unwrap();
    assert_eq!((startup.nic, startup.request, startup.slot_count), (Some(4), None, 0));
    let mut roles = worker_roles(1);
    roles.push((role::NIC, 9));
    assert_eq!(parse_startup(&record(&roles, &[]), 11).unwrap().nic, Some(9));
    assert!(parse_startup(&record(&[(role::NIC, 1), (role::NIC, 2), (role::BLOCK, 3)], &[]), 5).is_err());
    assert_eq!(parse_startup(&record(&good, &[]), 5).unwrap().nic, None);
    // The machine handle, at most once.
    let machine = [(role::STDIN, 1), (role::BLOCK, 2), (role::STEP, 3), (role::MACHINE, 4)];
    assert_eq!(parse_startup(&record(&machine, &[]), 6).unwrap().machine, Some(4));
    assert_eq!(parse_startup(&record(&good, &[]), 5).unwrap().machine, None);
    assert!(parse_startup(&record(&[(role::MACHINE, 1), (role::MACHINE, 2), (role::BLOCK, 3)], &[]), 5).is_err());
    // A single role twice.
    assert!(parse_startup(&record(&[(role::STDIN, 1), (role::STDIN, 2), (role::BLOCK, 3)], &[]), 5).is_err());
    // Request without reply, and slots without the channel.
    assert!(parse_startup(&record(&[(role::STDIN, 1), (role::REQUEST, 2), (role::BLOCK, 3)], &[]), 5).is_err());
    let slots_only = [(role::SLOT_STDIN, 1), (role::SLOT_STDOUT, 2), (role::SLOT_STDERR, 3)];
    assert!(parse_startup(&record(&slots_only, &[]), 5).is_err());
    // Incomplete triple.
    let mut roles = worker_roles(2);
    roles.pop();
    assert!(parse_startup(&record(&roles, &[]), 6 + 6).is_err());
    // More than K slots.
    assert!(parse_startup(&record(&worker_roles(9), &[]), 6 + 27 + 1).is_err());
    // argc bound, NUL inside an argument, short argument.
    let many: Vec<&[u8]> = (0..33).map(|_| &b"x"[..]).collect();
    assert!(parse_startup(&record(&good, &many[..32]), 5).is_ok());
    assert!(parse_startup(&record(&good, &many), 5).is_err());
    assert!(parse_startup(&record(&good, &[b"a\0b"]), 5).is_err());
    let mut bytes = record(&good, &[b"abc"]);
    let at = bytes.len() - 5;
    bytes[at] = 4;
    assert!(parse_startup(&bytes, 5).is_err());
    // Oversized record.
    let mut bytes = record(&good, &[]);
    bytes.resize(MAX_STARTUP + 1, 0);
    assert!(parse_startup(&bytes, 5).is_err());
}

#[test]
fn request_round_trip_and_bounds() {
    let mut out = [0u8; MAX_REQUEST];
    let args: [&[u8]; 2] = [b"--config", b"/etc/x"];
    let length = encode_request(3, b"/owners/nq", args, &mut out).unwrap();
    let request = decode_request(&out[..length]).unwrap();
    assert_eq!(request.slot, 3);
    assert_eq!(request.path, b"/owners/nq");
    assert_eq!(request.args().collect::<Vec<_>>(), args);
    assert_eq!(&out[..10], b"ABSDBR01\x01\x03");

    let empty: [&[u8]; 0] = [];
    assert_eq!(encode_request(0, b"", empty, &mut out), Err(RequestError::Invalid));
    assert_eq!(encode_request(0, b"a\0", empty, &mut out), Err(RequestError::Invalid));
    assert_eq!(encode_request(0, b"a", [&b"\0"[..]], &mut out), Err(RequestError::Invalid));
    let many: Vec<&[u8]> = (0..33).map(|_| &b"x"[..]).collect();
    assert!(encode_request(0, b"a", many[..32].iter().copied(), &mut out).is_ok());
    assert_eq!(
        encode_request(0, b"a", many.iter().copied(), &mut out),
        Err(RequestError::TooManyArguments)
    );
    let big = [b'x'; 2100];
    assert_eq!(
        encode_request(0, b"a", [&big[..], &big[..]], &mut out),
        Err(RequestError::TooLarge)
    );
    // Exactly 4096 bytes is accepted: 8 + 2 + (2 + 1) + 2 + (2 + n) = 4096.
    let n = MAX_REQUEST - 17;
    let exact = std::vec![b'y'; n];
    assert_eq!(encode_request(0, b"a", [&exact[..]], &mut out), Ok(MAX_REQUEST));
    let mut small = [0u8; 16];
    assert_eq!(encode_request(0, b"abc", empty, &mut small), Err(RequestError::TooLarge));

    let length = encode_request(1, b"p", empty, &mut out).unwrap();
    let mut trailing = out[..length].to_vec();
    trailing.push(0);
    assert!(decode_request(&trailing).is_err());
}

#[test]
fn reply_codec() {
    let reply = Reply { kind: reply::EXITED, slot: 2, code: 0, value: (-1006i64) as u64 };
    let bytes = encode_reply(reply);
    assert_eq!(decode_reply(&bytes), Ok(reply));
    let mut bad = bytes;
    bad[10] = 1;
    assert!(decode_reply(&bad).is_err());
    let mut bad = bytes;
    bad[8] = 4;
    assert!(decode_reply(&bad).is_err());
    let mut bad = bytes;
    bad[0] = b'X';
    assert!(decode_reply(&bad).is_err());
}

fn frame(kind: u8, slot: u8, code: u32, value: u64) -> [u8; REPLY_BYTES] {
    encode_reply(Reply { kind, slot, code, value })
}

#[test]
fn book_demultiplexes_interleaved_fragmented_replies() {
    let mut book = Book::new(3);
    assert_eq!(book.next_unspent(), Some(0));
    book.mark_requested(0).unwrap();
    assert_eq!(book.take_spawn(0), Ok(None));
    let mut stream = Vec::new();
    stream.extend_from_slice(&frame(reply::STARTED, 0, 0, 40));
    book.feed(&stream[..5]).unwrap();
    assert_eq!(book.take_spawn(0), Ok(None));
    book.feed(&stream[5..]).unwrap();
    assert_eq!(book.take_spawn(0), Ok(Some(Ok(40))));
    assert_eq!(book.next_unspent(), Some(1));

    book.mark_requested(1).unwrap();
    let mut stream = Vec::new();
    stream.extend_from_slice(&frame(reply::STARTED, 1, 0, 41));
    stream.extend_from_slice(&frame(reply::EXITED, 1, 0, 7));
    stream.extend_from_slice(&frame(reply::EXITED, 0, 0, (-1i64) as u64));
    for byte in &stream {
        book.feed(core::slice::from_ref(byte)).unwrap();
    }
    assert_eq!(book.exit_value(0), Ok(Some(-1)));
    assert_eq!(book.exit_value(1), Ok(Some(7)));
    assert_eq!(book.take_spawn(1), Ok(Some(Ok(41))));
}

#[test]
fn book_refusal_spends_nothing_except_unavailable() {
    let mut book = Book::new(2);
    book.mark_requested(0).unwrap();
    book.feed(&frame(reply::REFUSED, 0, refusal::NOT_PERMITTED, 0)).unwrap();
    assert_eq!(book.take_spawn(0), Ok(Some(Err(refusal::NOT_PERMITTED))));
    assert_eq!(book.next_unspent(), Some(0));
    book.mark_requested(0).unwrap();
    book.feed(&frame(reply::REFUSED, 0, refusal::SLOT_UNAVAILABLE, 0)).unwrap();
    assert_eq!(book.take_spawn(0), Ok(Some(Err(refusal::SLOT_UNAVAILABLE))));
    assert_eq!(book.next_unspent(), Some(1));
    assert_eq!(book.mark_requested(0), Err(BookError::NotPending));
}

#[test]
fn book_poisons_on_contradiction() {
    let cases: [[u8; REPLY_BYTES]; 5] = [
        frame(reply::STARTED, 1, 0, 1),                // unrequested slot
        frame(reply::EXITED, 0, 0, 0),                 // exit before start
        frame(reply::STARTED, 5, 0, 1),                // beyond the slots
        frame(reply::REFUSED, 0, 0, 0),                // refusal without a code
        *b"ABSDBP01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
    ];
    for (case, bytes) in cases.iter().enumerate() {
        let mut book = Book::new(2);
        book.mark_requested(0).unwrap();
        if case == 4 {
            // Well formed; then a second STARTED for the same slot.
            book.feed(bytes).unwrap();
            assert_eq!(book.feed(bytes), Err(BookError::Protocol), "case {case}");
        } else {
            assert_eq!(book.feed(bytes), Err(BookError::Protocol), "case {case}");
        }
        assert!(book.is_poisoned());
        assert_eq!(book.take_spawn(0), Err(BookError::Protocol));
        assert!(book.next_unspent().is_some());
        assert_eq!(book.mark_requested(1), Err(BookError::Protocol));
    }
}

fn with_cwd(mut bytes: Vec<u8>, cwd: &[u8]) -> Vec<u8> {
    bytes.extend_from_slice(&(cwd.len() as u16).to_le_bytes());
    bytes.extend_from_slice(cwd);
    bytes
}

#[test]
fn working_directory_section() {
    let roles = [(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3)];
    let base = with_env(record(&roles, &[b"a"]), &[b"K=v"]);
    assert_eq!(parse_startup(&base, 5).unwrap().cwd, b"");
    let bytes = with_cwd(base.clone(), b"/bin");
    let startup = parse_startup(&bytes, 5).unwrap();
    assert_eq!(startup.cwd, b"/bin");
    assert_eq!(startup.env().count(), 1);
    assert_eq!(parse_startup(&with_cwd(base.clone(), b"/"), 5).unwrap().cwd, b"/");
    for bad in [&b""[..], b"bin", b"/bin/", b"//", b"/a/./b", b"/a/../b", b"/a\0", b"/.."] {
        assert!(parse_startup(&with_cwd(base.clone(), bad), 5).is_err(), "{bad:?}");
    }
    let mut long = std::vec![b'/'];
    long.extend(std::iter::repeat_n(b'x', MAX_CWD - 1));
    assert!(parse_startup(&with_cwd(base.clone(), &long), 5).is_ok());
    long.push(b'x');
    assert!(parse_startup(&with_cwd(base.clone(), &long), 5).is_err());
    let mut trailing = with_cwd(base.clone(), b"/bin");
    trailing.push(0);
    assert!(parse_startup(&trailing, 5).is_err());
    // The program name follows the working directory.
    let named = with_cwd(with_cwd(base.clone(), b"/bin"), b"ls");
    assert_eq!(parse_startup(&named, 5).unwrap().name, b"ls");
    assert!(parse_startup(&with_cwd(with_cwd(base.clone(), b"/bin"), b""), 5).is_err());
    assert!(parse_startup(&with_cwd(with_cwd(base, b"/bin"), b"l\0s"), 5).is_err());
}

#[test]
fn filesystem_role() {
    // [startup, stdin, stdout, stderr, fs, console]
    let roles = [(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3), (role::FS, 4)];
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 6).unwrap();
    assert_eq!(startup.fs, Some(4));
    assert_eq!(startup.block, None);
    let both = [(role::STDIN, 1), (role::FS, 2), (role::BLOCK, 3)];
    assert!(parse_startup(&record(&both, &[]), 5).is_err());
    let twice = [(role::FS, 1), (role::FS, 2), (role::STDERR, 3)];
    assert!(parse_startup(&record(&twice, &[]), 5).is_err());
}

#[test]
fn encoded_startup_round_trips() {
    let roles = [(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3), (role::FS, 4)];
    let mut out = [0u8; MAX_STARTUP];
    let args: [&[u8]; 2] = [b"-l", b"two words"];
    let env: [&[u8]; 2] = [b"HOME=/", b"TERM=dumb"];
    let used = encode_startup(&roles, args, env, b"/bin", b"/bin/ls", 6, &mut out).unwrap();
    let startup = parse_startup(&out[..used], 6).unwrap();
    assert_eq!(startup.args().collect::<Vec<_>>(), args);
    assert_eq!(startup.env().collect::<Vec<_>>(), env);
    assert_eq!(startup.cwd, b"/bin");
    assert_eq!(startup.name, b"/bin/ls");
    assert_eq!(startup.fs, Some(4));
    assert_eq!(encode_startup(&roles, [], [], b"", b"ls", 6, &mut out), Err(RequestError::Invalid));
    // No working directory: the section is left out.
    let used = encode_startup(&roles, [], [], b"", b"", 6, &mut out).unwrap();
    assert_eq!(parse_startup(&out[..used], 6).unwrap().cwd, b"");
    // What a child would refuse is refused here.
    assert_eq!(encode_startup(&roles, [], [&b"NOEQUALS"[..]], b"", b"", 6, &mut out), Err(RequestError::Invalid));
    assert_eq!(encode_startup(&roles, [], [], b"relative", b"", 6, &mut out), Err(RequestError::Invalid));
    assert_eq!(encode_startup(&roles, [], [], b"/", b"", 5, &mut out), Err(RequestError::Invalid));
    assert_eq!(encode_startup(&roles, [&b"a\0"[..]], [], b"/", b"", 6, &mut out), Err(RequestError::Invalid));
    let many: Vec<&[u8]> = (0..33).map(|_| &b"x"[..]).collect();
    assert_eq!(encode_startup(&roles, many.iter().copied(), [], b"/", b"", 6, &mut out), Err(RequestError::TooManyArguments));
    let big = std::vec![b'x'; 3000];
    let three: [&[u8]; 3] = [&big, &big, &big];
    assert_eq!(encode_startup(&roles, three, [], b"/", b"", 6, &mut out), Err(RequestError::TooLarge));
}

#[test]
fn file_server_channels_pair_in_order() {
    // Server: [startup, block, (request, reply) x 3, console].
    let mut roles = std::vec![(role::BLOCK, 1)];
    for channel in 0..3u8 {
        roles.push((role::FS_REQUEST, 2 + 2 * channel));
        roles.push((role::FS_REPLY, 3 + 2 * channel));
    }
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 9).unwrap();
    assert_eq!(startup.channel_count, 3);
    assert_eq!(startup.channels[2], ChannelIndexes { request: 6, reply: 7 });
    assert_eq!(startup.block, Some(1));
    // Client: requests first, then replies; still paired by order.
    let roles = [
        (role::STDIN, 1),
        (role::FS_REQUEST, 2),
        (role::FS_REQUEST, 3),
        (role::FS_REPLY, 4),
        (role::FS_REPLY, 5),
    ];
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 7).unwrap();
    assert_eq!(startup.channels[0], ChannelIndexes { request: 2, reply: 4 });
    assert_eq!(startup.channels[1], ChannelIndexes { request: 3, reply: 5 });
    // An unpaired end, or a channel beside a read-only view, is refused.
    let unpaired = [(role::STDIN, 1), (role::FS_REQUEST, 2), (role::FS_REQUEST, 3), (role::FS_REPLY, 4)];
    assert!(parse_startup(&record(&unpaired, &[]), 6).is_err());
    let with_view = [(role::FS, 1), (role::FS_REQUEST, 2), (role::FS_REPLY, 3)];
    assert!(parse_startup(&record(&with_view, &[]), 5).is_err());
    // At most MAX_CHANNELS.
    let mut many = std::vec::Vec::new();
    for channel in 0..=MAX_CHANNELS as u8 {
        many.push((role::FS_REQUEST, 1 + 2 * channel));
        many.push((role::FS_REPLY, 2 + 2 * channel));
    }
    assert!(parse_startup(&record(&many, &[]), 2 * MAX_CHANNELS + 4).is_err());
}

#[test]
fn liveness_cell_role() {
    // A served sshd: [startup, stdin, step, nic, liveness, fs_request, fs_reply, console].
    let roles = [
        (role::STDIN, 1),
        (role::STEP, 2),
        (role::NIC, 3),
        (role::LIVENESS, 4),
        (role::FS_REQUEST, 5),
        (role::FS_REPLY, 6),
    ];
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 8).unwrap();
    assert_eq!(startup.liveness, Some(4));
    assert_eq!(startup.channel_count, 1);
    // Absent: none.
    let plain = record(&roles[..3], &[]);
    assert_eq!(parse_startup(&plain, 5).unwrap().liveness, None);
    // Twice is refused.
    let twice = [(role::STDIN, 1), (role::LIVENESS, 2), (role::LIVENESS, 3)];
    assert_eq!(parse_startup(&record(&twice, &[]), 5), Err(Malformed));
    // A role this parser does not know is refused, so a child older than
    // its parent fails closed instead of ignoring the handle.
    let unknown = [(role::STDIN, 1), (20, 2)];
    assert_eq!(parse_startup(&record(&unknown, &[]), 4), Err(Malformed));
}

#[test]
fn session_control_roles_come_together() {
    // A shell sshd started: [startup, stdin, stdout, stderr, events, requests, console].
    let roles = [
        (role::STDIN, 1),
        (role::STDOUT, 2),
        (role::STDERR, 3),
        (role::SESSION_EVENTS, 4),
        (role::SESSION_REQUESTS, 5),
    ];
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 7).unwrap();
    assert_eq!((startup.session_events, startup.session_requests), (Some(4), Some(5)));
    // Absent: neither.
    let plain = record(&roles[..3], &[]);
    let startup = parse_startup(&plain, 5).unwrap();
    assert_eq!((startup.session_events, startup.session_requests), (None, None));
    // One without the other, or either twice, is refused.
    assert!(parse_startup(&record(&roles[..4], &[]), 6).is_err());
    let lone = [(role::STDIN, 1), (role::SESSION_REQUESTS, 2)];
    assert!(parse_startup(&record(&lone, &[]), 4).is_err());
    let twice = [(role::SESSION_EVENTS, 1), (role::SESSION_EVENTS, 2), (role::SESSION_REQUESTS, 3)];
    assert!(parse_startup(&record(&twice, &[]), 5).is_err());
}

/// Writes the startup-record vectors the C kit's contract cites
/// (c/vectors/startup): the encoder's bytes and what a child must observe.
/// Does nothing unless `ABSD_EMIT_VECTORS` names the output directory.
#[test]
fn emit_startup_vectors() {
    use std::{format, string::String, vec};
    let Some(dir) = std::env::var_os("ABSD_EMIT_VECTORS") else { return };
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    fn json_string(bytes: &[u8]) -> String {
        let text = core::str::from_utf8(bytes).expect("vectors are UTF-8");
        let mut out = String::from("\"");
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
    fn json_list<'a>(items: impl Iterator<Item = &'a [u8]>) -> String {
        format!("[{}]", items.map(json_string).collect::<Vec<_>>().join(","))
    }
    // [startup, stdin, stdout, stderr, fs request, fs reply, console]: the
    // shell route's shape for a file-server client.
    let roles: &[(u8, u8)] =
        &[(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3), (role::FS_REQUEST, 4), (role::FS_REPLY, 5)];
    let handle_count = 7;
    let roles_json = format!(
        "[{}]",
        roles.iter().map(|(r, i)| format!("[{r},{i}]")).collect::<Vec<_>>().join(",")
    );
    type Case = (&'static str, Vec<Vec<u8>>, Vec<Vec<u8>>, &'static [u8], &'static [u8]);
    let mut cases: Vec<Case> = vec![
        ("empty", vec![], vec![], b"/", b"prog"),
        ("args", vec![b"a".to_vec(), b"b c".to_vec(), b"".to_vec()], vec![], b"/home/operator", b"c-args"),
        ("env", vec![], vec![b"K=V".to_vec(), b"EMPTY=".to_vec(), b"EQ=a=b".to_vec()], b"/tmp", b"c-args"),
        ("utf8", vec!["naïve".as_bytes().to_vec()], vec!["X=日本".as_bytes().to_vec()], b"/data", b"c-args"),
    ];
    // The largest record of 1024-byte arguments plus 32 one-character
    // environment entries the 8192-byte limit admits: add arguments until
    // the encoder refuses, keep the last count it accepted.
    let env32: Vec<Vec<u8>> = (0..32u8).map(|i| format!("{}=x", (b'A' + i) as char).into_bytes()).collect();
    let mut fitting = 0;
    loop {
        let args: Vec<Vec<u8>> = (0..=fitting).map(|i| vec![b'a' + i as u8; 1024]).collect();
        let mut out = vec![0u8; MAX_STARTUP];
        let encoded = encode_startup(
            roles,
            args.iter().map(|a| a.as_slice()),
            env32.iter().map(|e| e.as_slice()),
            b"/",
            b"c-args",
            handle_count,
            &mut out,
        );
        if encoded.is_err() {
            break;
        }
        fitting += 1;
    }
    assert_eq!(fitting, 7, "the record limit admits seven 1024-byte arguments with this environment");
    let args_fit: Vec<Vec<u8>> = (0..fitting).map(|i| vec![b'a' + i as u8; 1024]).collect();
    cases.push(("maximal-fitting", args_fit, env32, b"/", b"c-args"));
    for (name, args, env, cwd, prog) in &cases {
        let mut out = vec![0u8; MAX_STARTUP];
        let used = encode_startup(
            roles,
            args.iter().map(|a| a.as_slice()),
            env.iter().map(|e| e.as_slice()),
            cwd,
            prog,
            handle_count,
            &mut out,
        )
        .unwrap();
        // The bytes are a record a child accepts, and they parse back to the case.
        let parsed = parse_startup(&out[..used], handle_count).unwrap();
        assert!(parsed.args().eq(args.iter().map(|a| a.as_slice())), "{name}: argv bytes");
        assert!(parsed.env().eq(env.iter().map(|e| e.as_slice())), "{name}: env bytes");
        assert_eq!(parsed.cwd, *cwd, "{name}: cwd");
        assert_eq!(parsed.name, *prog, "{name}: name");
        assert_eq!((parsed.stdin, parsed.stdout, parsed.stderr), (Some(1), Some(2), Some(3)), "{name}: stdio roles");
        assert_eq!(parsed.channel_count, 1, "{name}: one file-server channel");
        std::fs::write(dir.join(format!("{name}.bin")), &out[..used]).unwrap();
        let argv = std::iter::once(*prog).chain(args.iter().map(|a| a.as_slice()));
        let json = format!(
            "{{\"handle_count\":{handle_count},\"roles\":{roles_json},\"argv\":{},\"env\":{},\"cwd\":{},\"name\":{},\"bytes\":{used},\"argc\":{},\"envc\":{}}}\n",
            json_list(argv),
            json_list(env.iter().map(|e| e.as_slice())),
            json_string(cwd),
            json_string(prog),
            args.len() + 1,
            env.len(),
        );
        std::fs::write(dir.join(format!("{name}.json")), json).unwrap();
    }
    // The maxima together (32 arguments and 32 environment entries of 1024
    // bytes) exceed MAX_STARTUP: the encoder refuses, and the vector records it.
    let args32: Vec<Vec<u8>> = (0..32).map(|_| vec![b'z'; 1024]).collect();
    let env32_full: Vec<Vec<u8>> = (0..32u8)
        .map(|i| {
            let mut entry = format!("K{i:02}=").into_bytes();
            entry.resize(1024, b'v');
            entry
        })
        .collect();
    let mut out = vec![0u8; MAX_STARTUP];
    let outcome = encode_startup(
        roles,
        args32.iter().map(|a| a.as_slice()),
        env32_full.iter().map(|e| e.as_slice()),
        b"/",
        b"c-args",
        handle_count,
        &mut out,
    );
    assert_eq!(outcome, Err(RequestError::TooLarge), "the record limit, not the counts, refuses it");
    let refused = outcome.is_err();
    std::fs::write(
        dir.join("maximal.json"),
        format!(
            "{{\"refused\":{refused},\"error\":\"TooLarge\",\"args\":32,\"arg_bytes\":1024,\"env\":32,\"env_bytes\":1024,\"reason\":\"32 arguments and 32 environment entries of 1024 bytes exceed MAX_STARTUP {MAX_STARTUP}\"}}\n"
        ),
    )
    .unwrap();
}

#[test]
fn experimental_playback_role_is_refused() {
    let bytes = record(&[(role::STDIN, 1), (role::STDOUT, 2), (0xf0, 3)], &[]);
    assert_eq!(parse_startup(&bytes, 5), Err(Malformed));
}

#[test]
fn terminal_metadata_role_is_single_and_optional() {
    let roles = [(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3), (role::TERMINAL, 4)];
    assert_eq!(parse_startup(&record(&roles, &[]), 6).unwrap().terminal, Some(4));
    assert_eq!(parse_startup(&record(&roles[..3], &[]), 5).unwrap().terminal, None);
    let duplicate = [(role::STDIN, 1), (role::TERMINAL, 2), (role::TERMINAL, 3)];
    assert_eq!(parse_startup(&record(&duplicate, &[]), 5), Err(Malformed));
    let mut encoded = [0; MAX_STARTUP];
    let len = encode_startup(&roles, [], [], b"/", b"terminal-size", 6, &mut encoded).unwrap();
    assert_eq!(parse_startup(&encoded[..len], 6).unwrap().terminal, Some(4));
}

#[test]
fn terminal_startup_shared_golden() {
    let bytes = include_bytes!("../fixtures/terminal-startup.bin");
    let startup = parse_startup(bytes, 6).unwrap();
    assert_eq!(startup.terminal, Some(4));
    assert_eq!(startup.cwd, b"/");
    assert_eq!(startup.name, b"terminal-size");
    let roles = [(1,1), (2,2), (3,3), (21,4)];
    let mut encoded = [0; MAX_STARTUP];
    let len = encode_startup(&roles, [], [], b"/", b"terminal-size", 6, &mut encoded).unwrap();
    assert_eq!(&encoded[..len], bytes);
}

#[test]
fn diagnostics_is_an_explicit_single_role_independent_of_stdout_console() {
    let roles=[(role::STDIN,1),(role::STDOUT,2),(role::STDERR,3),(role::DIAGNOSTICS,4)];
    let mut bytes=[0;MAX_STARTUP];
    let len=encode_startup(&roles,[],[],b"/",b"/bin/dmesg",6,&mut bytes).unwrap();
    let parsed=parse_startup(&bytes[..len],6).unwrap();
    assert_eq!(parsed.diagnostics,Some(4));
    assert_eq!(parsed.stdout,Some(2));
    let duplicated=[(role::STDIN,1),(role::STDOUT,2),(role::DIAGNOSTICS,3),(role::DIAGNOSTICS,4)];
    assert!(parse_startup(&record(&duplicated,&[]),6).is_err());
}

#[test]
fn maintenance_target_is_its_own_single_role_and_not_the_block_device() {
    // Init's inspector shape: stdin, the target, one file server channel, console.
    let roles = [(role::STDIN, 1), (role::MAINTENANCE_TARGET, 2), (role::FS_REQUEST, 3), (role::FS_REPLY, 4)];
    let bytes = record(&roles, &[]);
    let parsed = parse_startup(&bytes, 6).unwrap();
    assert_eq!(parsed.maintenance, Some(2));
    assert_eq!(parsed.block, None);
    assert_eq!(parsed.channel_count, 1);
    assert_eq!((parsed.channels[0].request, parsed.channels[0].reply), (3, 4));
    let duplicated = [(role::STDIN, 1), (role::MAINTENANCE_TARGET, 2), (role::MAINTENANCE_TARGET, 3)];
    assert!(parse_startup(&record(&duplicated, &[]), 5).is_err());
}

#[test]
fn diagnostics_startup_matches_kernel_encoder_golden() {
    let hex=include_str!("../../tests/fixtures/diagnostics-startup-v1.hex").trim();
    let bytes:std::vec::Vec<u8>=(0..hex.len()).step_by(2).map(|i|u8::from_str_radix(&hex[i..i+2],16).unwrap()).collect();
    let parsed=parse_startup(&bytes,6).unwrap();
    assert_eq!(parsed.diagnostics,Some(4));
    assert_eq!(parsed.stdout,Some(2));
}

#[test]
fn clock_owner_startup_is_single_explicit_and_matches_kernel_golden() {
    let hex = include_str!("../../tests/fixtures/clock-owner-startup-v1.hex").trim();
    let bytes: std::vec::Vec<u8> = (0..hex.len()).step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let startup = parse_startup(&bytes, 6).unwrap();
    assert_eq!(startup.clock_owner, Some(4));
    assert_eq!(startup.diagnostics, None);
    assert_eq!(parse_startup(&record(&[(role::STDIN,1),(role::STDOUT,2),(role::STDERR,3)], &[]), 5).unwrap().clock_owner, None);
    for roles in [
        [(role::STDIN,1),(role::CLOCK_OWNER,2),(role::CLOCK_OWNER,3)],
        [(role::STDIN,1),(role::CLOCK_OWNER,2),(role::STDOUT,2)],
        [(role::STDIN,1),(role::CLOCK_OWNER,6),(role::STDOUT,2)],
    ] {
        assert!(parse_startup(&record(&roles, &[]), 6).is_err());
    }
}

#[test]
fn local_terminal_is_explicit_unique_and_never_the_fallback_console() {
    let roles = [(role::STDIN, 1), (19, 2), (role::STEP, 3)];
    assert_eq!(parse_startup(&record(&roles, &[]), 5).unwrap().local_terminal, Some(2));
    let duplicate = [(19, 1), (19, 2), (role::STDIN, 3)];
    assert_eq!(parse_startup(&record(&duplicate, &[]), 5), Err(Malformed));
    assert_eq!(parse_startup(&record(&[(19, 2)], &[]), 3), Err(Malformed));
}

#[test]
fn local_terminal_shared_startup_vector() {
    let hex = include_str!("../vectors/local-terminal-startup.hex").trim();
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(&hex[at..at+2],16).unwrap()).collect();
    assert_eq!(bytes, record(&[(role::STDIN,1),(role::LOCAL_TERMINAL,2),(role::STEP,3)], &[]));
    let startup = parse_startup(&bytes, 5).unwrap();
    assert_eq!(startup.stdin, Some(1));
    assert_eq!(startup.local_terminal, Some(2));
    assert_eq!(startup.step, Some(3));
}

#[test]
fn twenty_fsd_channels_fit_the_unchanged_sixty_four_handle_startup_vector() {
    let mut roles=Vec::new();
    for channel in 0..20u8 {roles.push((role::FS_REQUEST,1+channel*2));roles.push((role::FS_REPLY,2+channel*2));}
    let encoded=record(&roles,&[]);
    let parsed=parse_startup(&encoded,42).unwrap();
    assert_eq!(parsed.channel_count,20);assert_eq!(parsed.channels.get(19).unwrap().reply,40);
    assert!(parse_startup(&record(&roles,&[]),65).is_err());
}

#[test]
fn keyboard_startup_pair_is_complete_distinct_and_restricted() {
    let good = [(1,1),(2,2),(3,3),(23,4),(24,5)];
    assert!(parse_startup(&record(&good, &[]), 7).is_ok());
    for bad in [std::vec![(1,1),(2,2),(3,3),(23,4)],
                std::vec![(1,1),(2,2),(3,3),(24,4)],
                std::vec![(1,1),(2,2),(3,3),(23,4),(23,5)],
                std::vec![(1,1),(2,2),(3,3),(23,4),(24,4)],
                std::vec![(1,1),(2,2),(3,3),(23,4),(25,5)]] {
        let count = if bad.len()==4 { 6 } else { 7 };
        assert!(parse_startup(&record(&bad,&[]),count).is_err(), "{bad:?}");
    }
}

#[test]
fn keyboard_startup_shared_golden() {
    let expected=include_bytes!("../../tests/fixtures/keyboard-startup.bin");
    let startup=parse_startup(expected,7).unwrap();
    assert_eq!(startup.foreground_events,Some(4));
    assert_eq!(startup.foreground_requests,Some(5));
    assert_eq!(startup.session_events,None);
    assert_eq!(startup.clock_owner,None);
    let mut encoded=[0;MAX_STARTUP];
    let n=encode_startup(&[(1,1),(2,2),(3,3),(role::FOREGROUND_EVENTS,4),(role::FOREGROUND_REQUESTS,5)],[],[],b"",b"",7,&mut encoded).unwrap();
    assert_eq!(&encoded[..n],expected);
}

#[test]
fn outcome_value_keeps_status_vector_and_killed() {
    use crate::outcome::{EXITED, FAULTED, KILLED, record, value};
    assert_eq!(value(&[EXITED, 0, 0, 0]), 0);
    assert_eq!(value(&[EXITED, 3, 0, 0]), 3);
    assert_eq!(value(&[EXITED, (-5i64) as u64, 0, 0]), -5);
    // A fault keeps its vector only: address and error are not in the value.
    assert_eq!(value(&[FAULTED, 14, 0x1000, 6]), -1014);
    assert_eq!(value(&[FAULTED, 0, 0x40_1000, 0]), -1000);
    assert_eq!(value(&[FAULTED, 0x24, 0x10, 0x9200_0046]), -1036);
    assert_eq!(value(&[KILLED, 0, 0, 0]), OUTCOME_KILLED);
    assert_eq!(value(&[9, 1, 2, 3]), OUTCOME_KILLED);
    assert_eq!(OUTCOME_FAULT_BASE - 6, -1006);
    // The broker's EXITED value back to a record: the vector survives, the
    // address and error read as zero.
    assert_eq!(record(-1006), [FAULTED, 6, 0, 0]);
    assert_eq!(record(-1000), [FAULTED, 0, 0, 0]);
    assert_eq!(record(-1), [KILLED, 0, 0, 0]);
    assert_eq!(record(0), [EXITED, 0, 0, 0]);
    assert_eq!(record(7), [EXITED, 7, 0, 0]);
    assert_eq!(record(-5), [EXITED, (-5i64) as u64, 0, 0]);
    let values = [0, 1, 7, 255, -5, -999, -1, -1000, -1014, -1036];
    for v in values.into_iter().chain([i32::MAX as i64]) {
        assert_eq!(value(&record(v)), v, "{v}");
    }
}

#[test]
fn network_request_channels_come_in_bounded_pairs() {
    let mut encoded = [0; MAX_STARTUP];
    let roles = [(1, 1), (2, 2), (3, 3), (role::NET_REQUESTS, 4), (role::NET_REPLIES, 5), (role::NET_REQUESTS, 6), (role::NET_REPLIES, 7)];
    let n = encode_startup(&roles, [], [], b"", b"", 9, &mut encoded).unwrap();
    let startup = parse_startup(&encoded[..n], 9).unwrap();
    assert_eq!(startup.net_count, 2);
    assert_eq!(startup.nets[0], NetIndexes { requests: 4, replies: 5 });
    assert_eq!(startup.nets[1], NetIndexes { requests: 6, replies: 7 });
    // An unpaired end, or a third pair, is refused.
    assert!(encode_startup(&[(1, 1), (2, 2), (3, 3), (role::NET_REQUESTS, 4)], [], [], b"", b"", 6, &mut encoded).is_err());
    let mut three = roles.to_vec();
    three.extend([(role::NET_REQUESTS, 8), (role::NET_REPLIES, 9)]);
    // The encoder refuses it too (it validates by parsing).
    assert!(encode_startup(&three, [], [], b"", b"", 11, &mut encoded).is_err());
    // None is the ordinary case.
    let n = encode_startup(&[(1, 1), (2, 2), (3, 3)], [], [], b"", b"", 5, &mut encoded).unwrap();
    assert_eq!(parse_startup(&encoded[..n], 5).unwrap().net_count, 0);
}

#[test]
fn service_control_channel_is_a_complete_unique_pair() {
    // Kernel user/src/broker.rs ROLE_SERVICE_REQUESTS/REPLIES (absd-coord #134).
    assert_eq!((role::SERVICE_REQUESTS, role::SERVICE_REPLIES), (28, 29));
    let roles = [(role::STDIN, 1), (role::SERVICE_REQUESTS, 2), (role::SERVICE_REPLIES, 3)];
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 5).unwrap();
    assert_eq!((startup.service_requests, startup.service_replies), (Some(2), Some(3)));
    let bytes = record(&[(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3)], &[]);
    let plain = parse_startup(&bytes, 5).unwrap();
    assert_eq!((plain.service_requests, plain.service_replies), (None, None));
    for roles in [
        [(role::STDIN, 1), (role::SERVICE_REQUESTS, 2), (role::STDOUT, 3)],
        [(role::STDIN, 1), (role::SERVICE_REPLIES, 2), (role::STDOUT, 3)],
        [(role::SERVICE_REQUESTS, 1), (role::SERVICE_REQUESTS, 2), (role::SERVICE_REPLIES, 3)],
        [(role::SERVICE_REQUESTS, 1), (role::SERVICE_REPLIES, 2), (role::SERVICE_REPLIES, 3)],
    ] {
        assert_eq!(parse_startup(&record(&roles, &[]), 5), Err(Malformed), "{roles:?}");
    }
}

#[test]
fn standby_control_pair_is_a_client_role_beside_its_own_channel() {
    // Kernel user/src/broker.rs ROLE_FS_STANDBY_REQUEST/REPLY.
    assert_eq!((role::FS_STANDBY_REQUEST, role::FS_STANDBY_REPLY), (30, 31));
    // sshd: [startup, stdin, fs_request, fs_reply, standby_request, standby_reply, console].
    let roles = [(role::STDIN, 1), (role::FS_REQUEST, 2), (role::FS_REPLY, 3), (role::FS_STANDBY_REQUEST, 4), (role::FS_STANDBY_REPLY, 5)];
    let bytes = record(&roles, &[]);
    let startup = parse_startup(&bytes, 7).unwrap();
    assert_eq!((startup.channel_count, startup.standby_request, startup.standby_reply), (1, Some(4), Some(5)));
    // Half a pair, a pair without an own channel, or beside a block device: refused.
    let half = [(role::STDIN, 1), (role::FS_REQUEST, 2), (role::FS_REPLY, 3), (role::FS_STANDBY_REQUEST, 4)];
    assert_eq!(parse_startup(&record(&half, &[]), 6), Err(Malformed));
    let alone = [(role::STDIN, 1), (role::FS_STANDBY_REQUEST, 2), (role::FS_STANDBY_REPLY, 3)];
    assert_eq!(parse_startup(&record(&alone, &[]), 5), Err(Malformed));
    let server = [(role::BLOCK, 1), (role::FS_REQUEST, 2), (role::FS_REPLY, 3), (role::FS_STANDBY_REQUEST, 4), (role::FS_STANDBY_REPLY, 5)];
    assert_eq!(parse_startup(&record(&server, &[]), 7), Err(Malformed));
    let twice = [(role::STDIN, 1), (role::FS_REQUEST, 2), (role::FS_REPLY, 3), (role::FS_STANDBY_REQUEST, 4), (role::FS_STANDBY_REPLY, 5), (role::FS_STANDBY_REPLY, 6)];
    assert_eq!(parse_startup(&record(&twice, &[]), 8), Err(Malformed));
}

/// The `role` module's constants as (name, number), parsed from this crate's
/// source, so that a role added later is covered without editing a list.
fn declared_roles(source: &str) -> Vec<(&str, u8)> {
    let start = source.find("pub mod role {").expect("role module");
    let end = start + source[start..].find("\n}\n").expect("role module end");
    source[start..end]
        .lines()
        .filter_map(|line| {
            let (name, value) = line.trim().strip_prefix("pub const ")?.split_once(": u8 = ")?;
            let value = value.strip_suffix(';')?;
            let number = match value.strip_prefix("0x") {
                Some(hex) => u8::from_str_radix(hex, 16).ok()?,
                None => value.parse().ok()?,
            };
            Some((name, number))
        })
        .collect()
}

fn shared_role_number<'a>(roles: &[(&'a str, u8)]) -> Option<(&'a str, &'a str, u8)> {
    roles.iter().enumerate().find_map(|(index, &(first, number))| {
        roles[index + 1..].iter().find(|&&(_, other)| other == number).map(|&(second, _)| (first, second, number))
    })
}

#[test]
fn every_startup_role_number_names_one_role() {
    // merge74: operator service control and the fsd standby pair had both
    // taken 28 and 29. The kernel's mirror, with parity against this
    // module, is its scripts/test-broker-roles.py.
    let source = include_str!("lib.rs");
    let roles = declared_roles(source);
    let module = &source[source.find("pub mod role {").unwrap()..];
    assert_eq!(roles.len(), module[..module.find("\n}\n").unwrap()].matches("pub const ").count(), "every role parsed");
    assert!(roles.contains(&("FS_STANDBY_REQUEST", role::FS_STANDBY_REQUEST)));
    // Keep the retired playback role out of the startup registry.
    assert!(roles.iter().all(|&(_, number)| number != 0xf0));
    assert_eq!(shared_role_number(&roles), None);
    // Negative control: the merge74 collision itself is refused.
    let collided =
        source.replacen("pub const FS_STANDBY_REQUEST: u8 = 30;", "pub const FS_STANDBY_REQUEST: u8 = 28;", 1);
    assert_ne!(collided, source);
    assert_eq!(shared_role_number(&declared_roles(&collided)), Some(("SERVICE_REQUESTS", "FS_STANDBY_REQUEST", 28)));
}

/// A managed graphics client: streams, one file server channel, the display,
/// the foreground pair and the terminal size cell, then the console.
fn graphics_roles() -> Vec<(u8, u8)> {
    std::vec![
        (role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3),
        (role::FS_REQUEST, 4), (role::FS_REPLY, 5), (role::DISPLAY, 6),
        (role::FOREGROUND_EVENTS, 7), (role::FOREGROUND_REQUESTS, 8), (role::TERMINAL, 9),
        (role::DIAGNOSTICS, 10),
    ]
}

fn graphics_admitted(roles: &[(u8, u8)]) -> bool {
    // The vector is the startup record, the roles' handles, then the console.
    let handles = 1 + roles.len() + 1;
    parse_startup(&record(roles, &[]), handles)
        .is_ok_and(|startup| startup.is_managed_graphics_client(handles))
}

#[test]
fn managed_graphics_client_admits_only_its_own_roles() {
    let base = graphics_roles();
    assert!(graphics_admitted(&base));
    // The terminal size cell and the read-only diagnostics are optional.
    assert!(graphics_admitted(&base[..8]));
    assert!(graphics_admitted(&base[..9]));
    let with = |extra: &[(u8, u8)]| {
        let mut roles = base.clone();
        roles.extend_from_slice(extra);
        roles
    };
    let refused = [
        ("network channel", with(&[(role::NET_REQUESTS, 11), (role::NET_REPLIES, 12)])),
        ("second file server channel", with(&[(role::FS_REQUEST, 11), (role::FS_REPLY, 12)])),
        ("session control", with(&[(role::SESSION_EVENTS, 11), (role::SESSION_REQUESTS, 12)])),
        ("maintenance target", with(&[(role::MAINTENANCE_TARGET, 11)])),
        ("clock owner", with(&[(role::CLOCK_OWNER, 11)])),
        ("network interface", with(&[(role::NIC, 11)])),
        ("machine", with(&[(role::MACHINE, 11)])),
    ];
    for (name, roles) in refused {
        // Each refusal comes from the role set, not from a malformed record.
        let handles = 1 + roles.len() + 1;
        let bytes = record(&roles, &[]);
        let startup = parse_startup(&bytes, handles);
        assert!(startup.is_ok(), "{name} must parse");
        assert!(!startup.unwrap().is_managed_graphics_client(handles), "{name} must be refused");
    }
    // A block view beside a channel is already a malformed record.
    assert!(!graphics_admitted(&with(&[(role::FS, 11)])));
    let without = |gone: u8| base.iter().copied().filter(|&(r, _)| r != gone).collect::<Vec<_>>();
    // Dropping a required role is also refused, so is an unmanaged launch.
    assert!(!graphics_admitted(&without(role::DISPLAY)));
    let mut no_channel: Vec<(u8, u8)> = base.iter().copied()
        .filter(|&(r, _)| r != role::FS_REQUEST && r != role::FS_REPLY).collect();
    for (_, index) in &mut no_channel[3..] { *index -= 2; }
    assert!(!graphics_admitted(&no_channel));
}
#[test]
fn transport_startup_is_closed_and_owner_keeps_console_choice() {
    let child = [(37,1),(38,2),(18,3)];
    assert!(parse_startup(&record(&child,&[]),5).is_ok());
    for extra in [1,4,12,13,15,19,20,22,28,32,35] {
        let mut roles=child.to_vec();
        roles.push((extra,4));
        assert!(parse_startup(&record(&roles,&[]),6).is_err());
    }
    for local in [false,true] {
        let mut owner=std::vec![(12,1),(13,2),(14,3),(18,4)];
        if local {owner.push((19,5));}
        let n=owner.len() as u8+1;
        assert!(parse_startup(&record(&owner,&[]),owner.len()+2).is_ok());
        owner.push((35,n));
        assert!(parse_startup(&record(&owner,&[]),owner.len()+2).is_err());
        owner.push((36,n+1));
        assert!(parse_startup(&record(&owner,&[]),owner.len()+2).is_ok());
    }
}
