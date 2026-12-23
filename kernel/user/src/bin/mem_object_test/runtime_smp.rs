use super::*;
use absd_user::child_guard::wait_probe;

const AGAIN: i64 = -11;
const SPIN: u64 = 20_000_000;
const CODE: [u8; 6] = [0xb8, 0x2a, 0, 0, 0, 0xc3];
const PATTERN: u64 = 0x4d45_534d_5055_0001;
const RX: u64 = absd_abi::executable::EXEC_PROT_READ | absd_abi::executable::EXEC_PROT_EXEC;

fn reply(peer: &Peer) -> Result<i64, &'static str> {
    let mut reply = [0u8; 8];
    if !read_exact(peer.replies, &mut reply) {
        return Err("runtime peer reply");
    }
    Ok(i64::from_le_bytes(reply))
}

fn enter(address: u64) -> u32 {
    unsafe {
        let function: extern "C" fn() -> u32 = core::mem::transmute(address as usize);
        function()
    }
}

pub fn peer(handle: u64, commands: Pipe, replies: Pipe) -> i32 {
    let mut base = 0u64;
    loop {
        let mut command = [0u8; 1];
        if !read_exact(commands, &mut command) {
            return 70;
        }
        let result = match command[0] {
            b'm' => {
                let mapped = mem::map(handle, request(0, 1, RW, 0, 0));
                super::runtime_memory_protocol::map_reply(mapped, &mut base)
            }
            b'p' => exec::protect(handle, base, 1, RX),
            b's' | super::runtime_memory_protocol::CUSTODIAN_SPIN => {
                if replies.write_all(&0i64.to_le_bytes()).is_err() {
                    return 74;
                }
                let mut observed = 0;
                if super::runtime_memory_protocol::completion_reply(command[0]) {
                    for _ in 0..SPIN {
                        observed = read_word(base + PAGE - 8);
                    }
                    observed as i64
                } else {
                    loop {
                        read_word(base + PAGE - 8);
                    }
                }
            }
            b'e' => {
                if replies.write_all(&0i64.to_le_bytes()).is_err() {
                    return 74;
                }
                let mut observed = 0;
                for _ in 0..SPIN {
                    observed = enter(base);
                }
                observed as i64
            }
            b't' => {
                if replies.write_all(&0i64.to_le_bytes()).is_err() {
                    return 74;
                }
                let value = read_word(base);
                return 72 + (value & 1) as i32;
            }
            b'x' => {
                let unmapped = mem::unmap(base, 1);
                let _ = replies.write_all(&unmapped.to_le_bytes());
                return if unmapped == 0 { 0 } else { 71 };
            }
            _ => return 73,
        };
        if super::runtime_memory_protocol::completion_reply(command[0])
            && replies.write_all(&result.to_le_bytes()).is_err()
        {
            return 74;
        }
    }
}

fn start_runtime_peer(memory: u64, console: &absd_user::Console) -> Result<Peer, &'static str> {
    let commands = Pipe::create().map_err(|_| "runtime command pipe")?;
    let replies = Pipe::create().map_err(|_| "runtime reply pipe")?;
    let marker = Pipe::create().map_err(|_| "runtime marker pipe")?;
    let child = spawn_many_copy(
        EXTERNAL_WORKLOAD,
        &super::runtime_memory_protocol::runtime_peer_copies(
            memory,
            commands.raw(),
            replies.raw(),
            marker.raw(),
            console.raw(),
        ),
    )
    .map_err(|_| "spawn runtime peer")?;
    let command_writer = duplicate(commands.raw(), RIGHT_WRITE).map_err(|_| "runtime commands")?;
    let reply_reader = duplicate(replies.raw(), RIGHT_READ).map_err(|_| "runtime replies")?;
    close(commands.raw()).map_err(|_| "runtime command close")?;
    close(replies.raw()).map_err(|_| "runtime reply close")?;
    close(marker.raw()).map_err(|_| "runtime marker close")?;
    Ok(Peer {
        child,
        commands: Pipe::from_raw(command_writer),
        replies: Pipe::from_raw(reply_reader),
    })
}

fn create_shared(out: &absd_user::Console) -> Result<(u64, u64, Peer), &'static str> {
    let memory = mem::create(1, MEM_SCOPE_CREATOR);
    if memory <= 0 {
        return Err("runtime create");
    }
    let memory = memory as u64;
    let base = mem::map(memory, request(0, 1, RW, 0, 0));
    if base <= 0 {
        return Err("runtime map");
    }
    let base = base as u64;
    unsafe { core::ptr::copy_nonoverlapping(CODE.as_ptr(), base as *mut u8, CODE.len()) };
    write_word(base + PAGE - 8, PATTERN);
    let peer = start_runtime_peer(memory, out)?;
    expect("runtime peer map", peer.ask(b'm')?, 0)?;
    Ok((memory, base, peer))
}

fn close_pipes(peers: &[Peer]) -> Result<(), &'static str> {
    for peer in peers {
        for pipe in [peer.commands, peer.replies] {
            close(pipe.raw()).map_err(|_| "runtime pipe close")?;
        }
    }
    Ok(())
}

fn wait_zero() -> Result<(), &'static str> {
    for _ in 0..50 {
        if mem::global().map_err(|_| "runtime global")? == [0, 0, 0] {
            return Ok(());
        }
        absd_user::sleep(2);
    }
    Err("runtime objects left")
}

fn finish(memory: u64, base: u64, peers: &[Peer]) -> Result<(), &'static str> {
    for peer in peers {
        expect("runtime peer unmap", peer.ask(b'x')?, 0)?;
        match wait(Some(peer.child)).map_err(|_| "runtime peer wait")? {
            Outcome::Exited(0) => {}
            _ => return Err("runtime peer outcome"),
        }
    }
    close_pipes(peers)?;
    expect("runtime manager unmap", mem::unmap(base, 1), 0)?;
    close(memory).map_err(|_| "runtime handle close")?;
    wait_zero()
}

fn scenario_one(out: &mut absd_user::Console) -> Result<(), &'static str> {
    let (memory, base, a) = create_shared(out)?;
    let b = start_runtime_peer(memory, out)?;
    expect("runtime second map", b.ask(b'm')?, 0)?;
    expect("runtime reader A", a.ask(b's')?, 0)?;
    expect("runtime reader B", b.ask(b's')?, 0)?;
    expect("runtime seal", exec::seal(memory), 0)?;
    expect("runtime RX", exec::protect(memory, base, 1, RX), 0)?;
    if enter(base) != 42 {
        return Err("runtime result");
    }
    expect("runtime reader A result", reply(&a)?, PATTERN as i64)?;
    expect("runtime reader B result", reply(&b)?, PATTERN as i64)?;
    let a_pid = absd_user::info(Some(a.child))
        .map_err(|_| "runtime reader A identity")?
        .pid;
    let b_pid = absd_user::info(Some(b.child))
        .map_err(|_| "runtime reader B identity")?
        .pid;
    let _ = writeln!(out, "RUNTIME S1 READER pid={a_pid}");
    let _ = writeln!(out, "RUNTIME S1 READER pid={b_pid}");
    let _ = writeln!(out, "RUNTIME S1 readers=2 result=42");
    finish(memory, base, &[a, b])?;
    let _ = writeln!(out, "RUNTIME S1 OK");
    Ok(())
}

fn scenario_two(out: &mut absd_user::Console) -> Result<(), &'static str> {
    let (memory, base, peer) = create_shared(out)?;
    expect("runtime seal", exec::seal(memory), 0)?;
    expect("runtime peer RX", peer.ask(b'p')?, 0)?;
    expect("runtime peer execute", peer.ask(b'e')?, 0)?;
    expect(
        "runtime revoke RX",
        mem::revoke(
            memory,
            RevokeRequest {
                scope: absd_abi::memory::MEM_REVOKE_ALL_OTHERS,
                pid: 0,
                incarnation: 0,
            },
        ),
        0,
    )?;
    match wait(Some(peer.child)).map_err(|_| "runtime RX wait")? {
        Outcome::Faulted { vector: 14, .. } => {}
        _ => return Err("runtime stale execution survived"),
    }
    let _ = writeln!(out, "RUNTIME S2 remote-rx-revoke fault=14");
    close_pipes(&[peer])?;
    expect("runtime manager unmap", mem::unmap(base, 1), 0)?;
    close(memory).map_err(|_| "runtime handle close")?;
    wait_zero()?;
    let _ = writeln!(out, "RUNTIME S2 OK");
    Ok(())
}

pub fn creator(commands: u64, replies: u64, go: Pipe, console: &absd_user::Console) -> i32 {
    let memory = mem::create(1, MEM_SCOPE_CREATOR);
    if memory <= 0 {
        return 80;
    }
    let memory = memory as u64;
    let base = mem::map(memory, request(0, 1, RW, 0, 0));
    if base <= 0 {
        return 81;
    }
    let base = base as u64;
    unsafe { core::ptr::copy_nonoverlapping(CODE.as_ptr(), base as *mut u8, CODE.len()) };
    write_word(base + PAGE - 8, PATTERN);
    if spawn_many_copy(
        EXTERNAL_WORKLOAD,
        &super::runtime_memory_protocol::runtime_mapper_copies(
            memory,
            commands,
            replies,
            go.raw(),
            console.raw(),
        ),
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

struct Creator {
    child: Child,
    mapper: Peer,
    go: Pipe,
}

fn start_creator(console: &absd_user::Console) -> Result<Creator, &'static str> {
    let commands = Pipe::create().map_err(|_| "creator command pipe")?;
    let replies = Pipe::create().map_err(|_| "creator reply pipe")?;
    let go = Pipe::create().map_err(|_| "creator go pipe")?;
    let marker = Pipe::create().map_err(|_| "creator marker pipe")?;
    let child = spawn_many_copy(
        EXTERNAL_WORKLOAD,
        &super::runtime_memory_protocol::creator_copies(
            commands.raw(),
            replies.raw(),
            go.raw(),
            console.raw(),
            marker.raw(),
        ),
    )
    .map_err(|_| "spawn runtime creator")?;
    let command_writer = duplicate(commands.raw(), RIGHT_WRITE).map_err(|_| "creator commands")?;
    let reply_reader = duplicate(replies.raw(), RIGHT_READ).map_err(|_| "creator replies")?;
    let go_writer = duplicate(go.raw(), RIGHT_WRITE).map_err(|_| "creator go")?;
    for pipe in [commands, replies, go, marker] {
        close(pipe.raw()).map_err(|_| "creator pipe close")?;
    }
    Ok(Creator {
        child,
        mapper: Peer {
            child,
            commands: Pipe::from_raw(command_writer),
            replies: Pipe::from_raw(reply_reader),
        },
        go: Pipe::from_raw(go_writer),
    })
}

fn creator_scenario(out: &mut absd_user::Console, scenario: u64) -> Result<(), &'static str> {
    let creator = start_creator(out)?;
    expect("creator peer map", creator.mapper.ask(b'm')?, 0)?;
    if scenario == 3 {
        expect(
            "creator peer spin",
            creator
                .mapper
                .ask(super::runtime_memory_protocol::CUSTODIAN_SPIN)?,
            0,
        )?;
    }
    creator.go.write_all(b"g").map_err(|_| "creator go write")?;
    if scenario == 4 {
        absd_user::sleep(2);
        expect("inactive touch", creator.mapper.ask(b't')?, 0)?;
    }
    match wait_probe(creator.child, 5_000).map_err(|_| "runtime creator wait or cleanup")? {
        Outcome::Exited(0) => {}
        _ => return Err("runtime creator outcome"),
    }
    let mut rest = [0u8; 8];
    match creator.mapper.replies.read_timeout(&mut rest, PATIENCE) {
        Ok(0) => {}
        _ => return Err("runtime mapper survived"),
    }
    wait_zero()?;
    if scenario == 3 {
        let _ = writeln!(out, "RUNTIME S3 custodian-exit frames=0");
    } else {
        let _ = writeln!(out, "RUNTIME S4 return-fence fault=14");
    }
    close(creator.mapper.commands.raw()).map_err(|_| "creator command close")?;
    close(creator.mapper.replies.raw()).map_err(|_| "creator reply close")?;
    close(creator.go.raw()).map_err(|_| "creator go close")?;
    let _ = writeln!(out, "RUNTIME S{} OK", scenario);
    Ok(())
}

fn scenario_five(out: &mut absd_user::Console) -> Result<(), &'static str> {
    let (memory, base, peer) = create_shared(out)?;
    expect("runtime missing reader", peer.ask(b's')?, 0)?;
    expect("runtime missing ACK", exec::seal(memory), AGAIN)?;
    if mem::global().map_err(|_| "runtime pending global")?[2] == 0 {
        return Err("runtime pending frames");
    }
    let _ = writeln!(out, "RUNTIME S5 pending");
    expect("runtime recovery", exec::seal(memory), 0)?;
    expect(
        "runtime recovered RX",
        exec::protect(memory, base, 1, RX),
        0,
    )?;
    if enter(base) != 42 {
        return Err("runtime recovered result");
    }
    expect("runtime recovered reader", reply(&peer)?, PATTERN as i64)?;
    let _ = writeln!(out, "RUNTIME S5 recovered result=42");
    finish(memory, base, &[peer])?;
    let _ = writeln!(out, "RUNTIME S5 OK");
    Ok(())
}

pub fn run(scenario: u64, mut out: absd_user::Console) -> Result<(), &'static str> {
    match scenario {
        1 => scenario_one(&mut out),
        2 => scenario_two(&mut out),
        3 | 4 => creator_scenario(&mut out, scenario),
        5 => scenario_five(&mut out),
        _ => Err("runtime scenario"),
    }
}
