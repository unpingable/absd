#![feature(restricted_std)]
//! Private #230 consumer. Install this exact ELF at PROBE before running
//! it as the admitted controller. This is not an ordinary shell policy.
use absd_runtime::{
    fsd::{self, ChildFs},
    process,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const PROBE: &str = "/home/operator/session-tree-probe";
const PARENT_BOUND: u64 = 1 << 34;
type Checked<T = ()> = Result<T, String>;

fn command(mode: &str) -> Command {
    let mut command = Command::new(PROBE);
    command.arg(mode).stdin(Stdio::null());
    command
}
fn root(mode: &str) -> Checked<Child> {
    // A controller with FSD must retain its own channel while the root runs.
    // Insufficient spares are a refusal, never a fallback to a shared lend.
    fsd::set_next_child(if fsd::active() {
        ChildFs::SpareOnly
    } else {
        ChildFs::Inherit
    });
    process::parent_bind_next_child();
    command(mode)
        .spawn()
        .map_err(|error| format!("root {mode}: {error}"))
}
fn successful(mut child: Child, label: &str) -> Checked {
    let status = child
        .wait()
        .map_err(|error| format!("wait {label}: {error}"))?;
    if !status.success() {
        return Err(format!("{label} ended {status}"));
    }
    Ok(())
}
fn prefix() -> Checked<(Vec<u8>, u64)> {
    let file = std::fs::File::open(PROBE).map_err(|error| format!("prefix open: {error}"))?;
    let length = file
        .metadata()
        .map_err(|error| format!("prefix metadata: {error}"))?
        .len();
    let mut prefix = Vec::new();
    file.take(8192)
        .read_to_end(&mut prefix)
        .map_err(|error| format!("prefix read: {error}"))?;
    if prefix.len() < 64 || &prefix[..4] != b"\x7fELF" {
        return Err("invalid fixture ELF prefix".into());
    }
    Ok((prefix, length))
}
unsafe fn syscall3(number: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let result: i64;
    unsafe {
        core::arch::asm!("int 0x80", inlateout("rax") number => result,
            in("rdi") a0, in("rsi") a1, in("rdx") a2,
            options(nostack, preserves_flags));
    }
    result
}
fn begin(prefix: &[u8], length: u64, flags: u64) -> i64 {
    let version = unsafe { syscall3(52, 0, 0, 0) };
    if version != 0x535047330001 {
        return if version < 0 { version } else { -38 };
    }
    // The raw capacity check needs a real Created/account record, not a
    // filesystem lease or any pre-admission pipe. Abort unexpected success.
    let request = [prefix.as_ptr() as u64, prefix.len() as u64, length, 1];
    unsafe { syscall3(52, request.as_ptr() as u64, flags | (1 << 37), 0) }
}
fn expect_begin(prefix: &[u8], length: u64, flags: u64, expected: i64) -> Checked {
    let result = begin(prefix, length, flags);
    if result > 0 {
        // Never publish an unexpectedly admitted reservation.
        let aborted = unsafe { syscall3(51, result as u64, 0, 0) };
        return Err(format!(
            "unexpected begin token={result} expected={expected} abort={aborted}"
        ));
    }
    if result != expected {
        return Err(format!("begin={result} expected={expected}"));
    }
    Ok(())
}
fn idle_child() -> Checked<Child> {
    // Only this idle leaf loses filesystem access. Its parent still needs
    // its own filesystem to read images for subsequent Command spawns.
    fsd::set_next_child(ChildFs::None);
    command("idle")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("idle spawn: {error}"))
}
fn stop(child: &mut Child) -> Checked {
    child
        .kill()
        .map_err(|error| format!("kill {}: {error}", child.id()))?;
    let pid = child.id() as u64;
    killed_record(pid, &rows()?)?;
    println!("BOUND PROBE KILL_TERMINAL pid={pid} state=killed");
    let status = child
        .wait()
        .map_err(|error| format!("reap {}: {error}", child.id()))?;
    if status.success() {
        return Err("killed idle leaf reported success".into());
    }
    Ok(())
}
fn ceiling(hold: bool) -> Checked {
    let (prefix, length) = prefix()?;
    // A bound caller may not reset or escape its account, even before full.
    let accounted = process::account_mode().map_err(|code| format!("account mode {code}"))?;
    expect_begin(
        &prefix,
        length,
        PARENT_BOUND,
        if accounted { -1 } else { -22 },
    )?;
    let mut children = Vec::new();
    for _ in 0..7 {
        children.push(idle_child()?);
    }
    // Valid raw construction attributes this refusal to kernel records,
    // before Command's startup plumbing could produce another refusal.
    expect_begin(&prefix, length, 0, -11)?;
    fsd::set_next_child(ChildFs::None);
    match command("idle")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Err(_) => {}
        Ok(mut child) => {
            let _ = stop(&mut child);
            return Err("ninth Command unexpectedly started".into());
        }
    }
    println!(
        "BOUND PROBE ceiling root={} occupied=8 raw=-11 command=refused",
        std::process::id()
    );
    if hold {
        println!("BOUND PROBE FULL_WAIT root={}", std::process::id());
        std::io::stdout()
            .flush()
            .map_err(|error| error.to_string())?;
        wait_go()?;
    }
    stop(&mut children[0])?;
    let mut replacement = idle_child()?;
    println!("BOUND PROBE replacement pid={}", replacement.id());
    stop(&mut replacement)?;
    for child in &mut children[1..] {
        stop(child)?;
    }
    println!("BOUND PROBE ceiling-clean root={}", std::process::id());
    Ok(())
}
fn nested() -> Checked {
    let mut child = command("nested-branch")
        .spawn()
        .map_err(|error| format!("nested child: {error}"))?;
    println!(
        "BOUND PROBE nested root={} child={}",
        std::process::id(),
        child.id()
    );
    let status = child
        .wait()
        .map_err(|error| format!("nested wait: {error}"))?;
    if !status.success() {
        return Err(format!("nested child {status}"));
    }
    Ok(())
}
fn branch() -> Checked {
    fsd::set_next_child(ChildFs::None);
    let child = command("leaf-exit")
        .spawn()
        .map_err(|error| format!("grandchild: {error}"))?;
    println!(
        "BOUND PROBE branch pid={} grandchild={}",
        std::process::id(),
        child.id()
    );
    successful(child, "grandchild")
}
struct Controlled {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Controlled {
    fn start(mode: &str) -> Checked<Self> {
        fsd::set_next_child(if fsd::active() {
            ChildFs::SpareOnly
        } else {
            ChildFs::Inherit
        });
        process::parent_bind_next_child();
        let mut child = command(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|error| format!("controlled {mode}: {error}"))?;
        let input = child.stdin.take().ok_or("missing control input")?;
        let output = BufReader::new(child.stdout.take().ok_or("missing control output")?);
        Ok(Self {
            child,
            input,
            output,
        })
    }
    fn ready(&mut self, kind: &str) -> Checked {
        let expected = format!("BOUND PROBE {kind} root={}", self.child.id());
        for _ in 0..32 {
            let mut line = String::new();
            if self
                .output
                .read_line(&mut line)
                .map_err(|error| error.to_string())?
                == 0
            {
                return Err(format!("EOF before {expected}"));
            }
            if line.len() > 4096 {
                return Err("oversized fixture marker".into());
            }
            print!("{line}");
            if line.trim_end() == expected {
                return Ok(());
            }
        }
        Err(format!("missing {expected}"))
    }
    fn go(&mut self) -> Checked {
        self.input
            .write_all(b"G")
            .map_err(|error| error.to_string())
    }
    fn finish(mut self) -> Checked {
        let mut tail = String::new();
        self.output
            .read_to_string(&mut tail)
            .map_err(|error| error.to_string())?;
        print!("{tail}");
        successful(self.child, "controlled root")
    }
}
fn wait_go() -> Checked {
    let mut byte = [0];
    std::io::stdin()
        .read_exact(&mut byte)
        .map_err(|error| error.to_string())?;
    if byte != *b"G" {
        return Err("invalid fixture control byte".into());
    }
    Ok(())
}
fn reserved_ceiling() -> Checked {
    println!("BOUND PROBE RESERVED root={}", std::process::id());
    std::io::stdout()
        .flush()
        .map_err(|error| error.to_string())?;
    wait_go()?;
    ceiling(false)
}
// Rows are individual snapshots. Stable fixture ancestry is retained until
// the root's kill/wait fence; this is not an atomic global snapshot claim.
#[derive(Clone, Copy)]
struct Row {
    pid: u64,
    parent: u64,
    state: u64,
    cpu: u64,
    epoch: u64,
}
fn killed_record(pid: u64, records: &[Row]) -> Checked {
    let terminal = records
        .iter()
        .find(|row| row.pid == pid)
        .ok_or("killed child's terminal record vanished before wait")?;
    if terminal.state != 7 || terminal.cpu != u64::MAX {
        return Err(format!(
            "kill pid={pid} state={} cpu={}",
            terminal.state, terminal.cpu
        ));
    }
    Ok(())
}
fn rows() -> Checked<Vec<Row>> {
    let capacity = absd_runtime::observation::capacity()
        .map_err(|code| format!("capacity unavailable {code}"))?;
    let mut result = Vec::new();
    for slot in 0..capacity.processes {
        let record = absd_runtime::observation::read(slot as u64)
            .map_err(|code| format!("row unavailable {code}"))?;
        let word = |at| absd_runtime::observation::word(&record, at);
        if word(1) != 1 || word(7) > 8 {
            return Err("unsupported process observation".into());
        }
        if word(7) != 0 {
            result.push(Row {
                pid: word(4),
                parent: word(5),
                state: word(7),
                cpu: word(12),
                epoch: word(13),
            });
        }
    }
    Ok(result)
}
fn subtree(root: u64) -> Checked<Vec<Row>> {
    let all = rows()?;
    Ok(all
        .iter()
        .copied()
        .filter(|row| {
            let mut pid = row.pid;
            for _ in 0..all.len() {
                if pid == root {
                    return true;
                }
                let Some(parent) = all.iter().find(|entry| entry.pid == pid) else {
                    break;
                };
                pid = parent.parent;
            }
            false
        })
        .collect())
}
fn two_accounts() -> Checked {
    let mut b = Controlled::start("reserved-ceiling")?;
    b.ready("RESERVED")?;
    let mut a = Controlled::start("full-wait-ceiling")?;
    a.ready("FULL_WAIT")?;
    if subtree(a.child.id() as u64)?.len() != 8 {
        return Err("A is not eight retained records".into());
    }
    b.go()?;
    b.finish()?;
    if subtree(a.child.id() as u64)?.len() != 8 {
        return Err("B changed A's retained account".into());
    }
    a.go()?;
    a.finish()?;
    println!("BOUND PROBE TWO ACCOUNTS OK");
    Ok(())
}
fn tree_root() -> Checked {
    let child = command("tree-branch")
        .arg(std::process::id().to_string())
        .spawn()
        .map_err(|error| format!("tree branch: {error}"))?;
    successful(child, "tree branch")
}
fn tree_branch() -> Checked {
    let root: u64 = std::env::args()
        .nth(2)
        .ok_or("missing tree root")?
        .parse()
        .map_err(|_| "invalid tree root")?;
    let _leaf = idle_child()?;
    // This is the only writer of a ready marker on this tree's output.
    writeln!(std::io::stdout(), "BOUND PROBE TREE_READY root={root}")
        .map_err(|error| error.to_string())?;
    std::io::stdout()
        .flush()
        .map_err(|error| error.to_string())?;
    loop {
        std::hint::spin_loop();
    }
}
fn tree_cycles() -> Checked {
    let mut b = Controlled::start("reserved-ceiling")?;
    b.ready("RESERVED")?;
    for cycle in 0..70 {
        let mut a = Controlled::start("tree-root")?;
        a.ready("TREE_READY")?;
        let root = a.child.id() as u64;
        let mut owned = None;
        for _ in 0..5000 {
            let members = subtree(root)?;
            if members.len() != 3 {
                return Err(format!("tree has {} records", members.len()));
            }
            let executing: Vec<_> = members
                .iter()
                .filter(|row| {
                    row.pid != root && row.state == 3 && row.cpu != u64::MAX && row.epoch != 0
                })
                .collect();
            if executing.len() == 2 && executing[0].cpu != executing[1].cpu {
                owned = Some(members);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let members = owned.ok_or("no observed pair of descendant CPU owners; requires admitted four/six-CPU operator placement")?;
        for row in &members {
            println!(
                "BOUND PROBE TREE_MEMBER cycle={cycle} pid={} parent={} cpu={} epoch={}",
                row.pid, row.parent, row.cpu, row.epoch
            );
        }
        stop(&mut a.child)?;
        let remaining = rows()?;
        if remaining
            .iter()
            .any(|row| members.iter().any(|old| old.pid == row.pid))
        {
            return Err("tree PID remains after successful root kill/wait".into());
        }
        if !remaining.iter().any(|row| row.pid == b.child.id() as u64) {
            return Err("unrelated reserved root disappeared".into());
        }
        drop(a);
        println!("BOUND PROBE TREE_RETIRED cycle={cycle} records=3");
    }
    b.go()?;
    b.finish()?;
    println!("BOUND PROBE TREE CYCLES OK count=70");
    Ok(())
}
const ACK_BYTES: usize = 768;
const UNCERTAIN: &[u8] = b"uncertain-extension";
fn effect_bytes(mode: &str, old: &[u8]) -> Checked<usize> {
    if !matches!(
        mode,
        "effect-partial-request" | "effect-partial-reply" | "effect-lost-write-reply"
    ) {
        return Err("unknown effect mode".into());
    }
    if old.len() < ACK_BYTES || old[..ACK_BYTES] != vec![b'A'; ACK_BYTES] {
        return Err("acknowledged bytes were lost or changed".into());
    }
    let suffix = &old[ACK_BYTES..];
    if suffix.len() > UNCERTAIN.len() || suffix != &UNCERTAIN[..suffix.len()] {
        return Err("recovered effect is outside the declared write prefix".into());
    }
    if mode != "effect-lost-write-reply" && !suffix.is_empty() {
        return Err("incomplete write/read-only request changed the file".into());
    }
    Ok(suffix.len())
}
fn rpc(frame: Vec<u8>) -> Checked<i64> {
    let (code, _) =
        fsd::request_on_within(0, frame, 10000).map_err(|code| format!("FSD transport={code}"))?;
    if code < 0 {
        return Err(format!("FSD reply={code}"));
    }
    Ok(code)
}
fn effect_writer(mode: &str) -> Checked {
    use absd_fsd::proto::{Frame, op};
    let pid = std::process::id();
    let directory = format!("/home/operator/absd-230-effect-{pid}");
    std::fs::create_dir(&directory).map_err(|error| format!("fresh effect directory: {error}"))?;
    let path = format!("{directory}/old");
    let handle = rpc(Frame::request(op::OPEN)
        .u32(3 | 8)
        .bytes(path.as_bytes())
        .finish())?;
    if handle <= 0 {
        return Err("invalid effect file handle".into());
    }
    let acknowledged = vec![b'A'; ACK_BYTES];
    if rpc(Frame::request(op::WRITE_AT)
        .u64(handle as u64)
        .u64(0)
        .bytes(&acknowledged)
        .finish())?
        != ACK_BYTES as i64
    {
        return Err("short acknowledged effect write".into());
    }
    if rpc(Frame::request(op::SYNC).u64(handle as u64).finish())? != 0 {
        return Err("acknowledged effect sync".into());
    }
    println!("BOUND PROBE FSD_ACK root={pid} bytes={ACK_BYTES}");
    let channels = fsd::channels();
    let &(request, reply) = channels.first().ok_or("missing effect channels")?;
    let sequence = ((pid as u64) << 32) | 0xf2300001;
    let frame = if mode == "effect-partial-reply" {
        Frame::request(op::READ_AT)
            .u64(handle as u64)
            .u64(0)
            .u32(ACK_BYTES as u32)
            .finish_seq(sequence)
    } else {
        Frame::request(op::WRITE_AT)
            .u64(handle as u64)
            .u64(ACK_BYTES as u64)
            .bytes(UNCERTAIN)
            .finish_seq(sequence)
    };
    let sent = if mode == "effect-partial-request" {
        &frame[..frame.len() - 1]
    } else {
        &frame[..]
    };
    let count = absd_runtime::write_within(request, sent, 10000)
        .map_err(|code| format!("effect write={code}"))?;
    if count != sent.len() {
        return Err("short controlled request prefix".into());
    }
    if mode == "effect-partial-reply" {
        let mut first = [0];
        let got = absd_runtime::read_within(reply, &mut first, 10000)
            .map_err(|code| format!("partial reply={code}"))?;
        if got != 1 {
            return Err("missing partial reply byte".into());
        }
    }
    // The second operation has no complete reply observed by this client.
    println!("BOUND PROBE FSD_READY root={pid}");
    std::io::stdout()
        .flush()
        .map_err(|error| error.to_string())?;
    loop {
        std::hint::spin_loop();
    }
}
fn active_spare() -> Checked<usize> {
    let mut found = None;
    for (index, &(request, reply)) in fsd::channels().iter().enumerate().skip(1) {
        let q = fsd::pipe_info(request).map_err(|code| format!("spare request info={code}"))?;
        let r = fsd::pipe_info(reply).map_err(|code| format!("spare reply info={code}"))?;
        if q[3] > 2 && r[2] > 2 && found.replace(index).is_some() {
            return Err("ambiguous active spare".into());
        }
    }
    found.ok_or_else(|| "no active spare for effect child".into())
}
fn fresh_next_operation(pid: u32) -> Checked {
    let directory = format!("/home/operator/absd-230-next-{pid}");
    std::fs::create_dir(&directory).map_err(|error| format!("fresh next directory: {error}"))?;
    let input_path = format!("{directory}/input");
    let output_path = format!("{directory}/output");
    let expected = b"known-input-state";
    let mut input = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&input_path)
        .map_err(|error| format!("fresh input: {error}"))?;
    input
        .write_all(expected)
        .map_err(|error| error.to_string())?;
    input.sync_all().map_err(|error| error.to_string())?;
    drop(input);
    let observed = std::fs::read(&input_path).map_err(|error| error.to_string())?;
    if observed != expected {
        return Err("next input differs".into());
    }
    let mut result = b"NEXT:".to_vec();
    result.extend_from_slice(&observed);
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_path)
        .map_err(|error| format!("fresh output: {error}"))?;
    output
        .write_all(&result)
        .map_err(|error| error.to_string())?;
    output.sync_all().map_err(|error| error.to_string())?;
    drop(output);
    if std::fs::read(&output_path).map_err(|error| error.to_string())? != result {
        return Err("next output differs".into());
    }
    println!(
        "BOUND PROBE FSD_NEXT_OK root={pid} input={} output={}",
        expected.len(),
        result.len()
    );
    Ok(())
}
fn effect_cases() -> Checked {
    use absd_fsd::proto::{Frame, derive, op, status};
    // A partial reply proves its request was consumed, so run it first.
    // The later request/lost-write cases may each quarantine one spare;
    // they never force reuse to make another case run.
    for mode in [
        "effect-partial-reply",
        "effect-partial-request",
        "effect-lost-write-reply",
    ] {
        let mut child = Controlled::start(mode)?;
        child.ready("FSD_READY")?;
        let pid = child.child.id();
        let spare = active_spare()?;
        println!("BOUND PROBE FSD_UNCERTAIN root={pid} mode={mode}");
        stop(&mut child.child)?;
        let channels = fsd::channels();
        let (request, reply) = channels[spare];
        let q = fsd::pipe_info(request).map_err(|code| format!("fenced request info={code}"))?;
        let r = fsd::pipe_info(reply).map_err(|code| format!("fenced reply info={code}"))?;
        if q[3] != 2 || r[2] != 2 {
            return Err("effect channel still has another consumer".into());
        }
        // Explicit server authority fence, independently of the process fence.
        // It closes the one raw file handle and refuses later old requests.
        let closed = rpc(Frame::request(op::UNDERIVE).u8(spare as u8).finish())?;
        if closed != 1 {
            return Err(format!("effect underive closed={closed}"));
        }
        let commit = fsd::commit().map_err(|code| format!("effect recovery commit={code}"))?;
        let old = std::fs::read(format!("/home/operator/absd-230-effect-{pid}/old"))
            .map_err(|error| format!("recovered old file: {error}"))?;
        let suffix = effect_bytes(mode, &old)?;
        println!(
            "BOUND PROBE FSD_RECOVERY root={pid} mode={mode} commit={commit} acknowledged={ACK_BYTES} observed_suffix={suffix}"
        );
        fresh_next_operation(pid)?;
        let mut recovered = false;
        let mut reason = status::BUSY;
        for _ in 0..100 {
            if let Err(code) = fsd::drain_reply(spare) {
                reason = code;
                break;
            }
            let (code, _) = fsd::request_on_within(
                0,
                Frame::request(op::DERIVE)
                    .u8(spare as u8)
                    .u8(derive::SAME)
                    .finish(),
                10000,
            )
            .map_err(|code| format!("effect rebind transport={code}"))?;
            if code == 0 {
                recovered = true;
                reason = 0;
                break;
            }
            if code != status::BUSY {
                return Err(format!("effect rebind={code}"));
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        println!(
            "BOUND PROBE FSD_CHANNEL root={pid} spare={spare} state={} reason={reason}",
            if recovered { "recovered" } else { "refused" }
        );
        drop(child);
    }
    println!("BOUND PROBE FSD CASES OK count=3");
    Ok(())
}
fn administrator() -> Checked {
    // Run only as the explicitly configured served qualification worker:
    // its existing control channel can bind a separate session. The actual
    // controller inherits that session and two spares, not the control pipe.
    if process::__absd_std_process_brokered() != 0 || !fsd::active() || fsd::channels().len() < 4 {
        return Err("requires direct served worker with control and three client channels".into());
    }
    let _ = rows()?;
    use absd_fsd::proto::{Frame, Mount, op};
    let binding = Frame::request(op::BIND)
        .u8(1)
        .u8(2)
        .u8(2)
        .u8(3)
        .mounts(&[
            Mount::new(b"/home/operator", true),
            Mount::new(b"/tmp/session-1", true),
        ])
        .finish();
    let (code, _) = fsd::request_on_within(0, binding, 10000)
        .map_err(|code| format!("controller bind transport={code}"))?;
    if code != 0 {
        return Err(format!("controller bind={code}"));
    }
    fsd::set_next_child(ChildFs::Slot {
        own: 1,
        spares: vec![2, 3],
    });
    let result = command("controller")
        .spawn()
        .map_err(|error| error.to_string())
        .and_then(|child| successful(child, "session controller"));
    let release = fsd::request_on_within(0, Frame::request(op::RELEASE).u8(1).finish(), 10000);
    match release {
        Ok((code, _)) if code == 0 => {
            result?;
            println!("BOUND PROBE ADMIN OK released_opens={code}");
            Ok(())
        }
        other => Err(format!("controller result={result:?}; release={other:?}")),
    }
}
fn controller() -> Checked {
    if process::__absd_std_process_brokered() != 0 {
        return Err("controller requires direct filesystem spawning".into());
    }
    // Read-only Diagnostics and the full capacity query are apparatus inputs.
    // Refuse missing observation before starting any controlled tree.
    let observed = rows()?;
    if observed.is_empty() {
        return Err("empty diagnostic census".into());
    }
    // The failed image lookup must consume the one-shot root option.
    process::parent_bind_next_child();
    if Command::new("/absd-230-missing-fixture-image")
        .spawn()
        .is_ok()
    {
        return Err("missing fixture image unexpectedly started".into());
    }
    successful(
        command("expect-unbound")
            .spawn()
            .map_err(|error| error.to_string())?,
        "one-shot refusal",
    )?;
    successful(root("nested-root")?, "nested root")?;
    successful(root("ceiling-root")?, "ceiling root")?;
    two_accounts()?;
    tree_cycles()?;
    effect_cases()?;
    println!("BOUND PROBE BASIC OK");
    Ok(())
}
fn unbound() -> Checked {
    let (prefix, length) = prefix()?;
    let token = begin(&prefix, length, PARENT_BOUND);
    if token <= 0 {
        return Err(format!("unbound positive-control root admission={token}"));
    }
    let result = unsafe { syscall3(51, token as u64, 0, 0) };
    if result != 0 {
        return Err(format!("unpublished root abort={result}"));
    }
    println!("BOUND PROBE failed-spawn-option-spent");
    Ok(())
}
fn main() {
    absd_runtime::link_anchor();
    let result = match std::env::args().nth(1).as_deref() {
        None => administrator(),
        Some("controller") => controller(),
        Some("nested-root") => nested(),
        Some("nested-branch") => branch(),
        Some("ceiling-root") => ceiling(false),
        Some("full-wait-ceiling") => ceiling(true),
        Some("reserved-ceiling") => reserved_ceiling(),
        Some("tree-root") => tree_root(),
        Some("tree-branch") => tree_branch(),
        Some(
            mode @ ("effect-partial-reply" | "effect-lost-write-reply" | "effect-partial-request"),
        ) => effect_writer(mode),
        Some("expect-unbound") => unbound(),
        Some("leaf-exit") => Ok(()),
        Some("idle") => loop {
            std::hint::spin_loop();
        },
        Some(other) => Err(format!("unknown probe mode {other}")),
    };
    if let Err(error) = result {
        eprintln!("BOUND PROBE FAILED {error}");
        std::process::exit(1);
    }
}
