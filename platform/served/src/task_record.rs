//! Operator work ledger. Only the submitting supervisor can spend the
//! in-memory launch permit, once per step. No saved record is executable.
//! The checksum detects accidental damage, not substitution or rollback.
pub const OUTPUT_CAP: usize = 8192;
const SLOTS: usize = 8;
const COMMAND: usize = 1536;
const MAGIC: &[u8; 8] = b"ABSDJOB2";
pub const MAX_ENCODED: usize = SLOTS * (OUTPUT_CAP + COMMAND + 256) + 64;
const BAD: &str = "Invalid or damaged task record.";
const USAGE: &str = "Use task submit [--key NAME] [--read PATH | --write-dir DIR] ... -- PROGRAM ARGS [:: PROGRAM ARGS]. See task help.";
type Reply<T> = Result<T, &'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Starting = 1,
    Running,
    Unknown,
    Cancelled,
    Finished,
    Failed,
}
impl State {
    fn active(self) -> bool {
        matches!(self, Self::Starting | Self::Running)
    }
    fn decode(tag: u8) -> Reply<Self> {
        [
            Self::Starting,
            Self::Running,
            Self::Unknown,
            Self::Cancelled,
            Self::Finished,
            Self::Failed,
        ]
        .get(tag.wrapping_sub(1) as usize)
        .copied()
        .ok_or(BAD)
    }
}

#[derive(Debug)]
pub struct Plan {
    pub mounts: Vec<(String, bool)>,
    steps: Vec<Vec<String>>,
}

fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn path(s: &str) -> bool {
    s.strip_prefix("/home/operator/Documents/")
        .is_some_and(|p| {
            p.split('/').all(|part| {
                let n = part.to_ascii_lowercase();
                name(part)
                    && !matches!(
                        n.as_str(),
                        "cache"
                            | "caches"
                            | "credentials"
                            | "authorized_keys"
                            | "known_hosts"
                            | "secrets"
                            | "startup"
                            | "id_rsa"
                            | "id_ed25519"
                            | "id_ecdsa"
                            | "id_dsa"
                    )
                    && ![".key", ".pem", ".p12", ".pfx"]
                        .iter()
                        .any(|s| n.ends_with(s))
            })
        })
}
fn token(s: &str) -> bool {
    s.len() <= 40 && !s.starts_with('-') && name(s)
}
fn key_of(args: &[&str]) -> Reply<(String, String)> {
    match args {
        ["--key", key, rest @ ..] if token(key) => Ok((key.to_string(), rest.join("\0"))),
        ["--key", ..] => {
            Err("Use a unique key of 1-40 letters, digits, dots, underscores or hyphens.")
        }
        _ => Ok((String::new(), args.join("\0"))),
    }
}

impl Plan {
    pub fn parse(text: &str) -> Reply<Self> {
        if text.len() > COMMAND || !text.bytes().all(|b| b == 0 || (32..=126).contains(&b)) {
            return Err(USAGE);
        }
        let words = text.split('\0').collect::<Vec<_>>();
        let mut args = words.as_slice();
        let mut mounts: Vec<(String, bool)> = vec![];
        match args {
            ["sleep", n]
                if n.len() <= 3
                    && !n.starts_with('0')
                    && n.bytes().all(|b| b.is_ascii_digit())
                    && matches!(n.parse::<u16>(), Ok(1..=300)) => {}
            ["wc" | "sha256sum", p] if path(p) => mounts.push((p.to_string(), false)),
            _ => {
                while let [mode, p, tail @ ..] = args {
                    if !matches!(*mode, "--read" | "--write-dir") {
                        break;
                    }
                    if !path(p)
                        || mounts.len() >= 6
                        || mounts.iter().any(|(q, _)| {
                            q == p
                                || p.starts_with(&format!("{q}/"))
                                || q.starts_with(&format!("{p}/"))
                        })
                    {
                        return Err(
                            "Choose up to six disjoint paths below /home/operator/Documents.",
                        );
                    }
                    mounts.push((p.to_string(), *mode == "--write-dir"));
                    args = tail;
                }
                args = args.strip_prefix(&["--"]).ok_or(USAGE)?;
            }
        }
        let mut steps = vec![];
        for step in args.split(|s| *s == "::") {
            let Some((program, rest)) = step.split_first() else {
                return Err(USAGE);
            };
            let bin = program.strip_prefix("/bin/").unwrap_or(program);
            if steps.len() >= 4 || step.len() > 32 || (!name(bin) || bin.starts_with('-')) {
                return Err(USAGE);
            }
            let mut argv = vec![format!("/bin/{bin}")];
            argv.extend(rest.iter().map(|a| a.to_string()));
            steps.push(argv);
        }
        Ok(Self { steps, mounts })
    }
    fn writes(&self) -> bool {
        self.mounts.iter().any(|(_, w)| *w)
    }
}
#[derive(Debug, Default)]
pub struct Sample {
    pub cpu_ms: Option<u64>,
    pub resident: Option<u64>,
}

#[derive(Debug)]
struct Job {
    id: u64,
    previous: u64,
    key: String,
    command: String,
    state: State,
    step: u8,
    cancel: bool,
    inspected: bool,
    elapsed: u64,
    total: u64,
    output: Vec<u8>,
    cpu: Option<u64>,
    rss: Option<u64>,
    exit: Option<u32>,
}
impl Job {
    fn pending(&self) -> bool {
        !self.inspected
            && matches!(
                self.state,
                State::Failed | State::Cancelled | State::Unknown
            )
            && Plan::parse(&self.command).is_ok_and(|p| p.writes())
    }
    fn describe(&self) -> String {
        let number = |n: Option<u64>| n.map_or_else(|| "unavailable".into(), |v| v.to_string());
        let mut s = format!("Task {}: {:?}\n", self.id, self.state);
        if !self.key.is_empty() {
            s.push_str(&format!("  Request    {}\n", self.key))
        }
        if self.previous != 0 {
            s.push_str(&format!("  Retry of   {}\n", self.previous))
        }
        // Preserve argument boundaries even when arguments contain spaces.
        let args = self
            .command
            .split('\0')
            .map(|a| {
                if a.is_empty() || a.contains([' ', '"', '\\']) {
                    format!("{a:?}")
                } else {
                    a.into()
                }
            })
            .collect::<Vec<String>>()
            .join(" ");
        s.push_str(&format!("  Command    {args}\n  Step       {} of {}\n  Elapsed    {} ms (310 s limit)\n  Sampled    CPU ms {}, peak resident bytes {}\n  Output     {} bytes ({} retained)\n",self.step,Plan::parse(&self.command).unwrap().steps.len(),self.elapsed,number(self.cpu),number(self.rss),self.total,self.output.len()));
        if let Some(code) = self.exit {
            s.push_str(&format!("  Exit       {code}\n"));
        }
        if self.cancel {
            s.push_str("  Cancellation requested. Final state reports the observed outcome.\n")
        }
        if self.state == State::Unknown {
            s.push_str("Completion unknown. Output and costs are last saved values.\n")
        }
        if self.pending() {
            s.push_str(&format!("Writes may have taken effect. Inspect the destination, then task settle {} inspected.\n",self.id))
        }
        if self.inspected {
            s.push_str("Possible effects marked inspected by operator.\n")
        }
        s
    }
}
#[derive(Debug, Default)]
pub struct Record {
    last: u64,
    jobs: Vec<Job>,
    launch: bool,
    restored: bool,
}
impl Record {
    pub fn new() -> Self {
        Self::default()
    }
    fn check(&self, id: u64) -> Reply<&Job> {
        self.jobs.iter().find(|j| j.id == id).ok_or("No such task.")
    }
    fn live(&mut self, id: u64) -> Reply<&mut Job> {
        self.jobs
            .last_mut()
            .filter(|j| !self.restored && j.id == id && j.state.active())
            .ok_or("Task is no longer live.")
    }
    pub fn lookup(&self, key: &str) -> Reply<String> {
        self.jobs
            .iter()
            .find(|j| token(key) && j.key == key)
            .map(Job::describe)
            .ok_or("No retained request with that key.")
    }
    pub fn status(&self, id: u64) -> Reply<String> {
        Ok(self.check(id)?.describe())
    }
    pub fn describe(&self) -> String {
        let Some((last, older)) = self.jobs.split_last() else {
            return "No retained task.\n".into();
        };
        let mut text = last.describe();
        for j in older.iter().rev() {
            text.push_str(&format!(
                "Task {}: {:?} {}{}\n",
                j.id,
                j.state,
                j.key,
                if j.pending() { " (inspect writes)" } else { "" }
            ));
        }
        text
    }
    pub fn retained(&self, id: u64) -> Reply<usize> {
        Ok(self.check(id)?.output.len())
    }
    pub fn page(&self, id: u64, offset: usize) -> Reply<String> {
        let j = self.check(id)?;
        if j.state.active() {
            return Err("Output still being collected. Check task status.");
        }
        let remaining = j
            .output
            .get(offset..)
            .ok_or("Offset exceeds retained output.")?;
        let mut s = String::new();
        let bytes = &remaining[..remaining.len().min(1024)];
        for &b in bytes {
            match b {
                b'\n' | b'\t' | b' '..=b'~' if b != b'\\' => s.push(b as char),
                b'\\' => s.push_str("\\\\"),
                _ => s.push_str(&format!("\\x{b:02x}")),
            }
        }
        if bytes.len() < remaining.len() {
            s.push_str(&format!(
                "\nNext: task output {id} {}\n",
                offset + bytes.len()
            ));
        } else if j.total > j.output.len() as u64 {
            s.push_str("\nOutput truncated.\n")
        }
        Ok(s)
    }
    pub fn submit(&mut self, args: &[&str]) -> Reply<u64> {
        let (key, command) = key_of(args)?;
        self.admit(key, command, 0)
    }
    pub fn retry(&mut self, id: u64, key: &str) -> Reply<u64> {
        let j = self.check(id)?;
        if !token(key) || j.state.active() || j.pending() {
            return Err("Use a new request key after completion and inspection.");
        }
        self.admit(key.into(), j.command.clone(), id)
    }
    fn admit(&mut self, key: String, command: String, previous: u64) -> Reply<u64> {
        let plan = Plan::parse(&command)?;
        if !key.is_empty() && self.jobs.iter().any(|j| j.key == key) {
            return Err("Request key retained. Use task lookup NAME before another submission.");
        }
        if plan.writes() && key.is_empty() {
            return Err("Writing requires task submit --key NAME ... .");
        }
        if self.jobs.iter().any(|j| j.state.active()) {
            return Err("A task is already running.");
        }
        if self.jobs.len() == SLOTS {
            return Err("Eight attempts retained. Inspect and forget an old result.");
        }
        self.last = self.last.checked_add(1).ok_or("Task IDs exhausted.")?;
        self.jobs.push(Job {
            id: self.last,
            previous,
            key,
            command,
            state: State::Starting,
            step: 1,
            cancel: false,
            inspected: false,
            elapsed: 0,
            total: 0,
            output: vec![],
            cpu: None,
            rss: None,
            exit: None,
        });
        self.launch = true;
        self.restored = false;
        Ok(self.last)
    }
    pub fn take_step(&mut self, id: u64) -> Reply<(Vec<String>, Vec<(String, bool)>)> {
        if !self.launch {
            return Err("Task launch unavailable.");
        }
        let j = self.live(id)?;
        let mut plan = Plan::parse(&j.command)?;
        let argv = plan.steps.remove((j.step - 1) as usize);
        self.launch = false;
        Ok((argv, plan.mounts))
    }
    pub fn running(&mut self, id: u64) -> Reply<()> {
        if self.launch {
            return Err(BAD);
        }
        let j = self.live(id)?;
        if j.state != State::Starting {
            return Err(BAD);
        }
        j.state = State::Running;
        Ok(())
    }
    pub fn cancel(&mut self, id: u64) -> Reply<()> {
        self.live(id)?.cancel = true;
        Ok(())
    }
    pub fn progress(&mut self, id: u64, elapsed: u64) -> Reply<()> {
        let j = self.live(id)?;
        if elapsed < j.elapsed {
            return Err(BAD);
        }
        j.elapsed = elapsed;
        Ok(())
    }
    pub fn sample(&mut self, id: u64, sample: Sample, prior: u64) -> Reply<()> {
        let j = self.live(id)?;
        if let Some(cpu) = sample.cpu_ms {
            j.cpu = j.cpu.max(Some(prior.saturating_add(cpu)))
        }
        j.rss = j.rss.max(sample.resident);
        Ok(())
    }
    pub fn cpu(&self, id: u64) -> Reply<u64> {
        Ok(self.check(id)?.cpu.unwrap_or(0))
    }
    pub fn append(&mut self, id: u64, bytes: &[u8]) -> Reply<()> {
        let j = self.live(id)?;
        j.total = j.total.checked_add(bytes.len() as u64).ok_or(BAD)?;
        j.output
            .extend_from_slice(&bytes[..bytes.len().min(OUTPUT_CAP - j.output.len())]);
        Ok(())
    }
    /// Only a zero exit with complete pipe drain authorizes a subsequent step.
    pub fn complete(
        &mut self,
        id: u64,
        state: State,
        code: Option<u32>,
        elapsed: u64,
    ) -> Reply<bool> {
        if state.active() {
            return Err(BAD);
        }
        self.progress(id, elapsed)?;
        let j = self.live(id)?;
        if state == State::Finished {
            if j.state != State::Running || code != Some(0) {
                return Err(BAD);
            }
            if (j.step as usize) < Plan::parse(&j.command)?.steps.len() {
                if j.cancel {
                    j.state = State::Cancelled;
                    j.exit = code;
                    return Ok(false);
                }
                j.step += 1;
                j.state = State::Starting;
                self.launch = true;
                return Ok(true);
            }
        }
        j.state = state;
        j.exit = code;
        self.launch = false;
        Ok(false)
    }
    pub fn recover(&mut self) -> bool {
        self.launch = false;
        if let Some(j) = self.jobs.last_mut().filter(|j| j.state.active()) {
            j.state = State::Unknown;
            return true;
        }
        false
    }
    pub fn inspect(&mut self, id: u64) -> Reply<()> {
        let j = self
            .jobs
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or("No such task.")?;
        if !j.pending() {
            return Err("No unresolved writes on this attempt.");
        }
        j.inspected = true;
        Ok(())
    }
    pub fn forget(&mut self, id: u64) -> Reply<()> {
        let j = self.check(id)?;
        if j.state.active() || j.pending() {
            return Err("Wait for completion and inspect any possible writes.");
        }
        self.jobs.retain(|j| j.id != id);
        Ok(())
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend(self.last.to_le_bytes());
        b.push(self.jobs.len() as u8);
        for j in &self.jobs {
            b.extend([j.state as u8, j.step, j.cancel as u8, j.inspected as u8]);
            for n in [
                j.id,
                j.previous,
                j.elapsed,
                j.total,
                j.cpu.unwrap_or(u64::MAX),
                j.rss.unwrap_or(u64::MAX),
                j.exit.map(u64::from).unwrap_or(u64::MAX),
            ] {
                b.extend(n.to_le_bytes());
            }
            for bytes in [j.key.as_bytes(), j.command.as_bytes(), &j.output[..]] {
                b.extend((bytes.len() as u16).to_le_bytes());
                b.extend(bytes);
            }
        }
        b.extend(crc(&b).to_le_bytes());
        b
    }
    pub fn decode(input: &[u8]) -> Reply<Self> {
        if !(21..=MAX_ENCODED).contains(&input.len()) {
            return Err(BAD);
        }
        let (data, check) = input.split_at(input.len() - 4);
        if crc(data).to_le_bytes() != check {
            return Err(BAD);
        }
        let old = data.starts_with(b"ABSDJOB1");
        if !old && !data.starts_with(MAGIC) {
            return Err(BAD);
        }
        let mut r = Reader(&data[8..]);
        let last = r.number()?;
        let count = r.byte()?;
        let mut jobs: Vec<Job> = vec![];
        if old && count != 0 {
            // The previous single record had one argument and at most 512 retained bytes.
            let state = State::decode(count)?;
            let elapsed = r.number()?;
            let total = r.number()?;
            let (program, arg) = (r.text()?, r.text()?);
            let command = format!("{program}\0{arg}");
            let output = r.field()?;
            if last == 0
                || !matches!(program, "wc" | "sha256sum" | "sleep")
                || arg.contains('\0')
                || Plan::parse(&command).is_err()
                || output.len() as u64 != total.min(512)
            {
                return Err(BAD);
            }
            jobs.push(Job {
                id: last,
                previous: 0,
                key: String::new(),
                command,
                state,
                step: 1,
                cancel: false,
                inspected: false,
                elapsed,
                total,
                output: output.into(),
                cpu: None,
                rss: None,
                exit: None,
            });
        } else {
            if count as usize > SLOTS {
                return Err(BAD);
            }
            for i in 0..count {
                let state = State::decode(r.byte()?)?;
                let step = r.byte()?;
                let cancel = r.boolean()?;
                let inspected = r.boolean()?;
                let id = r.number()?;
                let previous = r.number()?;
                let elapsed = r.number()?;
                let total = r.number()?;
                let cpu = r.optional()?;
                let rss = r.optional()?;
                let exit = r
                    .optional()?
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| BAD)?;
                let key = r.text()?.to_string();
                let command = r.text()?.to_string();
                let output = r.field()?;
                let plan = Plan::parse(&command).map_err(|_| BAD)?;
                // A migrated v1 attempt may have only the old 512-byte
                // prefix. No keyed or multi-step task used that format.
                let legacy_prefix = output.len() == 512
                    && key.is_empty()
                    && previous == 0
                    && step == 1
                    && !cancel
                    && !inspected
                    && cpu.is_none()
                    && rss.is_none()
                    && exit.is_none()
                    && matches!(
                        command.split('\0').collect::<Vec<_>>().as_slice(),
                        ["wc" | "sha256sum" | "sleep", _]
                    );
                if id == 0
                    || previous >= id
                    || id > last
                    || jobs
                        .iter()
                        .any(|j| j.id >= id || !key.is_empty() && key == j.key)
                    || !key.is_empty() && !token(&key)
                    || (plan.writes() || previous > 0) && key.is_empty()
                    || !(1..=plan.steps.len()).contains(&(step as usize))
                    || state.active() && (id != last || i + 1 != count || exit.is_some())
                    || inspected && (!plan.writes() || state.active() || state == State::Finished)
                    || state == State::Finished
                        && (step as usize != plan.steps.len() || exit.is_some_and(|x| x != 0))
                    || output.len() > OUTPUT_CAP
                    || output.len() as u64 > total
                    || output.len() as u64 != total.min(OUTPUT_CAP as u64) && !legacy_prefix
                {
                    return Err(BAD);
                }
                jobs.push(Job {
                    id,
                    previous,
                    key,
                    command,
                    state,
                    step,
                    cancel,
                    inspected,
                    elapsed,
                    total,
                    output: output.into(),
                    cpu,
                    rss,
                    exit,
                });
            }
        }
        if !r.0.is_empty() {
            return Err(BAD);
        }
        Ok(Self {
            last,
            jobs,
            launch: false,
            restored: true,
        })
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn byte(&mut self) -> Reply<u8> {
        self.0.split_off_first().copied().ok_or(BAD)
    }
    fn boolean(&mut self) -> Reply<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BAD),
        }
    }
    fn number(&mut self) -> Reply<u64> {
        Ok(u64::from_le_bytes(
            self.0
                .split_off(..8)
                .ok_or(BAD)?
                .try_into()
                .map_err(|_| BAD)?,
        ))
    }
    fn optional(&mut self) -> Reply<Option<u64>> {
        let n = self.number()?;
        Ok((n != u64::MAX).then_some(n))
    }
    fn field(&mut self) -> Reply<&'a [u8]> {
        let n = u16::from_le_bytes([self.byte()?, self.byte()?]);
        self.0.split_off(..n as usize).ok_or(BAD)
    }
    fn text(&mut self) -> Reply<&'a str> {
        std::str::from_utf8(self.field()?).map_err(|_| BAD)
    }
}
fn crc(data: &[u8]) -> u32 {
    let mut sum = !0u32;
    for &v in data {
        sum ^= u32::from(v);
        for _ in 0..8 {
            sum = (sum >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(sum & 1));
        }
    }
    !sum
}

#[cfg(test)]
mod tests {
    use super::*;
    const FILE: &str = "/home/operator/Documents/projects/source";
    const DIR: &str = "/home/operator/Documents/out";
    const OUT: &str = "/home/operator/Documents/out/report";
    fn copy_plan() -> Vec<&'static str> {
        vec![
            "--key",
            "run1",
            "--read",
            FILE,
            "--write-dir",
            DIR,
            "--",
            "cp",
            FILE,
            OUT,
            "::",
            "sha256sum",
            OUT,
        ]
    }
    fn restored(r: &Record) -> Record {
        Record::decode(&r.encode()).unwrap()
    }
    fn run(r: &mut Record, id: u64) {
        assert!(r.running(id).is_err());
        r.take_step(id).unwrap();
        assert!(r.take_step(id).is_err());
        r.running(id).unwrap();
    }
    #[test]
    fn direct_argv_and_grants() {
        let mut r = Record::new();
        let id = r.submit(&copy_plan()).unwrap();
        assert!(r.take_step(42).is_err());
        let (argv, mounts) = r.take_step(id).unwrap();
        assert_eq!(argv, ["/bin/cp", FILE, OUT]);
        assert_eq!(mounts, [(FILE.to_string(), false), (DIR.to_string(), true)]);
        r.running(id).unwrap();
        assert!(r.submit(&["sleep", "10"]).is_err());
        assert!(r.complete(id, State::Finished, Some(0), 90).unwrap());
        let (argv, again) = r.take_step(id).unwrap();
        assert_eq!(mounts, again);
        assert_eq!(argv, ["/bin/sha256sum", OUT]);
        r.running(id).unwrap();
        assert!(!r.complete(id, State::Finished, Some(0), 100).unwrap());
        assert!(
            restored(&r)
                .lookup("run1")
                .unwrap()
                .contains("Task 1: Finished")
        );
        assert!(r.submit(&copy_plan()).is_err());
        let new = r
            .submit(&["--", "/bin/echo", "a b", "*", "$", ";"])
            .unwrap();
        assert_eq!(
            r.take_step(new).unwrap().0,
            ["/bin/echo", "a b", "*", "$", ";"]
        );
    }
    #[test]
    fn authority_and_bounds() {
        for path in [
            "/etc",
            "/home/operator",
            "/home/operator/Documents",
            "/home/operator/Documents/..",
            "/home/operator/Documents/trick//child",
            "/home/operator/Documents/sub/.profile",
            "/home/operator/Documents/sub/id_rsa",
            "/home/operator/Documents/x.pem",
        ] {
            for mode in ["--read", "--write-dir"] {
                assert!(
                    Record::new()
                        .submit(&["--key", "test", mode, path, "--", "cat", FILE])
                        .is_err()
                );
            }
        }
        for args in [
            &["--write-dir", DIR, "--", "cp", FILE, OUT][..],
            &[
                "--key",
                "x",
                "--read",
                OUT,
                "--write-dir",
                DIR,
                "--",
                "echo",
            ],
            &["--", "/home/operator/test"],
            &["--", "../test"],
            &["--", "test", "::"],
            &["--", "echo", "\x1b[32m"],
            &["--", "x", "::", "x", "::", "x", "::", "x", "::", "x"],
            &["--key", "bad token", "--", "ls"],
            &["--", "-"],
            &["--", "echo", &"a".repeat(COMMAND)],
        ] {
            assert!(Record::new().submit(args).is_err(), "{args:?}");
        }
        assert!(
            Record::new()
                .submit(&["--read", FILE, "--", "cat", "/etc/passwd"])
                .is_ok()
        ); // argv does not grant access.
    }
    #[test]
    fn legacy_shortcuts() {
        for n in ["", "0", "001", "+1", "301", "1.0", "1 2"] {
            assert!(Record::new().submit(&["sleep", n]).is_err())
        }
        for cmd in ["wc", "sha256sum"] {
            let mut r = Record::new();
            let id = r.submit(&[cmd, FILE]).unwrap();
            let (argv, mounts) = r.take_step(id).unwrap();
            assert_eq!(argv, [format!("/bin/{cmd}"), FILE.to_string()]);
            assert_eq!(mounts, [(FILE.to_string(), false)]);
        }
    }
    #[test]
    fn lost_admission_and_restart_between_steps() {
        for phase in 0..=2 {
            let mut r = Record::new();
            let id = r.submit(&copy_plan()).unwrap();
            if phase >= 1 {
                run(&mut r, id)
            }
            if phase == 2 {
                assert!(r.complete(id, State::Finished, Some(0), 10).unwrap());
            }
            let mut r = restored(&r);
            assert!(r.take_step(id).is_err());
            assert!(r.running(id).is_err());
            assert!(r.recover());
            assert!(!r.recover());
            assert!(r.lookup("run1").unwrap().contains("Unknown"));
            assert!(r.retry(id, "run2").is_err());
            assert!(r.forget(id).is_err());
            r.inspect(id).unwrap();
            let mut r = restored(&r);
            assert!(r.retry(id, "run1").is_err());
            let id2 = r.retry(id, "run2").unwrap();
            assert_ne!(id, id2);
            assert!(r.status(id2).unwrap().contains("Retry of   1"));
            assert!(r.status(id).unwrap().contains("Unknown"));
            assert!(r.cancel(id).is_err());
            assert!(r.take_step(id).is_err());
            run(&mut r, id2);
        }
    }
    #[test]
    fn cancel_between_steps_and_failed_writes() {
        for (exit, code, outcome) in [
            (State::Finished, Some(0), "Cancelled"),
            (State::Failed, Some(2), "Failed"),
            (State::Cancelled, None, "Cancelled"),
        ] {
            let mut r = Record::new();
            let id = r.submit(&copy_plan()).unwrap();
            run(&mut r, id);
            r.cancel(id).unwrap();
            assert!(r.inspect(id).is_err());
            assert!(!r.complete(id, exit, code, 15).unwrap());
            assert!(r.take_step(id).is_err());
            let mut r = restored(&r);
            assert!(r.describe().contains(outcome));
            assert!(r.forget(id).is_err());
            r.inspect(id).unwrap();
            r.forget(id).unwrap();
            assert_eq!(r.describe(), "No retained task.\n");
        }
    }
    #[test]
    fn completion_beating_cancel_is_not_cancelled() {
        let mut r = Record::new();
        let id = r.submit(&["sleep", "1"]).unwrap();
        run(&mut r, id);
        r.cancel(id).unwrap();
        r.complete(id, State::Finished, Some(0), 2).unwrap();
        assert!(r.describe().contains("Task 1: Finished"));
        assert!(r.describe().contains("Cancellation requested"));
    }
    #[test]
    fn durable_bounded_spool_and_retention() {
        let mut r = Record::new();
        for _ in 0..SLOTS {
            let id = r.submit(&["--", "echo", "hi"]).unwrap();
            run(&mut r, id);
            assert!(r.page(id, 0).is_err());
            r.append(id, &[27; OUTPUT_CAP + 3]).unwrap();
            assert_eq!(r.retained(id), Ok(OUTPUT_CAP));
            r.complete(id, State::Finished, Some(0), 2).unwrap();
            assert!(r.encode().len() <= MAX_ENCODED);
            r = restored(&r);
            let page = r.page(id, 0).unwrap();
            assert!(page.starts_with("\\x1b") && !page.contains('\x1b') && page.len() < 8192);
            assert!(page.contains("1024"));
            assert!(r.page(id, OUTPUT_CAP - 1).unwrap().contains("truncated"));
            assert!(r.page(id, OUTPUT_CAP + 1).is_err());
        }
        assert!(r.submit(&["sleep", "1"]).is_err());
        r.forget(3).unwrap();
        let mut r = restored(&r);
        assert!(r.status(3).is_err());
        assert_eq!(r.submit(&["sleep", "1"]), Ok(9));
        assert!(r.status(2).is_ok() && r.status(4).is_ok());
    }
    #[test]
    fn restart_preserves_saved_prefix_and_costs() {
        let mut r = Record::new();
        let id = r.submit(&copy_plan()).unwrap();
        run(&mut r, id);
        r.sample(
            id,
            Sample {
                cpu_ms: Some(15),
                resident: Some(500),
            },
            0,
        )
        .unwrap();
        r.complete(id, State::Finished, Some(0), 40).unwrap();
        run(&mut r, id);
        let prior = r.cpu(id).unwrap();
        r.sample(
            id,
            Sample {
                cpu_ms: Some(8),
                resident: Some(400),
            },
            prior,
        )
        .unwrap();
        r.append(id, b"hello").unwrap();
        assert!(r.progress(id, 39).is_err());
        let mut r = restored(&r);
        assert!(r.recover());
        assert_eq!(r.page(id, 0).unwrap(), "hello");
        assert!(r.describe().contains("CPU ms 23, peak resident bytes 500"));
    }
    #[test]
    fn v1_import() {
        let mut b = b"ABSDJOB1".to_vec();
        b.extend(4u64.to_le_bytes());
        b.push(5);
        b.extend(100u64.to_le_bytes());
        b.extend(2u64.to_le_bytes());
        for s in ["wc", "/home/operator/Documents/-name", "2\n"] {
            b.extend((s.len() as u16).to_le_bytes());
            b.extend(s.as_bytes())
        }
        b.extend(crc(&b).to_le_bytes());
        let mut r = restored(&Record::decode(&b).unwrap());
        assert!(r.describe().contains("Task 4: Finished"));
        assert_eq!(r.page(4, 0).unwrap(), "2\n");
        assert_eq!(r.submit(&["sleep", "1"]), Ok(5));
    }
    #[test]
    fn old_output_bound_only_applies_to_legacy_attempts() {
        let mut b = b"ABSDJOB1".to_vec();
        b.extend(4u64.to_le_bytes());
        b.push(5);
        b.extend(100u64.to_le_bytes());
        b.extend(1024u64.to_le_bytes());
        for s in ["wc", FILE, &"a".repeat(512)] {
            b.extend((s.len() as u16).to_le_bytes());
            b.extend(s.as_bytes())
        }
        b.extend(crc(&b).to_le_bytes());
        let old = restored(&Record::decode(&b).unwrap());
        assert_eq!(old.jobs[0].output.len(), 512);
        let mut r = Record::new();
        let id = r.submit(&copy_plan()).unwrap();
        run(&mut r, id);
        r.jobs[0].output = vec![65; 512];
        r.jobs[0].total = 1024;
        assert!(Record::decode(&r.encode()).is_err());
    }
    #[test]
    fn damaged_or_ambiguous_ledger_refused() {
        let mut r = Record::new();
        r.submit(&copy_plan()).unwrap();
        let b = r.encode();
        for i in 0..b.len() {
            assert!(Record::decode(&b[..i]).is_err());
            let mut bad = b.clone();
            bad[i] ^= 1;
            assert!(Record::decode(&bad).is_err());
        }
        for i in [0, 16, 17, 18, 19, 20, 21, 29, 77] {
            let mut bad = b[..b.len() - 4].to_vec();
            bad[i] = 255;
            bad.extend(crc(&bad).to_le_bytes());
            assert!(Record::decode(&bad).is_err(), "byte {i}");
        }
        assert!(
            Record {
                last: u64::MAX,
                ..Record::new()
            }
            .submit(&["sleep", "1"])
            .is_err()
        );
    }
}
