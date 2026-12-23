//! One active operator attempt, with multiple retained results. No session handle is transferred.
use super::*;
use crate::task_record::{MAX_ENCODED, Record, State};
use std::fs;
use std::io::{Read as _, Write as _};

const FILE: &str = "/var/state/facts/task";
const NEXT: &str = "/var/state/facts/task-next";

fn save(record: &Record) -> io::Result<()> {
    let data = record.encode();
    let mut f = fs::File::create(NEXT)?;
    f.write_all(&data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(NEXT, FILE)?;
    if read()? != data {
        return Err(io::Error::other("task readback"));
    }
    Ok(())
}
fn read() -> io::Result<Vec<u8>> {
    let mut bytes = vec![];
    fs::File::open(FILE)?
        .take(MAX_ENCODED as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

struct Running {
    origin: crate::config_owner::Origin,
    child: AbsdChild,
    id: u64,
    since: Instant,
    cancel: bool,
    intent: bool,
    exit: Option<Exit>,
    sampled: Option<u64>,
    incarnation: Option<u64>,
    prior_cpu: u64,
    next_save: usize,
}

// Read only before reaping. The live child handle keeps its PID from
// recycling. Never merge two observed incarnations into the same step.
fn observe(job: &mut Running) -> Option<crate::task_record::Sample> {
    use absd_runtime::observation as obs;
    let mut buf = vec![[0; obs::BYTES]; obs::MAX_ACCOUNTING_ROWS + 1];
    let snapshot =
        obs::accounting_snapshot(absd_runtime::diagnostics_handle(), None, &mut buf).ok()?;
    let row = snapshot
        .processes()
        .find(|r| obs::word(r, 4) == u64::from(job.child.pid))?;
    let incarnation = obs::word(row, 20);
    if incarnation == 0 || *job.incarnation.get_or_insert(incarnation) != incarnation {
        return None;
    }
    let ticks = obs::word(row, 23);
    let cpu_ms = snapshot.clock.and_then(|(n, d)| {
        if ticks == u64::MAX || n == 0 {
            return None;
        }
        u64::try_from(
            u128::from(ticks)
                .checked_mul(u128::from(d))?
                .checked_mul(1000)?
                / u128::from(n),
        )
        .ok()
    });
    Some(crate::task_record::Sample {
        cpu_ms,
        resident: snapshot.memory(row).resident,
    })
}
pub(super) struct Supervisor {
    active: Option<Running>,
    record: Record,
    blocked: bool,
}
impl Supervisor {
    pub(super) fn new() -> Self {
        let record = match read() {
            Ok(bytes) => Record::decode(&bytes).ok(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(Record::new()),
            Err(_) => None,
        };
        let mut owner = Self {
            active: None,
            blocked: record.is_none(),
            record: record.unwrap_or_else(Record::new),
        };
        if owner.record.recover() {
            let _ = owner.persist();
        }
        owner
    }
    fn persist(&mut self) -> Result<(), String> {
        if self.blocked || save(&self.record).is_err() {
            self.blocked = true;
            return Err("Task storage unavailable. Check disk state before retrying.".into());
        }
        Ok(())
    }
    pub(super) fn live(&self) -> bool {
        self.active.is_some()
    }
    fn poll(&mut self) -> Option<(u64, crate::config_owner::Origin, Instant)> {
        let job = self.active.as_mut()?;
        let elapsed = job.since.elapsed().as_millis() as u64;
        let mut save_progress = false;
        let _ = self.record.progress(job.id, elapsed);
        if elapsed >= 310000 && !job.cancel {
            job.cancel = true;
            let _ = self.record.cancel(job.id);
            save_progress = true;
        }
        if job.exit.is_none()
            && job
                .sampled
                .is_none_or(|old| elapsed.saturating_sub(old) >= 250)
        {
            job.sampled = Some(elapsed);
            if let Some(sample) = observe(job) {
                let _ = self.record.sample(job.id, sample, job.prior_cpu);
            }
        }
        let mut buf = [0u8; 1024];
        let mut eof = true;
        for stderr in [false, true] {
            let read = if stderr {
                job.child.read_stderr(&mut buf)
            } else {
                job.child.read_stdout(&mut buf)
            };
            match read {
                Ok(Some(0)) => (),
                Ok(Some(n)) => {
                    eof = false;
                    if self.record.append(job.id, &buf[..n]).is_err() {
                        self.stop();
                        return None;
                    }
                    if job.next_save <= crate::task_record::OUTPUT_CAP
                        && self
                            .record
                            .retained(job.id)
                            .is_ok_and(|n| n >= job.next_save)
                    {
                        job.next_save += 4096;
                        save_progress = true;
                    }
                }
                Ok(None) => eof = false,
                Err(_) => {
                    self.stop();
                    return None;
                }
            }
        }
        if job.exit.is_none() {
            job.exit = match job.child.try_wait() {
                Ok(e) => e,
                Err(_) => {
                    self.stop();
                    return None;
                }
            };
            if job.exit.is_none() && job.cancel && !job.intent {
                if let Some(child) = job.child.child.as_mut() {
                    let mut sent = false;
                    let accepted = absd_runtime::process::with_end_intents(|| {
                        sent = child.request_end().is_ok()
                    });
                    job.intent = accepted.is_ok() && sent;
                    if !job.intent {
                        self.stop();
                        return None;
                    }
                }
            }
        }
        if !eof || job.exit.is_none() {
            if save_progress && self.persist().is_err() {
                self.stop()
            }
            return None;
        }
        let (state, code) = match job.exit.take()? {
            Exit::Code(0) => (State::Finished, Some(0)),
            Exit::Code(code) => (State::Failed, Some(code)),
            Exit::Abnormal if job.intent => (State::Cancelled, None),
            _ => (State::Failed, None),
        };
        let next = (job.id, job.origin, job.since);
        self.active = None;
        let more = match self.record.complete(next.0, state, code, elapsed) {
            Ok(more) => more,
            Err(_) => {
                self.blocked = true;
                return None;
            }
        };
        self.persist().ok()?;
        more.then_some(next)
    }
    pub(super) fn retiring() -> bool {
        ENDING.with(|list| {
            list.borrow()
                .iter()
                .any(|end| end._binding.as_ref().is_some_and(|b| b.task))
        })
    }
    pub(super) fn transport_lost(&mut self) {
        if self.active.as_ref().is_some_and(|j| !j.origin.local) {
            self.stop()
        }
    }
    pub(super) fn stop(&mut self) {
        // AbsdChild transfers unfinished children to ENDING. Do not
        // admit successors or settle effects before retirement completes.
        if self.active.take().is_some() {
            self.record.recover();
            let _ = self.persist();
        }
    }
}

impl ServedOwner {
    pub(super) fn step_tasks(&mut self) {
        if let Some((id, origin, since)) = self.tasks.poll() {
            let _ = self.launch_step(id, origin, since);
        }
    }
    pub(super) fn task_ready(&self, origin: crate::config_owner::Origin) -> bool {
        self.requested.is_none()
            && !self.config.safe_mode
            && origin.session != 0
            && (origin.local
                || origin.generation == self.configuration.active_id
                    && self.configuration.ssh_admission())
    }
    fn launch_step(
        &mut self,
        id: u64,
        origin: crate::config_owner::Origin,
        since: Instant,
    ) -> Result<String, String> {
        let (argv, paths) = self.tasks.record.take_step(id)?;
        let prior_cpu = self.tasks.record.cpu(id)?;
        let mut mounts = vec![Mount::new(b"/bin", false)];
        for (path, write) in paths {
            mounts.push(Mount::new(path.as_bytes(), write))
        }
        if !self.task_ready(origin)
            || since.elapsed().as_secs() >= 310
            || !fsd_client::private_channel_active()
            || self.starts.borrow().refusal().is_some()
        {
            self.tasks.record.complete(
                id,
                State::Failed,
                None,
                since.elapsed().as_millis() as u64,
            )?;
            self.tasks.persist()?;
            return Err(format!(
                "Task {id} could not start this step. Check task status."
            ));
        }
        match self.start_task(origin.local, argv, mounts) {
            Ok(mut child) => {
                child.close_stdin();
                self.tasks.record.running(id)?;
                self.tasks.active = Some(Running {
                    origin,
                    child,
                    id,
                    since,
                    cancel: false,
                    intent: false,
                    exit: None,
                    sampled: None,
                    incarnation: None,
                    prior_cpu,
                    next_save: 4096,
                });
                Ok(format!(
                    "Task {id} started. Use task status {id} or task cancel {id}.\n"
                ))
            }
            Err(e) => {
                self.tasks.record.complete(
                    id,
                    State::Unknown,
                    None,
                    since.elapsed().as_millis() as u64,
                )?;
                self.tasks.persist()?;
                Err(format!("Task {id} launch unconfirmed. {e}"))
            }
        }
    }

    pub(super) fn task_request(
        &mut self,
        origin: crate::config_owner::Origin,
        bytes: &[u8],
    ) -> Result<String, String> {
        if !self.task_ready(origin) {
            return Err("Use an active operator session in normal mode.".into());
        }
        let raw = std::str::from_utf8(bytes).map_err(|_| "Invalid task request.")?;
        let args = raw.split('\0').collect::<Vec<_>>();
        let id = |s: &str| {
            s.parse::<u64>()
                .map_err(|_| "Use the number from task status.")
        };
        if self.tasks.blocked {
            return Err("Task record unavailable. Check storage.".into());
        }
        let retiring = Supervisor::retiring();
        let record = &mut self.tasks.record;
        match args.as_slice() {
            [""] | ["status"] | ["list"] => {
                let mut text = record.describe();
                if retiring {
                    text.push_str("Task still retiring. Wait before settling or starting work.\n")
                }
                Ok(text)
            }
            ["status", n] => Ok(record.status(id(n)?)?),
            ["lookup", key] => Ok(record.lookup(key)?),
            ["output", n] => Ok(record.page(id(n)?, 0)?),
            ["output", n, offset] => {
                Ok(record.page(id(n)?, offset.parse().map_err(|_| "Use a byte offset.")?)?)
            }
            _ if retiring => Err("Task is still retiring. Check status again shortly.".into()),
            ["forget", n] => {
                record.forget(id(n)?)?;
                self.tasks.persist()?;
                Ok("Task record removed. Files unchanged.\n".into())
            }
            ["settle", n, "inspected"] => {
                record.inspect(id(n)?)?;
                self.tasks.persist()?;
                Ok("Inspection recorded. Files unchanged.\n".into())
            }
            ["cancel", n] => {
                let n = id(n)?;
                let job = self
                    .tasks
                    .active
                    .as_mut()
                    .filter(|j| j.id == n)
                    .ok_or("No such active task.")?;
                record.cancel(n)?;
                job.cancel = true;
                self.tasks.persist()?;
                Ok("Cancellation requested. Check task status for the outcome.\n".into())
            }
            ["submit", ..] | ["retry", _, _] => {
                if !fsd_client::private_channel_active() || self.starts.borrow().refusal().is_some()
                {
                    return Err("Accounted start unavailable. Retry later.".into());
                }
                let n = match args.as_slice() {
                    ["retry", n, key] => record.retry(id(n)?, key)?,
                    _ => record.submit(&args[1..])?,
                };
                self.tasks.persist()?;
                self.launch_step(n, origin, Instant::now())
            }
            _ => Err("Use task help for submission, lookup, output and recovery.".into()),
        }
    }
    pub(super) fn start_task(
        &mut self,
        local: bool,
        argv: Vec<String>,
        mounts: Vec<Mount>,
    ) -> io::Result<AbsdChild> {
        let (origin, permit) = if local {
            (Origin::Local, self.sessions.local())
        } else {
            (
                Origin::Remote,
                self.sessions
                    .remote()
                    .map_err(|_| crate::session_owner::closed())?,
            )
        };
        let launch = crate::launch::Launch {
            spawn: false,
            role: Role::None,
            network: false,
            accounted: true,
            document: false,
        };
        let cmd = conn::Command::Exec(argv.join(" "));
        let (prepared, mut process) = self.prepare_authorized(
            &cmd,
            None,
            argv,
            Admitted {
                origin,
                launch,
                permit,
            },
            Some(mounts),
        )?;
        // Keep the supervisor's global diagnostic view private even for ps.
        absd_runtime::process::omit_diagnostics_next_child();
        let spawned = with_spawn_right(false, || process.spawn());
        absd_runtime::process::cancel_omit_diagnostics_next_child();
        self.finish_session(prepared, spawned)
    }
}
