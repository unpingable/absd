//! ABSD backend: one process holding the NIC (the selected TCP/IP engine
//! runs in-process behind `ssh_transport`), the
//! file server's control channel and its pool of client slots, and the
//! spawn right, which it spends only on session children. It holds no
//! block handle: the file server (`absd-fsd`, `src/fsd_main.rs`) is the
//! only process with one (kernel `docs/PROCESS-STARTUP.md`, "File server").
//!
//! Start-up order:
//!
//! 1. Entropy: `getrandom` (the ABSD runtime provider) must accept the CPU and two
//!    draws must differ, or sshd refuses to start.
//! 2. Host key: read once, through the control channel, which sees `/ssh`
//!    and `/bin` read-only; the file server created it if it was absent.
//!    sshd keeps it in memory. No session's binding includes `/ssh`.
//! 3. Serve: listen on TCP 22; per connection a sunset runner; per session
//!    a child started from the filesystem by `std::process` with three
//!    pipes and one client slot sshd bound to the session's mounts
//!    (`/home/operator` and the session's own `/tmp/session-N` read-write,
//!    `/bin`, `/etc`, `/share`, and `/var/log` read-only); a shell also gets exactly two spare
//!    slots (admission is refused unless the primary and both are free), each a channel of its own for a child it starts (with the
//!    shell's authority or less). Every child that keeps the spawn right
//!    (a shell: interactive, or running an `exec` text with shell syntax)
//!    also gets a session control channel (`control.rs`, startup roles 16
//!    and 17): sshd tells it of ^C there, answers its `ps`, `shutdown`, and
//!    `reboot`, and tells it when the session ends. The shell starts its
//!    commands without the spawn right, so they have no children: sshd
//!    holds a kill right on the shell, the shell on each command.
//!    Ending a session (client gone, idle timeout, shutdown grace over) is
//!    `END` on that channel first: the shell kills and reaps its commands
//!    and exits; sshd reads and drops its output meanwhile and kills it
//!    only if it has not exited `END_GRACE` after reading `END`, or has
//!    not read it within `END_UNREAD_LIMIT` (`SSH SESSION END ...
//!    forced=true`: its commands can then outlive the session). A child
//!    without the channel (an `exec` program, no spawn right) is killed at
//!    once.
//!    When the child has ended, sshd releases the slot: whatever it started loses the
//!    session's authority at once, and the file server binds the slot
//!    again only once no process but sshd holds its client ends.
//! 4. Shut down, on the operator's request (an `exec` of `shutdown` or
//!    `reboot`, `conn::machine_request`): stop listening, tell every
//!    session and close its child's stdin, wait `SHUTDOWN_GRACE` for the
//!    children to finish and their sessions to close as usual, then end
//!    what is left as above (`END`, then the same bounds); once every
//!    session's child is gone, release every slot (the file server commits each
//!    released session's files); exit 0 for a halt or
//!    `SERVED_WORKER_RESTART_STATUS` for a restart. The exit closes the
//!    control channel: the file server commits and stops, and init, which
//!    holds the machine handle, ends the boot. sshd holds no machine right.

use std::cell::RefCell;
use std::io;
use std::os::absd::process::{AsRawHandle,ChildExt,CommandExt as _,PendingChild,PendingPoll,Retirement};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use absd_fsd::proto::{Frame, Mount, op, status};
use absd_runtime::fsd::{self as fsd_client, ChildFs};
use absd_served_core::session_pool;

use absd_net::serve::{Host, Service};
use absd_net::{Carrier, NetError, NetWatch};

use crate::transport;
#[cfg(feature = "ssh")]
use crate::ssh_transport;
use crate::presentation::{COMPONENT, NOUN, TAG};

/// The manual a broken remote-transport file points at, and the stored
/// stand-in for an empty one (stored bytes: unchanged in the SSH build).
#[cfg(feature = "ssh")]
const FIX_THE_FILE: &str = "; fix the file (network.conf(5), sshd.conf(5), time.conf(5), afterboot(8))";
#[cfg(not(feature = "ssh"))]
const FIX_THE_FILE: &str = "; fix the file (network.conf(5), time.conf(5), afterboot(8))";
#[cfg(feature = "ssh")]
const EXISTING_DEFAULTS: &[u8] = b"# existing sshd defaults\n";
#[cfg(not(feature = "ssh"))]
const EXISTING_DEFAULTS: &[u8] = b"# existing defaults\n";
use crate::Config;
use crate::session_owner::{Admitted, Guarded, Queued, Reserved};
use crate::session_pool::{Origin, Pool};
use crate::conn::{self, ControlRequest, Exit, MachineRequest, SessionChild, Spawner};
#[cfg(feature = "ssh")]
use crate::conn::{Connection, Identity};
use crate::control::{self, Decoder, Frame as ControlFrame};
use crate::etc;
use crate::keys;
use crate::launch::{Profile, RemoteSession, Role, Source};

/// Set once the control channel has answered: from then on sshd's
/// refusals also reach the console (the file server's `NOTICE`) and its
/// log file.
static CONSOLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The recovery streak the file server charged for this generation
/// (absd_fsd::recovery): read through the control channel (read-only
/// there), checked, and required to name this boot.
fn recovery_ledger(boot: &absd_fsd::recovery::Boot) -> Result<absd_fsd::recovery::Ledger, String> {
    let path = std::str::from_utf8(absd_fsd::recovery::LEDGER).expect("ascii path");
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let ledger = absd_fsd::recovery::parse_ledger(&bytes)
        .ok_or_else(|| format!("{path}: unparsable or failed its check"))?;
    if ledger.boot != *boot {
        return Err(format!("{path}: charged for another boot"));
    }
    Ok(ledger)
}

/// Overwrites one recovery fact (a fixed-size file the file server made)
/// in place and commits it before returning: nothing is advertised on a
/// fact that is not durable, and nothing is allocated.
fn write_fact(path: &[u8], boot: &absd_fsd::recovery::Boot, action: Option<&str>) -> io::Result<()> {
    use std::io::Write as _;
    let path = std::str::from_utf8(path).expect("ascii path");
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(&absd_fsd::recovery::format_fact(boot, action))?;
    file.sync_all()
}

fn fatal(message: &str) -> ! {
    if CONSOLE.load(std::sync::atomic::Ordering::Relaxed) {
        crate::oplog::notice(&format!("{COMPONENT}: {message}; {COMPONENT} is not running"));
        crate::oplog::flush();
    } else {
        say!("{COMPONENT}: {message}");
    }
    std::process::exit(1);
}

/// Reads one configuration file: its settings, or `None` when it does not
/// exist. Any other failure, or a malformed file, refuses the start.
fn remote_unavailable(config: &Config, slots: usize, message: &str) -> ! {
    if absd_runtime::local_terminal_handle() != 0 {
        say!("SSH UNAVAILABLE {message}; local console remains available");
        run_local_only(config.clone(), slots, false)
    }
    fatal(message)
}

fn configuration<T>(path: &str, parse: fn(&[u8]) -> Result<T, String>, config: &Config, slots: usize) -> Option<T> {
    match std::fs::read(path) {
        Ok(text) => Some(parse(&text).unwrap_or_else(|e| {
            remote_unavailable(config, slots, &format!("{path}: {e}{FIX_THE_FILE}"))
        })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => remote_unavailable(config, slots, &format!("{path}: {error}")),
    }
}

fn private_filter_enabled(config: &Config, slots: usize) -> bool {
    use std::io::Read as _;
    const PATH: &str = "/etc/network-filter.conf";
    let file = match std::fs::File::open(PATH) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return false,
        Err(error) => remote_unavailable(config, slots, &format!("{PATH}: {error}")),
    };
    let mut bytes = Vec::with_capacity(32);
    file.take(32)
        .read_to_end(&mut bytes)
        .unwrap_or_else(|error| remote_unavailable(config, slots, &format!("{PATH}: {error}")));
    absd_net::frame_policy::parse_profile(&bytes)
        .unwrap_or_else(|error| remote_unavailable(config, slots, &format!("{PATH}: {error}")))
}

/// The entropy sshd uses for its host key and, through sunset, for every
/// key exchange: the ABSD runtime's RDRAND provider, which refuses unless CPUID
/// reports RDRAND and a self-test of the instruction passes.
fn entropy() -> io::Result<()> {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    getrandom::fill(&mut a).map_err(|e| io::Error::other(format!("{e}")))?;
    getrandom::fill(&mut b).map_err(|e| io::Error::other(format!("{e}")))?;
    if a == b || a == [0; 32] {
        return Err(io::Error::other("entropy draws repeat"));
    }
    Ok(())
}

/// One tick: the shortest bounded wait the kernel's `transfer` makes.
const PIPE_WAIT_TICKS: u64 = 1;
const ERROR_TIMEOUT: i64 = -110;

pub struct AbsdChild {
    /// `None` once handed to the session ender (`Ending`).
    child: Option<Child>,
    document: Option<crate::document::native::Ticket>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    /// Reaped (its exit seen, or killed and waited), or being ended.
    ended: bool,
    /// Earliest next timed status query for a child last observed alive.
    next_wait: Option<Instant>,
    /// Output was read since stdin last took bytes (absd-coord #227).
    output_moved: bool,
    /// The shell's session control channel (sshd's ends).
    control: Option<Control>,
    control_lost: bool,
    terminal: Option<absd_runtime::terminal::Publisher>,
    foreground: Option<DirectControl>,
    provenance: crate::keyboard_wire::Provenance,
    pid: u32,
    program: String,
    /// Held for its `Drop`, which releases the session's slots after this
    /// child is gone (fields drop after `AbsdChild::drop` runs); moved to
    /// the `Ending` when the child is ended through its shell.
    binding: Option<Binding>,
    /// #225: a shell's standing with the application network issuer
    /// (temporary sshd-hosted adapter, `appnet_session.rs`). Dropped, and
    /// so revoked, the moment the session is ended.
    appnet: Option<AppnetLease>,
    /// #225: an operator configuration request held while application
    /// grants drain (bounded by `appnet_session::HOLD_MS`).
    held_configuration: Option<Vec<u8>>,
}

/// #225 temporary adapter types (`appnet_session.rs`).
type AppnetIssuer = crate::appnet_session::Issuer<crate::appnet_session::KernelChannel, absd_net::stream::Session, absd_net::datagram::Endpoint>;
type AppnetLease = crate::appnet_session::Lease<crate::appnet_session::KernelChannel, absd_net::stream::Session, absd_net::datagram::Endpoint>;

struct DirectControl {
    events: u64,
    requests: u64,
    decoder: crate::keyboard_wire::Decoder,
    owner: crate::foreground::Direct,
    partial_since: Option<u64>,
    out: Vec<u8>,
    /// The child closed its requests end on a frame boundary: it gave up
    /// the keyboard, not its session. Nothing more is read or written.
    released: bool,
}
impl DirectControl {
    fn new((events, requests): (u64,u64), provenance: crate::keyboard_wire::Provenance) -> Self {
        let owner = crate::foreground::Direct::new(provenance);
        let mut bytes = [0; crate::keyboard_wire::MAX_FRAME];
        let n = owner.hello().encode(&mut bytes).unwrap();
        Self { events, requests, decoder: crate::keyboard_wire::Decoder::new(crate::keyboard_wire::Direction::ChildToOwner), owner, partial_since: None, out: bytes[..n].to_vec(), released: false }
    }
    fn enqueue(&mut self, frame: crate::keyboard_wire::Frame) -> io::Result<()> {
        let mut bytes = [0; crate::keyboard_wire::MAX_FRAME];
        let n = frame.encode(&mut bytes).map_err(|_| io::Error::other("foreground frame"))?;
        if self.out.len() + n > 512 { return Err(io::Error::other("foreground queue full")); }
        self.out.extend_from_slice(&bytes[..n]); Ok(())
    }
    fn flush(&mut self) -> io::Result<bool> {
        if self.released || self.out.is_empty() { return Ok(false); }
        match crate::pipe_write::write(&self.out,
            ||fsd_client::pipe_info(self.events),
            |bytes|absd_runtime::write_within(self.events,bytes,PIPE_WAIT_TICKS))? {
            Some(n) if n>0 => {self.out.drain(..n);Ok(true)}
            _=>Ok(false),
        }
    }

    /// After a failed events write: the child closed its whole endpoint and
    /// left nothing in it (a program that connected, then dropped it, or one
    /// that exited). Undeliverable replies are discarded with the endpoint.
    /// Unread request bytes are not judged here: they make this loss, so a
    /// torn or malformed request still fails closed whatever was queued.
    fn release_if_closed(&mut self) -> bool {
        if self.partial_since.is_none() && matches!(fsd_client::pipe_info(self.requests), Ok([0,_,_,0])) {
            self.released = true; self.out.clear();
        }
        self.released
    }

    fn request(&mut self) -> Result<Option<ControlRequest>, String> {
        if self.released { return Ok(Some(ControlRequest::ForegroundReleased)); }
        let now=absd_runtime::ticks();
        if self.partial_since.is_some_and(|since|now.saturating_sub(since)>=crate::keyboard_wire::TRANSITION_TICKS) { return Err("foreground partial request expired".into()); }
        if let Some(frame) = self.owner.pending() { return Ok(Some(foreground_request(frame))); }
        let [available,_,readers,writers] = fsd_client::pipe_info(self.requests).map_err(|e| format!("foreground requests {e}"))?;
        if readers != 1 { return Err("foreground requests reader is not exclusive".into()); }
        if available == 0 && writers == 0 {
            // Closing the endpoint releases the keyboard; the program keeps
            // its output and its exit. Only a torn request fails closed.
            if self.partial_since.is_some() { return Err("foreground child closed mid-request".into()); }
            self.released = true; self.out.clear();
            return Ok(Some(ControlRequest::ForegroundReleased));
        }
        if available == 0 { return Ok(None); }
        // One byte at a time: never lose the tail after a complete request.
        let mut byte = [0];
        for _ in 0..available.min(60) {
            match absd_runtime::read_within(self.requests, &mut byte, 0) {
                Ok(1) => {
                    self.partial_since.get_or_insert(now);
                    if let Some(frame) = self.decoder.push(byte[0]).map_err(|_| "foreground malformed")? {
                    self.partial_since=None;
                    if let Some(reply) = self.owner.request(frame).map_err(|_| "foreground request")? { self.enqueue(reply).map_err(|e|e.to_string())?; }
                    return Ok(self.owner.pending().map(foreground_request));
                    }
                },
                Err(ERROR_TIMEOUT) => break,
                _ => return Err("foreground request pipe ended".into()),
            }
        }
        Ok(None)
    }
}
fn foreground_request(frame: crate::keyboard_wire::Frame) -> ControlRequest {
    let mut bytes = [0; crate::keyboard_wire::MAX_FRAME];
    let n = frame.encode(&mut bytes).unwrap(); ControlRequest::Foreground(bytes[..n].to_vec())
}
impl Drop for DirectControl {
    fn drop(&mut self) { let _ = absd_runtime::close(self.events); let _ = absd_runtime::close(self.requests); }
}

/// How long a shell gets, once it has read `END`, to kill and reap its
/// commands and exit, before sshd kills it (which would leave its commands
/// to init). Killing and reaping are kernel calls; what else the shell does
/// then (closing a redirection's file) is one file server request.
const END_GRACE: Duration = Duration::from_millis(1000);

/// How long a shell that has not yet read `END` is waited for. It reads the
/// channel between its own steps; the steps that do not look at it are a
/// program load or a file server request (a redirection's copy, an open),
/// which end when the file server serves them, and a busy file server can
/// take seconds. Only a shell that has not read `END` in this long is
/// killed unread: the same bound sshd gives sessions after a shutdown
/// request, so the time a session end takes is bounded, and a kill before
/// it is never the result of the file server being busy.
const END_UNREAD_LIMIT: Duration = SHUTDOWN_GRACE;

/// Original custody until an outcome is observed. Accounted children use
/// whole-tree end intent; legacy shells retain their bounded `END` grace.
enum EndingChild {Process(Child),Failed(absd_runtime::process::FailedStart)}
struct Ending {
    child: EndingChild,
    control: Option<Control>,
    accounted:bool,
    intent:bool,
    last_error:Option<String>,
    document:Option<crate::document::native::Completion>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    pid: u32,
    since: Instant,
    /// The whole `END` frame is in the events pipe.
    sent: bool,
    /// When the events pipe was first seen empty after `sent`: the shell
    /// has read `END` (and whatever preceded it).
    read: Option<Instant>,
    _binding: Option<Binding>,
}

thread_local! {
    /// Sessions being ended, driven by the main loop (`drive_endings`).
    static ENDING: RefCell<Vec<Ending>> = const { RefCell::new(Vec::new()) };
}

impl Ending {
    /// One look: `END` out, output read and dropped (a shell blocked on a
    /// full output pipe could not act), exit seen. `true` once done.
    fn request_intent(&mut self)->io::Result<()>{
        match &mut self.child{
            EndingChild::Process(child)=>child.request_end(),
            EndingChild::Failed(child)=>child.request_end().map_err(|code|io::Error::from_raw_os_error(-code as i32)),
        }
    }
    fn note_error(&mut self,error:impl std::fmt::Display){
        let error=error.to_string();if self.last_error.as_ref()!=Some(&error){say!("SSH SESSION END indeterminate pid={} error={error}",self.pid);self.last_error=Some(error);}
    }
    fn step(&mut self, now: Instant) -> bool {
        if self.accounted{
            if !self.intent{return false;}
            let mut buf=[0u8;1024];for _ in 0..8{
                let out=read_pipe(&mut self.stdout,&mut buf);let err=read_pipe(&mut self.stderr,&mut buf);
                if !matches!(out,Ok(Some(n))if n>0) && !matches!(err,Ok(Some(n))if n>0){break;}
            }
            return match &mut self.child{
                EndingChild::Process(child)=>match child.try_reap(){
                    Ok(Some(status))=>{
                        if let Some(completion)=self.document.take(){completion.finished(session_exit(status));}
                        crate::oplog::ending_result(self.pid,false,now.saturating_duration_since(self.since).as_millis(),-1,Ok(status.success()));true},
                    Ok(None)=>false,Err(error)=>{self.note_error(error);false},
                },
                EndingChild::Failed(child)=>match child.try_reap(){
                    Ok(Some(record))=>{say!("SSH SESSION END failed_start=true outcome={}",crate::oplog::outcome_summary(&record));true},
                    Ok(None)=>false,Err(error)=>{self.note_error(format!("failed-start reap {error}"));false},
                },
            };
        }
        let Some(control)=self.control.as_mut()else{return false;};
        if !self.sent {
            match control.flush() {
                Ok(_) => self.sent = control.out.is_empty(),
                // The shell's end is gone: it has exited or is exiting.
                Err(_) => self.sent = true,
            }
        }
        let mut buf = [0u8; 1024];
        for _ in 0..8 {
            let out = read_pipe(&mut self.stdout, &mut buf);
            let err = read_pipe(&mut self.stderr, &mut buf);
            if !matches!(out, Ok(Some(n)) if n > 0) && !matches!(err, Ok(Some(n)) if n > 0) {
                break;
            }
        }
        if self.sent && self.read.is_none() && control.unread() == Some(0) {
            self.read = Some(now);
        }
        let took = now.saturating_duration_since(self.since).as_millis();
        // `read=` is how long the shell took to read `END` (-1: not seen,
        // as when it exited on its input's end alone).
        let read = self.read.map_or(-1, |at| {
            at.saturating_duration_since(self.since).as_millis() as i64
        });
        let expired = match self.read {
            Some(at) => now >= at + END_GRACE,
            None => now >= self.since + END_UNREAD_LIMIT,
        };
        let EndingChild::Process(child)=&mut self.child else{return false;};
        match child.try_wait() {
            Ok(None) if !expired => false,
            Ok(None) => {
                let _ = child.kill();
                if child.wait().is_err(){return false;}
                say!(
                    "SSH SESSION END pid={} sent={} exited=false forced=true ms={took} read={read}",
                    self.pid,
                    u8::from(self.sent)
                );
                true
            }
            Ok(Some(status)) => {
                crate::oplog::ending_result(self.pid, self.sent, took, read, Ok(status.success()));
                true
            }
            Err(error) => {
                let keep=self._binding.as_ref().is_some_and(|b|b.permit.sealed());
                crate::oplog::ending_result(self.pid, self.sent, took, read, Err(error));
                // An unsealed ending may be discarded, but neither caller
                // may report its process as reaped on a failed wait.
                if !keep { self._binding.take(); }
                !keep
            }
        }
    }
}

/// Drives every session being ended. Whether any still is.
fn drive_endings(now: Instant) -> bool {
    ENDING.with(|list| {
        let mut list = list.borrow_mut();
        if list.iter().any(|ending|ending.accounted && !ending.intent){
            let mut refused=false;
            let submitted=absd_runtime::process::with_end_intents(||{
                for ending in list.iter_mut().filter(|ending|ending.accounted && !ending.intent){
                    match ending.request_intent(){Ok(())=>ending.intent=true,Err(error)=>{ending.note_error(error);refused=true;}}
                }
            });
            if let Err(code)=submitted{
                for ending in list.iter_mut().filter(|ending|ending.accounted && !ending.intent){ending.note_error(format!("intent negotiation {code}"));}
                return !list.is_empty();
            }
            if refused{return !list.is_empty();}
        }
        list.retain_mut(|ending| {
            if !ending.step(now){return true;}
            if let Some(binding)=&ending._binding { binding.process_ended(); }
            false
        });
        !list.is_empty()
    })
}

/// How often an idle control channel is looked at for a request.
const CONTROL_LOOK: Duration = Duration::from_millis(10);

/// sshd's ends of a session control channel (`control.rs`): it writes
/// events, reads requests. Created before the shell starts, since a handle
/// reaches a process only when it is spawned.
struct Control {
    events: u64,
    requests: u64,
    decoder: Decoder,
    /// Framed bytes not yet taken by the events pipe.
    out: Vec<u8>,
    /// A ^C not yet framed (several unsent ones are one: the shell only
    /// needs to know that one came).
    interrupt: bool,
    next_look: Instant,
}

impl Control {
    fn new((events, requests): (u64, u64)) -> Self {
        Control {
            events,
            requests,
            decoder: Decoder::new(control::REQUESTS),
            out: Vec::new(),
            interrupt: false,
            next_look: Instant::now(),
        }
    }

    /// Bytes in the events pipe the shell has not read yet.
    fn unread(&self) -> Option<u64> {
        fsd_client::pipe_info(self.events)
            .ok()
            .map(|[available, ..]| available)
    }

    /// Moves queued events into the pipe as far as it takes them. `Err`
    /// once the shell's end is gone.
    fn flush(&mut self) -> Result<bool, i64> {
        if self.out.is_empty() && std::mem::take(&mut self.interrupt) {
            self.out = control::interrupt();
        }
        let mut moved = false;
        while !self.out.is_empty() {
            match crate::pipe_write::write(&self.out,
                ||fsd_client::pipe_info(self.events),
                |bytes|absd_runtime::write_within(self.events,bytes,PIPE_WAIT_TICKS)) {
                Ok(Some(n)) if n>0 => { self.out.drain(..n); moved=true; }
                Ok(_) => break,
                Err(_) => return Err(-32),
            }
            if self.out.is_empty() && std::mem::take(&mut self.interrupt) {
                self.out = control::interrupt();
            }
        }
        Ok(moved)
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = absd_runtime::close(self.events);
        let _ = absd_runtime::close(self.requests);
    }
}

/// The file server slots (channel numbers; 0 is the control channel) one
/// session holds. Released when the session's child has ended.
pub(super) struct Binding {
    task: bool,
    pub(super) permit: absd_fsd::session::Permit,
    pool: Rc<RefCell<Pool>>,
    slots: Vec<usize>,
    origin: Origin,
}

impl Binding {
    pub(super) fn process_ended(&self) {
        crate::document::settle_process_end(&self.permit);
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        let Some(&primary) = self.slots.first() else {
            return;
        };
        // SESSION_SEAL owns RELEASE for the entire legacy binding.
        // Never race it with a second release or recycle its pool slots.
        if self.permit.sealed() {return;}
        let mut frame = Frame::request(op::RELEASE).u8(primary as u8);
        if let Some(start) = self.permit.request() { frame = frame.bytes(&start.encode()); }
        let frame = frame.finish();
        match fsd_client::request_on(0, frame) {
            Ok((closed, _)) if closed >= 0 => {
                info!(
                    "SSH FS RELEASE slot={primary} spares={:?} closed={closed}",
                    &self.slots[1..]
                )
            }
            other => {
                // The file server may still hold the old binding. Reusing
                // this channel would assign its authority to a new session.
                // A direct stderr marker avoids a recursive FSD log request.
                say!(
                    "SERVED SERVICE FAULT component={COMPONENT} reason=fsd-release slot={primary} result={other:?}"
                );
                std::process::exit(1);
            }
        }
        self.pool.borrow_mut().release(self.origin, &self.slots);
    }
}

/// What a session may see and change: the ceiling every process it starts
/// derives its own authority from.
fn session_mounts(id: u64) -> Vec<Mount> {
    vec![
        Mount::new(b"/home/operator", true),
        Mount::new(format!("/tmp/session-{id}").as_bytes(), true),
        Mount::new(b"/bin", false),
        Mount::new(b"/etc", false),
        // The manual (man(1)): rendered pages, read-only like /bin.
        Mount::new(b"/share", false),
        // The file server's and sshd's logs, written only by them.
        Mount::new(absd_fsd::log::DIR, false),
        // The maintenance inspector's report, written only by it. The
        // server grants this ceiling only in a boot with the inspector
        // channel attached and drops it otherwise, so an ordinary boot's
        // sessions are unchanged.
        Mount::new(absd_fsd::maintenance::DIR, false),
    ]
}

/// Binds a free slot (and, for a shell, spares) to a session's mounts.
/// A slot some earlier session's processes still hold is refused by the
/// server (busy) and skipped.
fn bind(pool: &Rc<RefCell<Pool>>, mounts: &[Mount], spares_wanted: usize, origin: Origin, permit: absd_fsd::session::Permit) -> io::Result<Binding> {
    let free = pool.borrow().free(origin);
    for (at, &primary) in free.iter().enumerate() {
        let after = &free[at + 1..];
        // An admitted shell receives its full bounded pipeline allotment.
        if after.len() < spares_wanted { break; }
        let spares: Vec<usize> = after
            .iter()
            .copied()
            .take(spares_wanted)
            .collect();
        for &slot in std::iter::once(&primary).chain(&spares) {
            // A reply an earlier holder never read would reach the next.
            let _ = fsd_client::drain_reply(slot);
        }
        let mut frame = Frame::request(op::BIND)
            .u8(primary as u8)
            .u8(spares.len() as u8);
        for spare in &spares {
            frame = frame.u8(*spare as u8);
        }
        frame = frame.mounts(mounts);
        if let Some(start) = permit.request() { frame = frame.bytes(&start.encode()); }
        match fsd_client::request_on(0, frame.finish()) {
            Ok((0, _)) => {
                let mut claimed = pool.borrow_mut();
                let mut slots = vec![primary];
                slots.extend(&spares);
                claimed.claim(origin, &slots);
                drop(claimed);
                let binding = Binding {
                    task: false,
                    permit,
                    pool: pool.clone(),
                    slots,
                    origin,
                };
                binding.permit.legacy(&binding.slots).map_err(|_|crate::session_owner::closed())?;
                return Ok(binding);
            }
            Ok((status::BUSY, _)) => continue,
            Ok((code, _)) => {
                return Err(io::Error::other(format!(
                    "file server refused the binding: {code}"
                )));
            }
            Err(code) => {
                return Err(io::Error::other(format!(
                    "file server control channel: {code}"
                )));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::ResourceBusy,
        "no free file server slot",
    ))
}

fn read_pipe<P: AsRawHandle>(pipe: &mut Option<P>, buf: &mut [u8]) -> io::Result<Option<usize>> {
    crate::pipe_read::read(
        pipe,
        buf,
        |p| fsd_client::pipe_info(p.as_raw_handle()),
        |p, bytes| absd_runtime::read_within(p.as_raw_handle(), bytes, PIPE_WAIT_TICKS),
    )
}

/// Bytes wait in a child output pipe (an unknown observation counts).
fn holds_output<P: AsRawHandle>(pipe: &Option<P>) -> bool {
    pipe.as_ref()
        .is_some_and(|p| crate::pipe_write::holds(fsd_client::pipe_info(p.as_raw_handle())))
}

impl SessionChild for AbsdChild {
    fn read_stdout(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let got = read_pipe(&mut self.stdout, buf);
        self.output_moved |= matches!(got, Ok(Some(n)) if n > 0);
        got
    }
    fn read_stderr(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let got = read_pipe(&mut self.stderr, buf);
        self.output_moved |= matches!(got, Ok(Some(n)) if n > 0);
        got
    }
    fn write_stdin(&mut self, buf: &[u8]) -> io::Result<Option<usize>> {
        if let Some(ticket) = &self.document {
            ticket.cancel();
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let Some(p) = self.stdin.as_ref() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let handle = p.as_raw_handle();
        let (stdout, stderr) = (&self.stdout, &self.stderr);
        crate::pipe_write::stdin(
            &mut self.output_moved,
            || holds_output(stdout) || holds_output(stderr),
            buf,
            || fsd_client::pipe_info(handle),
            |bytes| absd_runtime::write_within(handle, bytes, PIPE_WAIT_TICKS),
        )
    }
    fn close_stdin(&mut self) {
        if self.document.is_some() {
            return;
        }
        self.stdin = None;
    }
    fn try_wait(&mut self) -> io::Result<Option<Exit>> {
        if let Some(ticket) = &self.document {
            let exit = ticket.exit();
            if exit.is_some() && let Some(binding)=&self.binding { binding.process_ended(); }
            self.ended |= exit.is_some();
            return Ok(exit);
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(Some(Exit::Abnormal));
        };
        let status = crate::child_wait::poll(&mut self.next_wait, Instant::now(), || {
            if fsd_client::private_channel_active(){child.try_reap()}else{child.try_wait()}
        })?;
        if status.is_some() && let Some(binding)=&self.binding { binding.process_ended(); }
        self.ended |= status.is_some();
        Ok(status.map(session_exit))
    }
    fn final_wait(&mut self) -> io::Result<Option<Exit>> {
        crate::child_wait::due_now(&mut self.next_wait);
        self.try_wait()
    }
    fn terminate(&mut self) {
        if let Some(ticket) = &self.document {
            ticket.cancel();
            return;
        }
        if self.ended {
            return;
        }
        self.ended = true;
        self.appnet = None;
        let Some(mut child) = self.child.take() else {
            return;
        };
        // Its input ends too: a shell at its prompt exits on that alone.
        self.stdin = None;
        if fsd_client::private_channel_active(){
            ENDING.with(|list|list.borrow_mut().push(Ending{child:EndingChild::Process(child),control:self.control.take(),accounted:true,intent:false,last_error:None,document:None,stdout:self.stdout.take(),stderr:self.stderr.take(),pid:self.pid,since:Instant::now(),sent:false,read:None,_binding:self.binding.take()}));
            return;
        }
        match self.control.take() {
            Some(mut control) => {
                control.out.extend(control::end());
                let mut ending = Ending {
                    child:EndingChild::Process(child),
                    control:Some(control),accounted:false,intent:false,last_error:None,document:None,
                    stdout: self.stdout.take(),
                    stderr: self.stderr.take(),
                    pid: self.pid,
                    since: Instant::now(),
                    sent: false,
                    read: None,
                    _binding: self.binding.take(),
                };
                if ending.step(Instant::now()) {
                    if let Some(binding)=&ending._binding {binding.permit.process_ended();}
                } else {
                    ENDING.with(|list| list.borrow_mut().push(ending));
                }
            }
            // No control channel: an `exec` program without the spawn
            // right, which has no children; it ends now.
            None => {
                let _ = child.kill();
                if child.wait().is_ok() && let Some(binding)=&self.binding { binding.process_ended(); }
            }
        }
    }
    fn has_input_controller(&self) -> bool {
        self.control.is_some() || self.control_lost
    }
    fn interrupt(&mut self) -> bool {
        let Some(control) = self.control.as_mut() else {
            return false;
        };
        control.interrupt = true;
        self.pump_control();
        true
    }
    fn pump_control(&mut self) -> bool {
        if let Some(foreground) = self.foreground.as_mut() {
            // A closed endpoint is a release (see `control_request`); any other
            // events failure is loss, and the supervisor takes its final status
            // look before forcing the child.
            return match foreground.flush() {
                Ok(moved) => moved,
                Err(_) if foreground.release_if_closed() => true,
                Err(_) => { self.foreground = None; self.control_lost = true; true }
            };
        }
        let Some(control) = self.control.as_mut() else {
            return false;
        };
        let mut answered = false;
        if let Some(crate::appnet_session::Answer(status, text)) = self.appnet.as_ref().and_then(|lease| lease.take_answer()) {
            answered = true;
            control.out.extend(control::reply(status, &text));
        }
        match control.flush() {
            Ok(moved) => moved || answered,
            Err(code) => {
                say!("{COMPONENT}: session control events pipe: {code}; channel closed");
                self.control = None;
                self.control_lost = true;
                true
            }
        }
    }
    fn control_request(&mut self, now: Instant) -> Result<Option<ControlRequest>, String> {
        if std::mem::take(&mut self.control_lost) { return Err("session control events pipe lost".into()); }
        if let Some(foreground) = self.foreground.as_mut() {
            let next = foreground.request();
            if matches!(next, Ok(Some(ControlRequest::ForegroundReleased))) { self.foreground = None; }
            return next;
        }
        match self.read_request(now) {
            Ok(request) => Ok(request),
            Err(reason) => self.control_ended(reason),
        }
    }
    fn terminal_changed(&mut self, terminal: &crate::tty::Terminal) -> io::Result<()> {
        if let Some(publisher) = self.terminal.as_mut() {
            publisher.update(absd_runtime::terminal::Size { columns: terminal.size.columns, rows: terminal.size.rows, source: terminal.size.source })
                .map_err(|code| io::Error::other(format!("terminal metadata update: {code}")))?;
        }
        Ok(())
    }

    fn path_query(&mut self, query: &crate::tty::completion::Query) -> bool {
        let Some(control) = self.control.as_mut() else { return false; };
        let Ok(bytes) = control::encode(control::PATH_QUERY, &query.encode()) else { return false; };
        // Leave room for an interrupt and a synchronous acknowledgement.
        // Never accumulate queries behind an outstanding event.
        if !control.out.is_empty() || control.interrupt
            || control.unread() != Some(0)
        {
            return false;
        }
        control.out = bytes;
        self.pump_control();
        self.control.is_some()
    }

    fn control_reply(&mut self, status: u8, text: &str) {
        if let Some(control) = self.control.as_mut() {
            control.out.extend(control::reply(status, text));
        }
        self.pump_control();
    }
    fn foreground_provenance(&self) -> crate::keyboard_wire::Provenance { self.provenance }
    fn terminal_fifo_empty(&self) -> io::Result<bool> {
        let pipe = self.stdin.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        let [available,_,readers,_] = fsd_client::pipe_info(pipe.as_raw_handle()).map_err(|e|io::Error::other(format!("terminal FIFO {e}")))?;
        if readers == 0 { return Err(io::ErrorKind::BrokenPipe.into()); }
        Ok(available == 0)
    }
    fn foreground_outstanding(&self) -> io::Result<(usize,usize)> {
        let (events,queued) = if let Some(direct) = self.foreground.as_ref() { (direct.events,direct.out.len()) }
            else if let Some(control) = self.control.as_ref() { (control.events,control.out.len() + usize::from(control.interrupt) * 3) }
            else { return Err(io::ErrorKind::BrokenPipe.into()); };
        let [available,free,readers,writers] = fsd_client::pipe_info(events).map_err(|e|io::Error::other(format!("foreground observation {e}")))?;
        if readers == 0 || writers != 1 { return Err(io::ErrorKind::BrokenPipe.into()); }
        Ok((available as usize + queued, (free as usize).saturating_sub(queued)))
    }
    fn foreground_event(&mut self, bytes: &[u8], key: bool) -> io::Result<bool> {
        // Controls precede keys. Keys are never added to an unforwarded
        // owner queue: retirement therefore has no hidden key suffix to drain.
        if key { self.pump_control(); }
        let (outstanding,free) = self.foreground_outstanding()?;
        let length = bytes.len() + if self.control.is_some() {3} else {0};
        if key && (outstanding.saturating_add(length) > 512 || free < length + 64) { return Ok(false); }
        let (events, encoded) = if let Some(direct) = self.foreground.as_mut() {
            let mut decoder = crate::keyboard_wire::Decoder::new(crate::keyboard_wire::Direction::ProducerToOwner);
            let mut frame = None;
            for &b in bytes { frame = decoder.push(b).map_err(|_|io::Error::other("foreground event malformed"))?; }
            let reply=direct.owner.event(frame.ok_or_else(||io::Error::other("foreground partial event"))?).map_err(|_|io::Error::other("foreground event state"))?;
            let Some(reply)=reply else {return Ok(true);};
            if !key {direct.enqueue(reply)?;return Ok(true);}
            if !direct.out.is_empty() {return Ok(false);}
            let mut encoded=[0;crate::keyboard_wire::MAX_FRAME];
            let n=reply.encode(&mut encoded).map_err(|_|io::Error::other("foreground key encoding"))?;
            (direct.events,encoded[..n].to_vec())
        } else if let Some(control) = self.control.as_mut() {
            let encoded=control::encode(control::FOREGROUND_EVENT, bytes).map_err(|_|io::Error::other("foreground envelope"))?;
            if !key {
                if control.out.len()+encoded.len()>576 {return Ok(false);}
                control.out.extend(encoded);return Ok(true);
            }
            if !control.out.is_empty() || control.interrupt {return Ok(false);}
            (control.events,encoded)
        } else {return Err(io::ErrorKind::BrokenPipe.into());};
        match crate::pipe_write::write(&encoded, ||fsd_client::pipe_info(events),
            |bytes|absd_runtime::write_within(events,bytes,PIPE_WAIT_TICKS)) {
            Ok(Some(n)) if n==encoded.len()=>Ok(true),
            Ok(None)|Ok(Some(0))=>Ok(false),
            _=>{
                // A partial frame may not be followed by a retirement frame.
                // Reset upstream locally and close the affected conversation.
                self.foreground=None;self.control_lost=true;
                self.terminate();Err(io::Error::other("foreground partial/lost key write"))
            }
        }
    }
    fn audit_pid(&self) -> Option<u64> { Some(self.pid as u64) }
    fn readiness_handles(&self) -> Vec<u64> {
        let mut handles = Vec::new();
        if let Some(pipe) = &self.stdout {
            handles.push(pipe.as_raw_handle());
        }
        if let Some(pipe) = &self.stderr {
            handles.push(pipe.as_raw_handle());
        }
        if let Some(control) = &self.control {
            handles.push(control.requests);
        }
        if let Some(direct) = &self.foreground {
            handles.push(direct.requests);
        }
        if let Some(lease) = &self.appnet {
            handles.extend(lease.readiness_handles());
        }
        handles
    }
    fn describe(&mut self) -> String {
        // Named: the one process of this session sshd holds a handle to.
        // The shell starts its commands itself, in the foreground only, so
        // while it asks it has none running.
        let mut text = format!("  PID PROGRAM\n{:>5} {}\n", self.pid, self.program);
        // Counted: whoever else holds this session's input or its file
        // server channels (an interrupted or disconnected command's own
        // children, which init adopted), from the kernel's handle counts
        // on the ends sshd holds. sshd cannot name them.
        let input = self
            .stdin
            .as_ref()
            .and_then(|pipe| fsd_client::pipe_info(pipe.as_raw_handle()).ok())
            .map_or(0, |[_, _, readers, _]| readers.saturating_sub(1));
        let channels = fsd_client::channels();
        let holders: u64 = self
            .binding
            .iter()
            .flat_map(|binding| binding.slots.iter())
            .filter_map(|&slot| channels.get(slot))
            .filter_map(|&(request, _)| fsd_client::pipe_info(request).ok())
            .map(|[_, _, _, writers]| writers.saturating_sub(2))
            .sum();
        text.push_str(&format!(
            "other holders: input {input}, file server channels {holders}\n"
        ));
        text
    }
}

impl AbsdChild {
    /// Qualification only (`--qualification-controls`): kills the shell
    /// without `END`, as every end path did before the protocol.
    fn kill_without_end(&mut self) {
        if fsd_client::private_channel_active(){
            self.terminate();say!("SSH QUALIFICATION SHELL END QUEUED WITHOUT END pid={}",self.pid);return;
        }
        if let Some(child) = self.child.as_mut().filter(|_| !self.ended) {
            let _ = child.kill();
            say!(
                "SSH QUALIFICATION SHELL KILLED WITHOUT END pid={}",
                self.pid
            );
        }
    }

    fn control_ended(&mut self, reason: String) -> Result<Option<ControlRequest>, String> {
        self.control = None;
        self.appnet = None;
        Err(reason)
    }

    /// The shell's next whole request. An idle channel is looked at every
    /// `CONTROL_LOOK`, and read only when the look finds something.
    fn read_request(&mut self, now: Instant) -> Result<Option<ControlRequest>, String> {
        // #225: a held configuration request goes on once the application
        // grants have drained (or the bound passed); nothing else is read
        // meanwhile (the shell is waiting for its answer).
        if self.held_configuration.is_some() {
            let proceed = self.appnet.as_ref().is_none_or(|lease| lease.configuration_may_proceed(absd_runtime::boot_millis()));
            return Ok(proceed.then(|| ControlRequest::Configuration(self.held_configuration.take().unwrap())));
        }
        let Some(control) = self.control.as_mut() else {
            return Ok(None);
        };
        let requests = control.requests;
        let frame = crate::pipe_read::control_frame(
            &mut control.decoder,
            &mut control.next_look,
            now,
            CONTROL_LOOK,
            || fsd_client::pipe_info(requests),
            |bytes| absd_runtime::read_within(requests, bytes, PIPE_WAIT_TICKS),
        )?;
        match frame {
            None => Ok(None),
            Some(ControlFrame::Machine(words)) => Ok(Some(ControlRequest::Machine(words))),
            Some(ControlFrame::Clock(words)) => Ok(Some(ControlRequest::Clock(words))),
            Some(ControlFrame::PromptText(text)) => Ok(Some(ControlRequest::PromptText(text))),
            Some(ControlFrame::PathAnswer(bytes)) => crate::tty::completion::Answer::decode(&bytes)
                .map(|answer| Some(ControlRequest::PathAnswer(answer)))
                .ok_or_else(|| "invalid pathname completion answer".into()),
            Some(ControlFrame::Passwd) => Ok(Some(ControlRequest::Passwd)),
            Some(ControlFrame::Network) => Ok(Some(ControlRequest::Network)),
            Some(ControlFrame::List) => Ok(Some(ControlRequest::List)),
            Some(ControlFrame::InputMode(prompt, candidates)) => Ok(Some(ControlRequest::InputMode(prompt, candidates))),
            Some(ControlFrame::Configuration(bytes)) => {
                // Only a request that can change the system waits for the
                // application grants to drain; show and check pass at once.
                let mutating = crate::appnet_session::configuration_holds(&bytes);
                match &self.appnet {
                    Some(lease) if mutating && !lease.configuration_may_proceed(absd_runtime::boot_millis()) => {
                        self.held_configuration = Some(bytes);
                        Ok(None)
                    }
                    _ => Ok(Some(ControlRequest::Configuration(bytes))),
                }
            }
            Some(ControlFrame::Foreground(bytes)) => Ok(Some(ControlRequest::Foreground(bytes))),
            Some(ControlFrame::Service(bytes)) => Ok(Some(ControlRequest::Service(bytes))),
            // #225: answered by the issuer on a later pass (`pump_control`),
            // never by the connection; one outstanding per session.
            Some(ControlFrame::NetRelease(index)) => match &self.appnet {
                Some(lease) if lease.submit_release(index as usize) => Ok(None),
                _ => Err("net release out of turn".to_string()),
            },
            Some(other) => Err(format!("unexpected frame {other:?}")),
        }
    }
}

impl Drop for AbsdChild {
    fn drop(&mut self) {
        // The slot is released (by `binding`, after this) only once the
        // child is gone.
        if !self.ended {
            self.terminate();
        }
    }
}

/// How long session children get to finish after the shutdown notice
/// (their stdin closed) before sshd ends them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
/// After the grace: how long closed sessions get for the clients to take
/// the close and disconnect, before sshd drops the connections.
const SHUTDOWN_CLOSE: Duration = Duration::from_secs(5);
// Bound both the SSH reply and the TCP FIN below the minimum trial window.
const CONFIGURATION_REPLY_GRACE: Duration = Duration::from_secs(2);
const CONFIGURATION_CLOSE_MS: u64 = 2_000;
/// How long the stack gets to finish the TCP closes before sshd exits.
const SHUTDOWN_LINGER: Duration = Duration::from_secs(2);
/// A served boot's worker asks init for a restart with this status (kernel
/// `abi/src/program.rs`); 0 asks for a halt.
const SERVED_WORKER_RESTART_STATUS: i32 = 98;

struct NativeConfigurationStore;
impl crate::config_owner::Store for NativeConfigurationStore {
    fn call(&mut self,body:&[u8])->Result<crate::config_owner::Info,String>{
        let frame=absd_fsd::proto::Frame::request(absd_fsd::proto::op::CONFIG).bytes(body).finish();
        let (status,payload)=crate::config_owner::settled_exchange(
            |ticks|absd_runtime::fsd::request_on_within(0,frame,ticks),
            absd_runtime::fsd::reconcile_own_channel)?;
        if status<0{return Err(format!("configuration owner refused {status}; inspect config show before retry"));}
        crate::config_owner::decode_info(&payload)
    }
}
fn configuration_owner(config:&Config,cold:bool)->crate::config_owner::Owner {
    let mut read_error=None;
    // One read says both what the policy file holds and whether there is one:
    // an empty file is a file, and refused everything before as it does now.
    let (policy_file,policy_file_exists)=match std::fs::read(crate::appnet_session::POLICY_PATH){
        Ok(bytes)=>(bytes,true),
        Err(error) if error.kind()==io::ErrorKind::NotFound=>(Vec::new(),false),
        Err(error)=>{read_error=Some(format!("configuration read {}: {error}; storage outcome unavailable",crate::appnet_session::POLICY_PATH));(Vec::new(),false)},
    };
    let mut file=|path:&str,fallback:&[u8]|match std::fs::read(path){
        Ok(bytes)=>bytes,
        Err(error) if error.kind()==io::ErrorKind::NotFound=>fallback.to_vec(),
        Err(error)=>{read_error=Some(format!("configuration read {path}: {error}; storage outcome unavailable"));Vec::new()},
    };
    let logical=absd_fsd::config::PATHS.map(|path|core::str::from_utf8(path).expect("static configuration path"));
    #[cfg(feature = "ssh")]
    let authorized = file(config.authorized_keys.to_str().unwrap_or(logical[2]),b"");
    #[cfg(not(feature = "ssh"))]
    let authorized = Vec::new();
    let legacy=absd_fsd::config::Snapshot([
        file(logical[0], etc::DEFAULT_NETWORK),
        file(etc::SSHD_PATH,b""),
        authorized,
        file(etc::HOSTNAME_PATH,b"absd\n"),
        // Absent stays absent here: the interactive default is given only to
        // a store that takes it (`open_machine`).
        policy_file,
    ]);
    if let Some(error)=read_error{let mut owner=crate::config_owner::Owner::unavailable(legacy,error);owner.runtime_available=!cold;return owner;}
    #[cfg(feature = "ssh")]
    if config.authorized_keys!=std::path::Path::new(logical[2]){
        let mut owner=crate::config_owner::Owner::unavailable(legacy,"configuration administration requires the canonical /ssh/authorized_keys consumer".into());owner.runtime_available=!cold;return owner;
    }
    // An empty sshd.conf means existing defaults; the stored representation is
    // nonempty without changing that parser's semantics.
    let mut legacy=legacy;if legacy.0[1].is_empty(){legacy.0[1]=EXISTING_DEFAULTS.to_vec();}
    // A matching subnet alone never selects a virtual network's resolver.
    let resolver = std::fs::read("/etc/network-filter.conf").ok()
        .is_some_and(|bytes| absd_net::frame_policy::parse_profile(&bytes) == Ok(true))
        .then_some(absd_net::appnet::QEMU_USER_RESOLVER);
    let mut owner=crate::config_owner::Owner::open_network_machine(&mut NativeConfigurationStore,legacy,policy_file_exists,resolver);
    if cold{owner.runtime_available=false;owner.active_id=0;}
    owner
}

fn install_configuration_settings(config:&mut Config,spawner:&mut ServedOwner,authorized:&mut Vec<[u8;32]>,snapshot:&absd_fsd::config::Snapshot){
    let settings=etc::parse_sshd(&snapshot.0[1]).expect("validated sshd settings");
    config.listen=format!("0.0.0.0:{}",settings.port);config.max_connections=settings.max_connections;
    config.limits.auth_timeout=settings.login_grace;config.limits.idle_timeout=settings.idle_timeout;config.limits.max_auth_failures=settings.max_auth_tries;
    spawner.config=config.clone();spawner.pool.borrow_mut().set_remote_limit(settings.max_connections);
    *authorized=keys::parse_authorized(core::str::from_utf8(&snapshot.0[2]).expect("validated UTF8")).expect("validated public keys");
}

struct AccountedPreparation;
fn queue_document_ending(documents:&Rc<RefCell<crate::document::native::Issuer>>,stack:&mut impl absd_net::stream::Service){
    if let Some((mut child,binding,completion))=documents.borrow_mut().take_cancelled(stack){
        ENDING.with(|list|list.borrow_mut().push(Ending{stdout:child.stdout.take(),stderr:child.stderr.take(),pid:child.id(),child:EndingChild::Process(child),control:None,accounted:true,intent:false,last_error:None,document:Some(completion),since:Instant::now(),sent:false,read:None,_binding:Some(binding)}));
    }
}
impl Drop for AccountedPreparation{fn drop(&mut self){
    fsd_client::cancel_next_child();absd_runtime::process::cancel_root_next_child();
    absd_runtime::session::cancel_next_child();absd_runtime::foreground::cancel_next_child();
    absd_runtime::netchan::cancel_next_child();absd_runtime::terminal::cancel_next_child();
}}

/// What a session start holds between its preparation and its child's
/// existence: across one `Command::spawn`, or across loop passes (#234).
struct Prepared {
    construction: Option<absd_runtime::process::ConstructionScope>,
    _preparation: Option<AccountedPreparation>,
    document: Option<(absd_net::datagram::Address, u64)>,
    accounted: bool,
    /// The child's spawn right (launch.rs), applied at its spawn only.
    spawn: bool,
    binding: Binding,
    control_ticket: Option<absd_runtime::child_endpoints::Ticket<1>>,
    control: Option<Control>,
    network_ticket: Option<absd_runtime::child_endpoints::Ticket<{absd_runtime::netchan::MAX}>>,
    net_channels: Option<Vec<crate::appnet_session::KernelChannel>>,
    foreground_ticket: Option<absd_runtime::child_endpoints::Ticket<1>>,
    foreground: Option<DirectControl>,
    publisher_ticket: Option<absd_runtime::terminal::PublisherTicket>,
    publisher: Option<absd_runtime::terminal::Publisher>,
    provenance: crate::keyboard_wire::Provenance,
    argv: Vec<String>,
    request_sha256: String,
    origin: Origin,
}

/// #234: the one predicate that selects the session-start path
/// (`ServedOwner::start`) and names it in `SSH SESSION STARTS mode=`. It
/// reads the runtime's selected transport profile (`runtime/src/fsd.rs`
/// `private_channel_active`, a plain read of `state().private`); no side
/// effects.
fn resumable_starts() -> bool { fsd_client::private_channel_active() }

/// #234: std's resumable construction as the start owner sees it.
// Keep the permit while a cancelled construction is still retiring,
// even after its Prepared and ticket are both gone.
struct NativeConstruction(PendingChild, absd_fsd::session::Permit);
fn retire(state: Option<Retirement>) -> Option<crate::start_owner::Retire> {
    use crate::start_owner::Retire;
    state.map(|state| match state {
        Retirement::Retiring => Retire::Retiring,
        Retirement::NothingStarted => Retire::NothingStarted,
        Retirement::Aborted => Retire::Aborted,
        Retirement::Unreconciled => Retire::Unreconciled,
        Retirement::PublishedFailedStart => Retire::PublishedFailedStart,
        Retirement::FencedUnconfirmed => Retire::FencedUnconfirmed,
    })
}
impl crate::start_owner::Construction for NativeConstruction {
    type Started = Child;
    fn poll(&mut self) -> crate::start_owner::Step {
        match self.0.poll() {
            PendingPoll::Pending { moved } => crate::start_owner::Step::Pending(moved),
            PendingPoll::Ready => crate::start_owner::Step::Ready,
            PendingPoll::Failed(error) => crate::start_owner::Step::Failed(error),
        }
    }
    fn complete(self) -> io::Result<Child> { self.0.complete() }
    fn cancel(&mut self) -> Option<crate::start_owner::Retire> {
        self.1.cancel();
        let state = self.0.cancel();
        if matches!(state, Some(Retirement::NothingStarted | Retirement::Aborted)) {
            self.1.process_ended();
        }
        retire(state)
    }
    fn retirement(&self) -> Option<crate::start_owner::Retire> {
        let state=self.0.retirement();
        if matches!(state,Some(Retirement::NothingStarted|Retirement::Aborted)){self.1.process_ended();}
        retire(state)
    }
    // The runtime holds one job per process; it settles and resumes it.
    fn rebound(&mut self) { absd_runtime::process::resumable_rebound(); }
}
type Starts = crate::start_owner::Starts<NativeConstruction, Prepared, AbsdChild, Queued>;
/// A remote start queued behind the one in flight (DESIGN-B1.md): what
/// `prepare_session` needs once it is promoted. Accounted starts only.
/// Bound of one recovery exchange on sshd's own channel. An administrator's
/// `fsd-rebind` waits at most this long for the file server; a REBIND not
/// answered in time is resumed by the next `fsd-rebind`, never resent.
const RECOVERY_TICKS: u64 = 500;

/// The runtime's in-place control-channel replacement (lane fsd-release).
struct NativeRecovery;
impl crate::start_owner::Recovery for NativeRecovery {
    fn rebind(&mut self) -> Result<crate::start_owner::Rebound, crate::start_owner::RecoveryError> {
        use absd_fsd::control::Resolution;
        let (resolution, report) = fsd_client::rebind_private_channel(RECOVERY_TICKS).map_err(crate::start_owner::recovery_error)?;
        let outcome = match resolution {
            Resolution::Clean => "none pending",
            Resolution::Reconciled(..) => "executed (reconciled)",
            Resolution::NotExecuted => "never executed",
            Resolution::Contradiction => return Err(crate::start_owner::recovery_error(crate::start_owner::CONTRADICTION)),
        };
        let custody = fsd_client::take_rebind_custody().into_iter().collect();
        let recycled = fsd_client::recycle_private_channel(RECOVERY_TICKS).ok();
        Ok(crate::start_owner::Rebound { generation: report.new_gen, outcome, custody, recycled, orphans_open: fsd_client::orphans_open() })
    }
    fn close_orphans(&mut self) -> usize { fsd_client::close_orphans(RECOVERY_TICKS) }
    fn recycle(&mut self) -> Result<u64, String> {
        fsd_client::recycle_private_channel(RECOVERY_TICKS).map_err(|code| format!("{code}"))
    }
    fn custody_listed(&mut self, token: u64) -> Result<bool, String> {
        fsd_client::lease_custody(RECOVERY_TICKS).map(|rows| rows.iter().any(|row| row.token == token)).map_err(|code| format!("{code}"))
    }
}

/// The in-process transport calls the same owner as the managed console.
/// The Spawner adapter ends at reservation. Construction takes owned
/// admission state and never consults a transport to recover its origin.
#[path="task.rs"]
mod task;
#[cfg(feature="ssh")]
#[path="offers.rs"]
mod offers;
#[cfg(feature="ssh")]
#[path="offer_image.rs"]
mod offer_image;
struct ServedOwner {
    #[cfg(feature="ssh")]
    offers: offers::Offers,
    tasks: task::Supervisor,
    #[cfg(feature="ssh")]
    enrollment: absd_served_core::enrollment::Manager,
    #[cfg(feature="ssh")]
    enroll_address: Option<[u8;4]>,
    network: crate::network::Network,
    sessions: absd_fsd::session::Owner,
    starts: Rc<RefCell<Starts>>,
    config: Config,
    configuration: crate::config_owner::Owner,
    configuration_busy: bool,
    documents: Rc<RefCell<crate::document::native::Issuer>>,
    appnet: Rc<RefCell<AppnetIssuer>>,
    started: u64,
    /// Sessions this boot tried to bind, started or not: the scratch name
    /// is never retried, so a name that cannot be bound is not retried
    /// forever either.
    attempted: u64,
    pool: Rc<RefCell<Pool>>,
    /// The operator's machine request, once made; no session starts after.
    requested: Option<MachineRequest>,
    /// Qualification only: `qualification-kill-shells` was asked.
    kill_shells: bool,
    /// Qualification only: the server faults right after writing its
    /// requested-end fact, before its orderly exit (a crash in the window
    /// the recovery ledger's clear must not trust).
    fault_at_end: bool,
    /// Init's service-control channel and the next request id (#134).
    service: ServiceRelay,
    physical: Option<PhysicalSeat>,
}

/// sshd's end of init's service-control channel (startup roles 28 and 29).
/// sshd authorizes the session (only an authenticated session's shell has a
/// control channel) and relays; init decides and acts.
struct ServiceRelay {
    channel: Option<(u64, u64)>,
    stamper: crate::service_request::Stamper,
}

impl ServiceRelay {
    fn new() -> Self {
        Self { channel: absd_runtime::service_control_handles(), stamper: crate::service_request::Stamper::new() }
    }
    fn relay(&mut self, session: u64, bytes: &[u8]) -> (u8, String) {
        use crate::service_request::{answer, exchange, Exchange, Request};
        let request = match Request::from_shell(bytes) {
            Ok(request) => request,
            Err(text) => return (2, text),
        };
        let Some((requests, replies)) = self.channel else {
            return (1, format!("svc: init gave this {NOUN} no service-control channel\n"));
        };
        let request = match self.stamper.stamp(request, session) {
            Ok(request) => request,
            Err(text) => return (1, text),
        };
        if request.mutating() {
            say!(
                "{COMPONENT}: session {session}: service request id={} action={} service={} generation={} relayed to init",
                request.id, request.action, request.service, request.generation
            );
        }
        let deadline = absd_runtime::ticks().saturating_add(crate::service_request::ANSWER_TICKS);
        let result = exchange(
            &request,
            |frame| {
                let mut rest = frame;
                while !rest.is_empty() {
                    let left = deadline.saturating_sub(absd_runtime::ticks());
                    if left == 0 {
                        return Err("request write timed out".into());
                    }
                    match absd_runtime::write_within(requests, rest, left) {
                        Ok(0) => return Err("init closed the request pipe".into()),
                        Ok(n) => rest = &rest[n..],
                        Err(ERROR_TIMEOUT) => {}
                        Err(code) => return Err(format!("request pipe: {code}")),
                    }
                }
                Ok(())
            },
            |buffer| {
                let mut filled = 0;
                while filled < buffer.len() {
                    let left = deadline.saturating_sub(absd_runtime::ticks());
                    if left == 0 {
                        // A partial header is a broken stream, an empty one no answer.
                        return if filled == 0 { Ok(false) } else { Err("reply cut short".into()) };
                    }
                    match absd_runtime::read_within(replies, &mut buffer[filled..], left) {
                        Ok(0) => return Err("init closed the reply pipe".into()),
                        Ok(n) => filled += n,
                        Err(ERROR_TIMEOUT) => {}
                        Err(code) => return Err(format!("reply pipe: {code}")),
                    }
                }
                Ok(true)
            },
        );
        if let Exchange::Broken(error) = &result {
            say!("{COMPONENT}: service control channel failed: {error}; no further service requests this boot");
            for handle in [requests, replies] {
                let _ = absd_runtime::close(handle);
            }
            self.channel = None;
        }
        answer(&request, &result)
    }
}

impl Spawner for ServedOwner {
    fn program(&self, command: &conn::Command) -> String {
        self.config.program(command)
    }
    fn configuration_authentication_allowed(&self)->bool{self.configuration.ssh_admission()}
    type Child = AbsdChild;
    fn release_id(&self) -> Option<&str> {
        // require_server(0, true) compares the served image's release
        // record with this identity before the listener is started.
        Some(absd_release::RELEASE_ID)
    }
    /// The operator identity (every authenticated session) may ask for a
    /// halt or a restart; sshd acts by ending its sessions and exiting with
    /// the status that tells init which. The first request wins.
    fn machine_request(&mut self, request: MachineRequest) -> Result<String, String> {
        if let Some(earlier) = self.requested {
            return Err(format!(
                "{}: a {} is already under way\n",
                request.word(),
                earlier.word()
            ));
        }
        self.tasks.stop();
        self.requested = Some(request);
        Ok(format!(
            "ABSD is going down for {}: sessions are told and end, the file server commits and stops, then the machine {}.\n",
            request.word(),
            match request {
                MachineRequest::Halt => "halts",
                MachineRequest::Restart => "restarts",
            }
        ))
    }
    fn clock_request(&mut self,words:&str)->Result<String,String>{crate::time_owner::operator(words)}
    fn service_request(&mut self, session: u64, bytes: &[u8]) -> (u8, String) {
        if self.config.safe_mode && let Ok(r) = crate::service_request::Request::from_shell(bytes)
            && r.service == 1 && r.action == crate::service_request::START {
            return (1, "Network off in safe mode. Restart normally to enable remote access.\n".into());
        }
        #[cfg(feature = "ssh")]
        if session==0 && let Ok(r)=crate::service_request::Request::from_shell(bytes)
            && r.service==1 && r.action==crate::service_request::START
            && (self.requested.is_some() || transport_policy(&self.config,&self.configuration).is_none()){
            if self.configuration.active.0[2].trim_ascii_end()==b"# No remote keys enrolled" {
                return (1,"svc: No remote key enrolled. Run ssh-enroll IP or ssh-enroll file PATH at the console.\n".into())
            }
            return (1,"svc: SSH startup policy unavailable. Repair the active configuration and host identity first.\n".into())
        }
        self.service.relay(session, bytes)
    }
    fn network_status(&self) -> String {
        self.network.describe(&self.configuration, absd_runtime::boot_millis())
    }
    fn configuration_request(&mut self,origin:crate::config_owner::Origin,bytes:&[u8])->Result<String,String>{
        #[cfg(feature="ssh")]
        if let Some(request)=bytes.strip_prefix(b"WEB1"){
            if !self.task_ready(origin) {return Err("Use a current operator session in normal mode.".into())}
            return self.offers.command(request,origin.local,self.configuration.active_id)
        }
        if let Some(request)=bytes.strip_prefix(b"JOB1"){return self.task_request(origin,request)}
        #[cfg(feature="ssh")]
        if self.config.safe_mode && bytes.starts_with(b"KEY1") {
            return Err("Network off in safe mode. Restart normally to enroll a key.".into());
        }
        #[cfg(feature="ssh")]
        if bytes.starts_with(b"KEY1") {
            use absd_served_core::enrollment::Action;
            if self.requested.is_some() {return Err("System busy. Retry shortly.".into())}
            return match self.enrollment.request(&self.configuration,origin,bytes,absd_runtime::boot_millis())? {
                Action::Reply(text)=>Ok(text),
                Action::Install(request)=>self.configuration.request(&mut NativeConfigurationStore,origin,request,absd_runtime::ticks(),self.configuration_busy||!self.documents.borrow().idle()||self.starts.borrow().outstanding()).map(|_|"Key submitted. Checking activation...\n".into()),
                Action::Start=>{
                    let (host,_,_,settings)=transport_policy(&self.config,&self.configuration).ok_or("Key present but SSH prerequisites unavailable. Check the host identity and net-status.")?;
                    let target=self.enroll_address.map(|a|format!("ssh -p {} operator@{}",settings.port,etc::dotted(a))).unwrap_or_else(||"No current IPv4 address. Check net-status.".into());
                    Ok(format!("SSH host key  {}\nOnce listening, connect with {target}\n",host.fingerprint()))
                }
            }
        }
        let request=crate::config_request::Request::decode(bytes)?;
        self.configuration.request(&mut NativeConfigurationStore,origin,request,absd_runtime::ticks(),self.configuration_busy||!self.documents.borrow().idle()||self.starts.borrow().outstanding())
    }
    fn spawn_local(&mut self, command: &conn::Command, terminal: Option<&crate::tty::Terminal>) -> io::Result<AbsdChild> {
        let reserved = Reserved::reserve(&mut self.sessions, Source::Console)?;
        self.spawn_session(command, terminal, reserved)
    }
    fn cancel_local_start(&mut self) { self.starts.borrow_mut().local_cancelled(); }
    fn start(&mut self, command: &conn::Command, terminal: Option<&crate::tty::Terminal>, session: RemoteSession) -> io::Result<conn::Start<AbsdChild>> {
        let reserved = Reserved::reserve(&mut self.sessions, Source::Remote(session))?;
        self.start_remote(command, terminal, reserved)
    }
}

impl ServedOwner {
    fn start_remote(&mut self, command: &conn::Command, terminal: Option<&crate::tty::Terminal>, reserved: Reserved) -> io::Result<conn::Start<AbsdChild>> {
        // Only the accounted construction is resumable; legacy stays synchronous.
        if !resumable_starts() {
            return self.spawn_session(command, terminal, reserved).map(conn::Start::Ready);
        }
        if let Some(hold) = self.starts.borrow().hold() { return Err(hold); }
        // Busy, others already waiting, or a local console start due at the
        // next idle point (#288 R2-2): queue behind them (DESIGN-B1.md).
        let permit = reserved.permit.clone();
        if self.starts.borrow().remote_must_queue(Instant::now()) {
            let request = Queued { command: command.clone(), terminal: terminal.cloned(), reserved };
            return Ok(conn::Start::Pending(Box::new(Guarded(permit, Starts::queue(&self.starts, request)))));
        }
        match self.construct(command, terminal, reserved)? {
            Ok((prepared, construction)) => {
                let ticket = Starts::admit(&self.starts, prepared, construction);
                Ok(conn::Start::Pending(Box::new(Guarded(permit, ticket))))
            }
            Err(settled) => settled.map(conn::Start::Ready),
        }
    }
}
/// #288: where a session child's stated spawn right comes from.
enum Observed {
    /// The kernel's own `may_spawn` for the published child.
    Kernel(bool),
    /// No diagnostics grant (an unserved boot): nothing to read.
    NoGrant,
    /// A grant, but no answer: why.
    Failed(String),
}

/// #288: the kernel's `may_spawn` for the process `pid`, read through the
/// read-only Diagnostics grant init gives the served sshd (startup role 20;
/// kernel observation.rs, record word 14). The slots scanned are the
/// kernel's own process-table size from its capacity record, never a
/// constant here; a just-published child is usually near the lowest.
fn observed_may_spawn(pid: u64) -> Observed {
    const PID: usize = 4;
    const STATE: usize = 7;
    const MAY_SPAWN: usize = 14;
    let handle = absd_runtime::diagnostics_handle();
    if handle == 0 { return Observed::NoGrant; }
    let slots = match absd_runtime::observation::capacity() {
        Ok(capacity) => capacity.processes,
        Err(code) => return Observed::Failed(format!("capacity read {code}")),
    };
    for slot in 0..slots {
        let record = match absd_runtime::observation::read_with_handle(handle, slot as u64) {
            Ok(record) => record,
            Err(code) => return Observed::Failed(format!("slot {slot} read {code}")),
        };
        let word = |index| absd_runtime::observation::word(&record, index);
        if word(STATE) != 0 && word(PID) == pid { return Observed::Kernel(word(MAY_SPAWN) != 0); }
    }
    Observed::Failed(format!("pid {pid} not live in {slots} slots"))
}

/// #288: start one session child with exactly its own spawn right.
///
/// The runtime keeps the child flag in a process-wide cell
/// (`deny_spawn_to_children`), so this is what keeps one session's decision
/// from reaching another's child: sshd has one thread and one loop, the
/// flag is set here and read exactly once at the start of `start` (std's
/// spawn and `spawn_pending` both take it in their first step and pass it
/// in the construction request), and nothing runs in between. Afterwards
/// the flag is put back to "no spawn right", so any later spawn that was
/// not given a decision fails closed. Enforcement is the kernel's:
/// `SPAWN_NO_SPAWN` clears the child's `may_spawn` when it is published.
fn with_spawn_right<T>(spawn: bool, start: impl FnOnce() -> T) -> T {
    absd_runtime::process::deny_spawn_to_children(!spawn);
    let started = start();
    absd_runtime::process::deny_spawn_to_children(true);
    started
}

impl ServedOwner {
    /// #234: advance the pending start and any retirement, without
    /// waiting, once per loop pass. Returns whether anything moved.
    fn drive_pending(&mut self) -> bool {
        let starts = self.starts.clone();
        let moved = Starts::promote_remote(
            &starts,
            Instant::now(),
            self,
            Self::session_profile,
            |backend, command, terminal, argv, launch| {
                let (prepared, process) = backend.prepare_authorized(command, terminal, argv, launch, None)?;
                Ok(backend.begin_construction(prepared, process))
            },
        );
        moved | Starts::drive(&starts, |prepared, started| self.finish_session(prepared, started))
    }
    /// Prepare an immediately admitted remote session and begin its construction.
    fn construct(
        &mut self,
        command: &conn::Command,
        terminal: Option<&crate::tty::Terminal>,
        reserved: Reserved,
    ) -> io::Result<crate::start_owner::BeginResult<NativeConstruction, Prepared, AbsdChild>> {
        let (prepared, process) = self.prepare_session(command, terminal, reserved)?;
        Ok(self.begin_construction(prepared, process))
    }

    fn begin_construction(
        &mut self,
        mut prepared: Prepared,
        mut process: Command,
    ) -> crate::start_owner::BeginResult<NativeConstruction, Prepared, AbsdChild> {
        match with_spawn_right(prepared.spawn, || process.spawn_pending(absd_runtime::process::CONSTRUCTION_TICKS)) {
            Err(error) => {
                let error = if error.kind() == io::ErrorKind::WouldBlock {
                    io::Error::new(io::ErrorKind::WouldBlock, "an earlier session start is still retiring; try again shortly")
                } else { error };
                Err(self.finish_session(prepared, Err(error)))
            }
            Ok(child) => {
                // The runtime spent every armed intent at begin.
                absd_runtime::netchan::cancel_next_child();
                absd_runtime::session::cancel_next_child();
                absd_runtime::foreground::cancel_next_child();
                absd_runtime::terminal::cancel_next_child();
                prepared._preparation.take();
                let permit = prepared.binding.permit.clone();
                Ok((prepared, NativeConstruction(child, permit)))
            }
        }
    }
    fn spawn_session(&mut self, command: &conn::Command, terminal: Option<&crate::tty::Terminal>, reserved: Reserved) -> io::Result<AbsdChild> {
        // The local console and the unaccounted start both come here
        // and refuse while a resumable
        // construction or its retirement is outstanding (the runtime's
        // synchronous hook refuses too). A local console start does not
        // wait for queued remote starts (#288 R2-2): it is refused as busy
        // only while one is in flight, and then runs at the next idle point.
        let refusal = match &reserved.source {
            Source::Console => self.starts.borrow_mut().local_refusal(Instant::now()),
            Source::Remote(_) => self.starts.borrow().refusal(),
        };
        if let Some(refusal) = refusal { return Err(refusal); }
        if matches!(reserved.source, Source::Console) { self.starts.borrow_mut().local_taken(); }
        let local_terminal = matches!(reserved.source, Source::Console) && terminal.is_some();
        let (prepared, mut process) = self.prepare_session(command, terminal, reserved)?;
        if local_terminal && (prepared.control_ticket.is_some() || prepared.control.is_some() || prepared.foreground_ticket.is_some() || prepared.foreground.is_some()) {
            absd_runtime::graphics::grant_next_supervisor();
        }
        let spawned = with_spawn_right(prepared.spawn, || process.spawn());
        absd_runtime::graphics::cancel_next_grant();
        self.finish_session(prepared, spawned)
    }
    fn session_profile(
        &self,
        command: &conn::Command,
        terminal: Option<&crate::tty::Terminal>,
    ) -> io::Result<(Vec<String>, Profile)> {
        let argv = self
            .config
            .session_argv(command, terminal.is_some())
            .map_err(|m| io::Error::new(io::ErrorKind::InvalidInput, m))?;
        let profile = Profile {
            shell: self.config.runs_shell(command),
            document: crate::document::admitted(command, &argv, &self.config, terminal.is_some())?,
            accounted: fsd_client::private_channel_active(),
            nic: self.appnet.borrow().has_nic(),
        };
        Ok((argv, profile))
    }

    /// Everything a session start holds before its child exists, and the
    /// child's command. Used when starting without a queue turn.
    fn prepare_session(
        &mut self,
        command: &conn::Command,
        terminal: Option<&crate::tty::Terminal>,
        reserved: Reserved,
    ) -> io::Result<(Prepared, Command)> {
        let (argv, profile) = self.session_profile(command, terminal)?;
        reserved.prepare(command, profile, |launch| {
            self.prepare_authorized(command, terminal, argv, launch, None)
        })
    }

    fn prepare_authorized(
        &mut self,
        command: &conn::Command,
        terminal: Option<&crate::tty::Terminal>,
        mut argv: Vec<String>,
        Admitted { origin, launch, permit }: Admitted,
        task_mounts: Option<Vec<Mount>>,
    ) -> io::Result<(Prepared, Command)> {
        if self.requested.is_some() {
            return Err(io::Error::other("the system is going down"));
        }
        if let (true, conn::Command::Exec(text)) = (self.config.qualification_controls, command) {
            match text.trim() {
                "qualification-sshd-exit" => {
                    #[cfg(feature = "no-ssh")]
                    say!("SERVED QUALIFICATION WORKER EXITS with sessions running");
                    #[cfg(feature = "ssh")]
                    say!("SSH QUALIFICATION SSHD EXITS with sessions running");
                    crate::oplog::flush();
                    std::process::exit(0);
                }
                "qualification-sshd-fault" => {
                    say!("SERVED SERVICE FAULT component={COMPONENT} reason=qualification");
                    std::process::exit(7);
                }
                "qualification-fsd-exit" => {
                    // With the paired FSD qualification flag, the file
                    // server exits while this NOTICE waits for its reply.
                    // The command never reports success to the client.
                    crate::oplog::notice("FSD QUALIFICATION EXIT");
                    return Err(io::Error::other(
                        "qualification: file server exited before NOTICE reply",
                    ));
                }
                "qualification-sshd-hang" => {
                    // A user-mode spin: sshd stays live and runnable but
                    // never beats its liveness cell again, so init's
                    // liveness judgment, not an exit, has to end it (kernel
                    // docs/service-lifecycle-20261008/LIVENESS.md).
                    say!("SERVED SERVICE HANG component={COMPONENT} kind=spin reason=qualification");
                    loop {
                        std::hint::spin_loop();
                    }
                }
                "qualification-sshd-block" => {
                    // Blocked in the kernel's sleep: never runnable for
                    // long, never spinning, never beating.
                    say!("SERVED SERVICE HANG component={COMPONENT} kind=block reason=qualification");
                    loop {
                        absd_runtime::sleep_ticks(u64::MAX);
                    }
                }
                "qualification-fsd-hang" => {
                    // With the paired FSD qualification flag, the file
                    // server spins while this NOTICE waits for its reply,
                    // and sshd blocks in that untimed exchange too. That is
                    // intended: init has to name the file server, the
                    // dependency that stopped beating first, not sshd.
                    crate::oplog::notice("FSD QUALIFICATION HANG");
                    return Err(io::Error::other(
                        "qualification: file server hangs before NOTICE reply",
                    ));
                }
                "qualification-sshd-fault-at-end" => {
                    self.fault_at_end = true;
                    return Err(io::Error::other(
                        "qualification: the server faults after recording its requested end",
                    ));
                }
                "qualification-kill-shells" => {
                    self.kill_shells = true;
                    return Err(io::Error::other(
                        "qualification: every session shell is killed without END",
                    ));
                }
                _ => {}
            }
        }
        // Audit correlation only: exact authenticated Exec bytes, before the
        // local process Command shadows the incoming request. No authority is
        // derived from this digest and the command text is never logged here.
        let request_sha256 = match command {
            conn::Command::Exec(text) => {
                use sha2::Digest;
                sha2::Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>()
            }
            _ => "none".into(),
        };
        let task=task_mounts.is_some();
        let accounted = launch.accounted;
        let construction=if accounted{Some(absd_runtime::process::ConstructionScope::begin().map_err(|code|io::Error::other(format!("construction scope {code}")))?)}else{None};
        let _preparation=if accounted{Some(AccountedPreparation)}else{None};
        let document = if launch.document {
            Some(self.documents.borrow().prepare(self.configuration.new_network_admission())?)
        } else {
            None
        };
        if let Some((_, until)) = document {
            argv.extend(["--grant-expiry".into(), until.to_string()]);
        }
        absd_runtime::process::merge_output_for_children(terminal.is_some());
        // The session's authority: a slot bound to its mounts. A shell,
        // which starts commands, also gets spares for its children.
        self.attempted += 1;
        let id = self.attempted;
        let binding=if accounted{
            absd_runtime::process::root_account_next_child(match origin{Origin::Local=>absd_runtime::process::RootOrigin::Local,Origin::Remote=>absd_runtime::process::RootOrigin::Remote});
            fsd_client::set_next_child(ChildFs::SessionRoot { mounts: task_mounts.unwrap_or_else(|| session_mounts(id)), permit: permit.clone() });
            // Kernel accounts and issuer-owned leases perform admission and
            // retirement. This existing owner holds no spare or release RPC.
            Binding{pool:self.pool.clone(),slots:Vec::new(),origin,permit,task}
        }else{
            let binding=bind(&self.pool,&session_mounts(id),if launch.role == Role::ShellControl {2}else{0},origin,permit)?;
            fsd_client::set_next_child(ChildFs::Slot{own:binding.slots[0],spares:binding.slots[1..].to_vec()});binding
        };
        // A shell also gets a session control channel (^C, the session's
        // end, and its requests to sshd), made now because a handle reaches
        // a process only when it is spawned: every child that keeps the
        // spawn right, so that sshd can tell it to end what it started.
        // Nothing else of sshd's gets one.
        let control_role = launch.role == Role::ShellControl;
        let control_ticket=if accounted && control_role{Some(absd_runtime::session::arm_next_child().map_err(|code|io::Error::other(format!("session control intent {code}")))?)}else{None};
        let control = if control_role && !accounted {
            Some(Control::new(
                absd_runtime::session::give_next_child()
                    .map_err(|code| io::Error::other(format!("session control channel: {code}")))?,
            ))
        } else {
            None
        };
        // #225: a shell's network request channels, made now for the same
        // reason (only in a boot whose issuer has a stack; none otherwise,
        // and the shell then refuses `net`).
        // Owned at once: every error return below closes them (Drop).
        let network_needed=launch.network;
        let network_ticket=if accounted && network_needed{Some(absd_runtime::netchan::arm_fresh_next_child(absd_runtime::netchan::MAX).map_err(|code|io::Error::other(format!("network channel intent {code}")))?)}else{None};
        let net_channels: Option<Vec<crate::appnet_session::KernelChannel>> = (!accounted && network_needed)
            .then(|| absd_runtime::netchan::give_fresh_to_next_child(absd_runtime::netchan::MAX).ok())
            .flatten()
            .map(|pairs| pairs.iter().map(|&(requests, replies)| crate::appnet_session::KernelChannel { requests, replies }).collect());
        let provenance = crate::keyboard_wire::Provenance {
            stdin: if terminal.is_some() { crate::keyboard_wire::InputKind::Terminal } else { crate::keyboard_wire::InputKind::Stream },
            stdout_terminal: terminal.is_some(), stderr_terminal: terminal.is_some(),
        };
        let foreground_needed=launch.role == Role::Foreground;
        let foreground_ticket=if accounted && foreground_needed{Some(absd_runtime::foreground::arm_next_child().map_err(|code|io::Error::other(format!("foreground intent {code}")))?)}else{None};
        let foreground = if !accounted && foreground_needed {
            Some(DirectControl::new(absd_runtime::foreground::give_next_child().map_err(|e|io::Error::other(format!("foreground pair {e}")))?, provenance))
        } else { None };
        let publisher_ticket=if accounted{terminal.map(|terminal|absd_runtime::terminal::Publisher::arm_next_child(absd_runtime::terminal::Size{columns:terminal.size.columns,rows:terminal.size.rows,source:terminal.size.source})).transpose().map_err(|code|io::Error::other(format!("terminal intent {code}")))?}else{None};
        let publisher = terminal.filter(|_|!accounted).map(|terminal| {
            let size = absd_runtime::terminal::Size { columns: terminal.size.columns, rows: terminal.size.rows, source: terminal.size.source };
            let publisher = absd_runtime::terminal::Publisher::new(size)?;
            publisher.give_next_child()?;
            Ok::<_, i64>(publisher)
        }).transpose().map_err(|code| {
            // Control was armed first; no later unrelated spawn may consume it
            // if allocating the terminal observation failed before spawn.
            absd_runtime::session::cancel_next_child();
            absd_runtime::foreground::cancel_next_child();
            absd_runtime::terminal::cancel_next_child();
            absd_runtime::netchan::cancel_next_child();
            io::Error::other(format!("terminal metadata: {code}"))
        })?;
        let initial_cwd = self.config.initial_cwd(command);
        let mut command = Command::new(&argv[0]);
        // BIND above created the scratch directory and established the session's
        // mount ceiling. This environment value carries no additional authority.
        command.env("TMPDIR", format!("/tmp/session-{id}"));
        command.env("HOME", initial_cwd);
        if let Some(terminal) = terminal {
            if let Some(term) = &terminal.term { command.env("TERM", term); } else { command.env_remove("TERM"); }
            if terminal.size.columns > 0 { command.env("COLUMNS", terminal.size.columns.to_string()); }
            if terminal.size.rows > 0 { command.env("LINES", terminal.size.rows.to_string()); }
        }
        command
            .args(&argv[1..])
            .current_dir(initial_cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok((Prepared { construction, _preparation, document, accounted, spawn: launch.spawn, binding, control_ticket, control, network_ticket, net_channels,
            foreground_ticket, foreground, publisher_ticket, publisher, provenance, argv, request_sha256, origin }, command))
    }
    /// The child's start, settled: the tail of every session start.
    fn finish_session(&mut self, prepared: Prepared, spawned: io::Result<std::process::Child>) -> io::Result<AbsdChild> {
        let Prepared { construction, _preparation, document, accounted, spawn, binding, control_ticket, mut control, network_ticket, mut net_channels,
            foreground_ticket, mut foreground, publisher_ticket, mut publisher, provenance, argv, request_sha256, origin } = prepared;
        drop(_preparation);
        // Spent by the spawn; if it never got that far, never by a later one.
        absd_runtime::netchan::cancel_next_child();
        absd_runtime::session::cancel_next_child();
        absd_runtime::foreground::cancel_next_child();
        absd_runtime::terminal::cancel_next_child();
        let failed=construction.and_then(|scope|scope.finish());
        let mut child=match spawned{
            Ok(child)=>child,
            Err(error)=>{
                if let Some(failed)=failed{
                    // Same existing ender and original runtime-held handle;
                    // no synchronous kill/wait and no observer duplicate.
                    ENDING.with(|list|list.borrow_mut().push(Ending{child:EndingChild::Failed(failed),control:None,accounted:true,intent:false,last_error:None,document:None,stdout:None,stderr:None,pid:0,since:Instant::now(),sent:false,read:None,_binding:Some(binding)}));
                }
                return Err(error);
            }
        };
        self.started += 1;
        let completed=(||->io::Result<()>{
            binding.permit.commit().map_err(|_|crate::session_owner::closed())?;
        if let Some(ticket)=control_ticket{let(pairs,_)=ticket.finish().map_err(|code|io::Error::other(format!("session materialization {code}")))?.into_pairs();control=Some(Control::new(pairs[0]));}
        if let Some(ticket)=network_ticket{let(pairs,count)=ticket.finish().map_err(|code|io::Error::other(format!("network materialization {code}")))?.into_pairs();net_channels=Some(pairs[..count].iter().map(|&(requests,replies)|crate::appnet_session::KernelChannel{requests,replies}).collect());}
        if let Some(ticket)=foreground_ticket{let(pairs,_)=ticket.finish().map_err(|code|io::Error::other(format!("foreground materialization {code}")))?.into_pairs();foreground=Some(DirectControl::new(pairs[0],provenance));}
        if let Some(ticket)=publisher_ticket{publisher=Some(ticket.finish().map_err(|code|io::Error::other(format!("terminal materialization {code}")))?);}
            Ok(())
        })();
        if let Err(error)=completed{
            ENDING.with(|list|list.borrow_mut().push(Ending{stdout:child.stdout.take(),stderr:child.stderr.take(),pid:child.id(),child:EndingChild::Process(child),control,accounted:true,intent:false,last_error:None,document:None,since:Instant::now(),sent:false,read:None,_binding:Some(binding)}));
            return Err(error);
        }
        // #288: the spawn right the line states is the kernel's own
        // `may_spawn` for the published child, not sshd's decision, wherever
        // sshd can read it (every served boot). Elsewhere it is the decision
        // applied. A kernel value that differs from the decision is said.
        // `spawn_source` says which: `kernel`, or `decided` where nothing
        // could be read. A failed read on a boot with a grant is said.
        let (spawn_right, spawn_source) = match observed_may_spawn(child.id() as u64) {
            Observed::Kernel(kernel) => {
                if kernel != spawn {
                    say!("{COMPONENT}: session child pid={} has kernel spawn right {kernel} but {NOUN} decided {spawn}", child.id());
                }
                (kernel, "kernel")
            }
            Observed::NoGrant => (spawn, "decided"),
            Observed::Failed(why) => {
                say!("{COMPONENT}: session child pid={}: kernel spawn right not read ({why}); stating {NOUN}'s decision {spawn}", child.id());
                (spawn, "decided")
            }
        };
        if accounted{
            info!("SSH SESSION CHILD pid={} spawn_right={spawn_right} argv0={} fs_mode=accounted spares=[] spawn_source={spawn_source} control={}",child.id(),argv[0],control.is_some());
        }else{info!(
            "SSH SESSION CHILD pid={} spawn_right={spawn_right} argv0={} fs_slot={} spares={:?} spawn_source={spawn_source} control={}",
            child.id(),
            argv[0],
            binding.slots[0],
            &binding.slots[1..],
            control.is_some()
        );}
        let stderr = child.stderr.take();
        let pid = child.id();
        let (child, stdin, stdout, binding, document) = if let Some((peer, until)) = document {
            let ticket = self.documents.borrow_mut().attach(child, peer, until, binding);
            (None, None, None, None, Some(ticket))
        } else {
            let stdin = child.stdin.take();
            let stdout = child.stdout.take();
            (Some(child), stdin, stdout, Some(binding), None)
        };
        Ok(AbsdChild {
            pid,
            program: argv[0].clone(),
            child,
            document,
            stdin,
            stdout,
            stderr,
            ended: false,
            next_wait: None,
            output_moved: false,
            control,
            control_lost: false,
            terminal: publisher,
            foreground,
            provenance,
            binding,
            appnet: net_channels.map(|channels| {
                let context = match origin { Origin::Remote => absd_net::appnet::Context::Remote, Origin::Local => absd_net::appnet::Context::Local };
                let lease = crate::appnet_session::Lease::open(&self.appnet, context, channels);
                info!("APPNET LEASE v=1 lease={} pid={pid} request_sha256={request_sha256}", lease.id());
                lease
            }),
            held_configuration: None,
        })
    }
}

#[cfg(feature = "ssh")]
struct Slot<Stream> {
    conn: Connection<AbsdChild>,
    tcp: Stream,
    source: absd_net::Ipv4Address,
    net_eof: bool,
    /// Small replies leave at once (set when the connection authenticates).
    nagle_off: bool,
}

// Only accepted unauthenticated connections consume this per-IP allowance.
// Pre-accept SYN/listen backlog sockets are bounded separately by `listen`.
// The global max-connections bound still includes authenticated sessions.
#[cfg(feature = "ssh")]
use crate::admission::PREAUTH_PER_SOURCE;

/// A4: the NIC disabled itself after readiness. Nothing re-initializes it
/// short of the boot-time probe, so sshd ends with a named fault and init's
/// unchanged budget decides (a reset, at most three in a row, then the named
/// stop). A refused `nic_info` read is `unknown` and never comes here.
/// The link outcome (kernel `-100`, a transmit bound expiring without
/// carrier) never comes here: it is reported as `SSH NET TX` and charges
/// nothing. A4 stays qualified on QEMU's e1000 only (the carrier rule is
/// shown there through the kernel's `nic-tx-hold` fixture); no physical NIC
/// is qualified until the record's §10 (c) observation.
fn nic_disabled_fault() -> ! {
    crate::oplog::flush();
    say!("SERVED SERVICE FAULT component={COMPONENT} reason=nic_disabled");
    std::process::exit(7);
}

fn report_quiescent_capacity(
    boot: &str,
    accepted_reclaimed: u64,
    slots: usize,
    pool: usize,
    stack: &(impl Host + Service),
    link: Carrier,
) {
    let census = absd_runtime::resource_census().unwrap_or_else(|code| {
        say!("SERVED CAPACITY REFUSED reason=census code={code}");
        std::process::exit(1);
    });
    let heap_free_pages = absd_runtime::heap_free_pooled_pages();
    let fs_settlement=if fsd_client::private_channel_active(){"unobserved"}else{"legacy-pool"};
    // The allocator guard has been released before formatting/logging.
    // Ordinary stdout is captured by init without another FSD log request.
    println!(
        "SERVED CAPACITY boot={boot} accepted_reclaimed={accepted_reclaimed} slots={slots} pool={pool} net_sockets={} net_closing={} processes={} handles={} pipes={} cells={} frames={} heap_pages_peak={} link={} heap_free_pages={heap_free_pages} fs_settlement={fs_settlement}",
        stack.socket_count(),
        stack.closing_count(),
        census.processes,
        census.handles,
        census.pipes,
        census.cells,
        census.frames,
        absd_runtime::heap_mapped_pages(),
        link.word(),
    );
}

#[cfg(feature = "ssh")]
pub fn run(config: Config) -> ! {
    run_with_transport(config, ssh_transport::open)
}

#[cfg(not(feature = "ssh"))]
pub fn run(config: Config) -> ! {
    run_with_transport(config, transport::open)
}

#[cfg(feature = "ssh")]
fn publish_ready(boot: &str, verifier: &Option<LocalLogin>, keys: Option<usize>, network: absd_served_core::readiness::Network) {
    use absd_served_core::readiness::{Listener, served_ready_line};
    let enrolled = matches!(verifier, Some(LocalLogin::Saved(_)));
    let listener = if keys.is_some() { Listener::Ssh } else { Listener::None };
    if keys.is_none() {
        info!("LOCAL READY boot={boot} enrolled={}",u8::from(enrolled));
    }
    info!("{}", served_ready_line(boot, listener, network, enrolled, keys.unwrap_or(0)));
}

#[cfg(feature = "ssh")]
type PolicyInputs=(keys::HostKey,Vec<[u8;32]>,Vec<[u8;32]>,etc::Sshd);
#[cfg(feature = "ssh")]
fn transport_policy(config:&Config,owner:&crate::config_owner::Owner)->Option<PolicyInputs>{
    if !owner.ssh_admission(){return None}
    let settings=etc::parse_sshd(&owner.active.0[1]).ok()?;
    let principals=keys::parse_authorized(core::str::from_utf8(&owner.active.0[2]).ok()?).ok()?;
    if principals.is_empty(){return None}
    let admin=match keys::load_authorized(&config.admin_keys){
        Ok(v)=>v,
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Vec::new(),
        Err(_)=>{say!("SSH MANAGEMENT KEYS REFUSED");Vec::new()}
    };
    entropy().ok()?;
    Some((keys::load(&config.host_key).ok()?,principals,admin,settings))
}

#[cfg(feature = "ssh")]
fn run_with_transport<S>(
    config: Config,
    open: impl FnOnce(
        etc::Addressing,
        bool,
        absd_net::router::Probe,
    ) -> Result<(S, Option<absd_net::PrivateFilter>), String>,
) -> !
where
    S: ssh_transport::AddressOwner + Host + Service + absd_net::stream::Service + absd_net::datagram::Service,
{
    // Storage is the file server's: sshd has its control channel (which
    // no child of sshd ever gets) and the client slots, no block handle.
    fsd_client::set_default_child(ChildFs::None);
    if absd_runtime::has_block_device() || !fsd_client::active() {
        fatal("sshd needs file server channels and no block handle (an `fsd` boot)");
    }
    if config.regenerate_host_key {
        fatal("the file server regenerates the host key (absd-fsd --regenerate-host-key)");
    }
    // The runtime already refused this process unless the control
    // channel's server speaks this build's protocol; sshd also requires
    // it to serve this build's release (docs/RELEASE.md section 2), before
    // anything is read through it and long before it listens. A refusal
    // exits 104 pre-ready with `FSD PROTOCOL REFUSED ...`.
    let server = fsd_client::require_server(0, true);
    info!(
        "SSH RELEASE OK release={} fsd_protocol={}",
        String::from_utf8_lossy(&server.release),
        server.fsd_protocol
    );
    let mounts = fsd_client::mounts().unwrap_or_else(|e| fatal(&format!("control mounts: {e}")));
    let slots = fsd_client::channels().len() - 1;
    let shown: Vec<String> = mounts
        .iter()
        .map(|m| {
            format!(
                "{}:{}",
                String::from_utf8_lossy(&m.path),
                if m.writable { "rw" } else { "ro" }
            )
        })
        .collect();
    info!(
        "SSH STORAGE VIA FILE SERVER OK block=none control={} slots={slots}",
        shown.join(",")
    );
    CONSOLE.store(true, std::sync::atomic::Ordering::Relaxed);
    crate::oplog::open();
    if config.safe_mode {
        if absd_runtime::local_terminal_handle() == 0 || absd_runtime::nic::handle() != 0 {
            fatal("Safe mode needs a local console and no network handle");
        }
        run_local_only(config, slots, true)
    }
    if let Err(e) = entropy() { remote_unavailable(&config, slots, &format!("entropy: {e}")); }
    let mut appnet_seed = [0; 2];
    if let Err(e) = getrandom::fill(&mut appnet_seed) {
        remote_unavailable(&config, slots, &format!("entropy: {e}"));
    }
    let mut appnet_cursor = u16::from_be_bytes(appnet_seed);
    info!("SSH ENTROPY OK source=rdrand");
    println!("sshd: service diagnostics: logs -u sshd (stdout/stderr captured by init)");
    // Only SSH settings have defaults. The operator selects networking.
    let mut config = config;
    let sshd_file = configuration(etc::SSHD_PATH, etc::parse_sshd, &config, slots);
    let settings = sshd_file.unwrap_or(etc::Sshd::DEFAULT);
    config.listen = format!("0.0.0.0:{}", settings.port);
    config.max_connections = settings.max_connections;
    config.limits.auth_timeout = settings.login_grace;
    config.limits.idle_timeout = settings.idle_timeout;
    config.limits.max_auth_failures = settings.max_auth_tries;
    let network_file = configuration(etc::NETWORK_PATH, etc::startup_addressing, &config, slots);
    let Some(network) = network_file.unwrap_or(Some(etc::Addressing::Dhcp)) else {
        if absd_runtime::local_terminal_handle() != 0 {
            eprintln!("Network off. Local console remains available.");
            run_local_only(config, slots, true)
        }
        fatal("Network off. No local console available.")
    };
    let private_filter = private_filter_enabled(&config, slots);
    if private_filter
        && (network != etc::Addressing::Static(etc::Network::QEMU_PRIVATE)
            || settings.port != absd_net::frame_policy::SSH_PORT)
    {
        remote_unavailable(&config, slots, "qemu-private-v1 requires 10.0.2.15/24 via 10.0.2.2 and SSH port 22");
    }
    let time_config=configuration(etc::TIME_PATH, etc::parse_time, &config, slots).unwrap_or(etc::Time::DEFAULT);
    let mut time_service=crate::time_owner::Service::new(time_config);
    let from = |read: bool, path: &str| {
        if read {
            path.to_string()
        } else {
            format!("built-in defaults, no {path}")
        }
    };
    let startup_notice = |text: &str| {
        if let Err(code) = crate::oplog::startup_notice(text) {
            remote_unavailable(&config, slots, &format!("startup FSD console notice failed ({code})"));
        }
    };
    match network {
        etc::Addressing::Static(net) => startup_notice(&format!(
            "sshd: network {}/{} gateway {} ({})",
            etc::dotted(net.address),
            net.prefix_len,
            net.gateway.map_or("none".to_string(), etc::dotted),
            etc::NETWORK_PATH
        )),
        etc::Addressing::Dhcp => startup_notice("sshd: automatic IPv4 (DHCP), waiting for lease"),
    }
    startup_notice(&format!(
        "sshd: port {}, at most {} connections, login grace {} s, idle timeout {} s, {} authentication tries ({})",
        settings.port,
        settings.max_connections,
        settings.login_grace.as_secs(),
        settings.idle_timeout.as_secs(),
        settings.max_auth_tries,
        from(sshd_file.is_some(), etc::SSHD_PATH)
    ));
    let identity = absd_runtime::ssh_pipes(false).and_then(|_|keys::load(&config.host_key).map_err(|e|say!("SSH OFFLINE host identity unavailable: {e}")).ok());
    let announce_host = |host: &keys::HostKey| {
        say!(
            "SSH HOST KEY {} {} {}",
            if host.generated {
                "GENERATED"
            } else {
                "LOADED"
            },
            host.openssh_public(),
            host.fingerprint()
        );
        // In plain text on the console and in /var/log/sshd, in the form
        // `ssh-keygen -l` prints, so the operator can compare it with what
        // the client shows at the first connection.
        crate::oplog::startup_notice(&format!(
            "sshd: host key 256 {} (ED25519)",
            host.fingerprint()
        ))?;
        crate::oplog::startup_notice(&format!("sshd: host key {}", host.openssh_public()))
    };
    let mut announced_key = identity.as_ref().map(|host| {
        if let Err(code) = announce_host(host) {
            remote_unavailable(&config, slots, &format!("startup FSD console notice failed ({code})"));
        }
        host.openssh_public()
    });
    let keys = identity.as_ref().and_then(|_|keys::load_authorized(&config.authorized_keys).map_err(|e|say!("SSH OFFLINE principal policy unavailable: {e}")).ok());
    drop(identity);
    let mut authorized = keys.unwrap_or_default();
    // #234: the management credential class. Absent: no management login;
    // unreadable or malformed: refused, never widened to ordinary keys.
    let mut admin_keys: Rc<[[u8; 32]]> = match keys::load_authorized(&config.admin_keys) {
        Ok(keys) => Rc::from(keys),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Rc::from(Vec::new()),
        Err(error) => { say!("SSH MANAGEMENT KEYS REFUSED path={} error={error}", config.admin_keys.display()); Rc::from(Vec::new()) }
    };
    info!("SSH MANAGEMENT KEYS count={} slots={}", admin_keys.len(), crate::capacity::MANAGEMENT_SLOTS);
    let class_capacity = Rc::new(RefCell::new(crate::capacity::Ledger::new(config.max_connections)));

    let router_probe = absd_net::router::Probe::default();
    let (mut stack, filter) = open(network, private_filter, router_probe.clone())
        .unwrap_or_else(|error| remote_unavailable(&config, slots, &error));
    if filter.is_some() {
        info!("SSH FILTER profile={} default=deny", absd_net::frame_policy::PROFILE);
    } else {
        info!("SSH FILTER profile=off default=pass");
    }
    ssh_transport::announce();
    // Which driver the kernel reported for the NIC and the receive burst
    // the engine took for it (kernel docs/NETWORK.md, backend tag).
    let (backend, frames) = stack.receive_burst();
    info!("SSH NET BURST backend={} frames={frames}", backend.word());
    let mut port = settings.port;
    let mut lease = stack.drive_address();
    let mut listener:Option<S::Listener>=None;
    // A3: the first reading, before the readiness fact. A device that
    // disabled itself since `NicLink::open` gets the refusal `open` gives
    // (pre-ready, no reset); a link without carrier is not refused.
    let mut watch = NetWatch::new();
    let first_read_start = absd_runtime::ticks();
    watch.observe(&stack);
    let first_ipv4 = stack.effective_ipv4();
    let first_read_end = absd_runtime::ticks();
    if watch.disabled() {
        remote_unavailable(&config, slots, &format!("nic: {:?}", NetError::Nic(-5)));
    }
    let boot = absd_runtime::boot_id()
        .unwrap_or_else(|code| fatal(&format!("boot identity: {code}")))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    // The recovery ledger the file server charged for this generation
    // (absd_fsd::recovery), repeated for init, and this generation's
    // readiness fact, committed before readiness is advertised. Either
    // failing is a pre-ready refusal: nothing resets a generation whose
    // count is not established.
    let boot_id: absd_fsd::recovery::Boot = boot
        .as_bytes()
        .try_into()
        .unwrap_or_else(|_| fatal("boot identity is not 32 hex digits"));
    let ledger = recovery_ledger(&boot_id).unwrap_or_else(|e| fatal(&format!("recovery ledger: {e}")));
    let streak = ledger.streak;
    write_fact(absd_fsd::recovery::SERVED_READY, &boot_id, None)
        .unwrap_or_else(|e| fatal(&format!("recovery ready fact: {e}")));
    let mut bridge=crate::split::Bridge::open();
    let mut transport:Option<crate::split::Link>=None;
    let mut starting=bridge.is_some();
    let mut retirement=None;
    // #384 native plan: a qualification build may force an unreconcilable
    // CONTROL fence on settlement reads. Checked at start: a malformed
    // spec stops here, not at the first transport loss.
    #[cfg(feature="fault-qualification")]
    let forced_spec=crate::split::forced_fence::configured();
    #[cfg(feature="fault-qualification")]
    let mut forced:Option<crate::split::forced_fence::Forced>=None;
    let mut settled:Option<absd_fsd::settlement::Ledger>=None;
    let mut diagnostics = crate::net_diagnostics::Diagnostics::new(boot_id, ledger.seq, network_file.is_some(), port);
    diagnostics.fresh(&watch, crate::net_diagnostics::Sample {
        lease,
        start: first_read_start,
        end: first_read_end,
        device_changed: true,
        ipv4: first_ipv4,
        ipv4_source: stack.ipv4_source(),
        listener: absd_fsd::net_status::Listener::Absent,
        draining: false,
    });
    // The readiness path is one ordered stream: init captures stdout and stderr
    // through separate pipes and relays each as it reads it, so only records
    // on the same stream keep their order. SSH LISTENING is stdout (init's
    // served-readiness observation), so its predecessors are stdout too.
    info!("SSH RECOVERY streak={streak}");
    info!("SSH NET {}", watch.fields(&stack));
    if !starting {info!("SSH OFFLINE no transport");}
    // #234: which start path this boot uses. Only the accounted profile
    // (kernel ABSD_FSD_ACCOUNTED=1) constructs session children resumably.
    info!("SSH SESSION STARTS mode={}", if resumable_starts() { "resumable" } else { "synchronous" });
    crate::oplog::flush();

    let pool = Rc::new(RefCell::new(Pool::new(slots, absd_runtime::local_terminal_handle() != 0, config.max_connections)));
    let documents = Rc::new(RefCell::new(crate::document::native::Issuer::default()));
    let appnet = Rc::new(RefCell::new(AppnetIssuer::new(true, crate::appnet_session::getrandom_entropy)));
    appnet.borrow_mut().set_trust_source(crate::appnet_session::machine_trust);
    let mut spawner = ServedOwner {
        #[cfg(feature="ssh")]
        enrollment: Default::default(),
        #[cfg(feature="ssh")]
        enroll_address: None,
        network: crate::network::Network::with_probe(router_probe),
        sessions: absd_fsd::session::Owner::new(starting.then(||crate::transport_wire::generation(boot_id))),
        starts: Rc::default(),
        documents: documents.clone(),
        appnet: appnet.clone(),
        config: config.clone(),
        configuration: configuration_owner(&config,false).with_private_filter(private_filter),
        configuration_busy: false,
        started: 0,
        attempted: 0,
        pool,
        requested: None,
        kill_shells: false,
        fault_at_end: false,
        #[cfg(feature="ssh")]
        offers: offers::Offers::default(),
        tasks: task::Supervisor::new(),
        service: ServiceRelay::new(), physical: PhysicalSeat::from_startup(),
    };
    let mut services:[offers::Endpoint<S>;2]=std::array::from_fn(|_|offers::Endpoint::new());
    let mut verifier = local_verifier();
    let mut derivation = None;
    let mut local = crate::local_console::Manager::new(verifier.is_some());
    local.login_mode(matches!(verifier,Some(LocalLogin::Pending)), matches!(verifier,Some(LocalLogin::Saved(crate::local_auth::Verifier::Passphrase(..)))));
    if absd_runtime::local_terminal_handle() != 0 {
        local.set_cell_size(absd_runtime::terminal::console_size());
    }
    use absd_served_core::readiness::Network as ReadyNetwork;
    let readiness = |up:bool, installed:bool| {
        if !up { ReadyNetwork::NoLink } else if !installed { ReadyNetwork::DhcpPending } else { ReadyNetwork::Ready }
    };
    let network_readiness = readiness(watch.carrier() == Carrier::Up, first_ipv4.is_some());
    let mut slots: Vec<Slot<S::Connection>> = Vec::new();
    let mut next_id = 1u64;
    let mut accepted_reclaimed = 0u64;
    let mut reported_reclaimed = None;
    let mut buf = vec![0u8; 4096];
    // (request, when, whether the grace has run out)
    let mut shutdown: Option<(MachineRequest, Instant, bool)> = None;
    let mut ended_by_shutdown = 0usize;
    let mut button = crate::power_button::Button::default();
    let mut button_cursor = absd_runtime::kernel_log::Cursor::new();
    if (!starting || matches!(lease, Some((_, 0)))) && absd_runtime::local_terminal_handle()!=0 {
        publish_ready(&boot, &verifier, None, network_readiness);
    }
    let mut configuration_listening=false;
    let mut configuration_draining=false;
    let mut configuration_reply_deadline = None;
    let mut filter_report_after = 0;
    let mut reported_filter_counts = absd_net::frame_policy::Counters::default();
    let mut readiness_cursor = 0;
    let mut non_nic_ready = false;
    loop {
        let unread_non_nic = crate::owner_readiness::take_unread(&mut non_nic_ready);
        // One liveness beat per pass of the server loop (kernel
        // docs/service-lifecycle-20261008/LIVENESS.md).
        absd_runtime::liveness_beat();
        let mut wire_moved=false;
        use crate::ssh_bridge::*;
        if let Some(bus)=bridge.as_mut(){
            let event=bus.poll();
            let mut failed=event.is_err() && transport.is_some();
            let mut incoming=Vec::new();
            if let Ok(Some((kind,data)))=event {
                wire_moved=true;
                match kind {
                    NOTICE=>{
                        if absd_runtime::local_terminal_handle()!=0 && let Ok(text)=core::str::from_utf8(&data){
                            local.notice(text);
                        }
                    }
                    CHECK=>{
                        if shutdown.is_some() || spawner.requested.is_some(){bus.report(END,&[]);}
                        else if !configuration_draining && settled.is_some() && transport_policy(&config,&spawner.configuration).is_some(){
                            bus.report(ADMIT,&data);
                        }else{bus.report(DISABLE,&[]);}
                    }
                    OFFER=>{
                        let g=bus.tag.generation;
                        use crate::split::Admission;
                        match crate::split::admit(&mut spawner.sessions,&mut settled,g,
                            |frame,ticks|fsd_client::request_on_within(0,frame.finish(),ticks)) {
                            Admission::Unadmitted=>{
                                bus.report(UNADMITTED,&[]);
                                say!("SSH OFFLINE successor admission not confirmed");
                            }
                            Admission::MissingCut=>failed=true,
                            Admission::Selected=>{
                                starting=true;
                                let policy=if !configuration_draining && shutdown.is_none() && spawner.requested.is_none(){
                                    transport_policy(&config,&spawner.configuration)
                                }else{None};
                                if let Some((identity,principals,admin,settings))=policy {
                                    authorized=principals;
                                    admin_keys=admin.into();
                                    port=settings.port;
                                    transport=crate::split::Link::open(boot_id,g,&identity.key).ok();
                                    // A later offer can recover from a failed startup read.
                                    // Announce the key actually handed to this transport.
                                    if transport.is_some() {
                                        let public = identity.openssh_public();
                                        if announced_key.as_ref() != Some(&public) {
                                            match announce_host(&identity) {
                                                Ok(()) => announced_key = Some(public),
                                                Err(code) => {
                                                    say!("SSH OFFLINE host key notice failed ({code})");
                                                    transport = None;
                                                }
                                            }
                                        }
                                    }
                                }else{
                                    bus.report(DISABLE,&[]);
                                    say!("SSH OFFLINE startup policy refused");
                                }
                                failed=transport.is_none();
                            }
                        }
                    }
                    CLOSE=>failed=transport.is_some(),
                    DATA=>incoming=data,
                    PUBLISH if starting && !matches!(stack.drive_address(), Some((_, 0))) && listener.is_some() && transport.as_ref().is_some_and(|l|l.ready())
                        && shutdown.is_none() && spawner.requested.is_none() && spawner.configuration.ssh_admission()=>{
                        starting=false;
                        configuration_listening=true;
                        bus.report(ACTIVE,&[]);
                        ssh_transport::report_listener(port, authorized.len(),
                            (lease.is_some() && absd_runtime::local_terminal_handle() != 0).then_some(&mut local));
                        publish_ready(&boot, &verifier, Some(authorized.len()), readiness(watch.carrier()==Carrier::Up, stack.effective_ipv4().is_some()));
                    }
                    PUBLISH=>failed=true,
                    _=>{}
                }
            }
            if let Some(link)=transport.as_mut() && !failed {
                let mut routes:Vec<_>=slots.iter_mut().map(|slot|slot.conn.wire()).collect();
                let can_start = link.ready() || !matches!(stack.drive_address(), Some((_, 0)));
                let result = link.step(absd_runtime::ticks, can_start, |bytes| bus.data(bytes), &incoming, &mut routes);
                wire_moved|=result==Ok(true);
                failed=result.is_err();
                if starting && !failed && link.ready() && listener.is_none() && shutdown.is_none() && spawner.requested.is_none(){
                    match stack.listen(port,crate::capacity::sockets(config.max_connections).clamp(1,8)){
                        Ok(route)=>{listener=Some(route);bus.report(ROUTED,&[]);}
                        Err(_)=>failed=true,
                    }
                }
            }
            if failed{
                transport=None;
                configuration_listening=false;
                configuration_reply_deadline=None;
                let fenced=absd_runtime::ticks();
                let count=slots.iter().filter(|slot|slot.conn.ended().is_none() && slot.conn.is_authenticated()).count() as u64;
                spawner.offers.revoke(true);
                spawner.tasks.transport_lost();
                retirement=crate::split::lost(&mut spawner.sessions,bus.peer(),||{
                    if let Some(route)=listener.take(){let _=stack.unlisten(route);}
                    for mut slot in slots.drain(..){
                        slot.conn.transport_lost();
                        let _=stack.abort(slot.tcp);
                    }
                }).ok().map(|ledger|(fenced,ledger,false,false,None));
                bus.report(FENCED,&count.to_le_bytes());
                say!("SSH OFFLINE transport lost, cleanup pending");
                #[cfg(feature="fault-qualification")]
                if let Some(spec)=forced_spec{
                    say!("{} scope={:?} ticks={}",crate::split::forced_fence::MARKER,spec.scope,spec.ticks);
                    forced=Some(crate::split::forced_fence::Forced::begin(spec,fenced));
                }
                if starting && absd_runtime::local_terminal_handle()!=0{
                    publish_ready(&boot, &verifier, None, readiness(watch.carrier()==Carrier::Up, stack.effective_ipv4().is_some()));
                }
                starting=false;
            }
            if let Some((fenced,ledger,sealed,processes,hold))=retirement.as_mut(){
                // #384: an interval that ends unconfirmed holds the same
                // sealed ledger and re-arms; custody is never dropped here.
                let result=crate::split::settle_or_hold(fenced,hold,absd_runtime::ticks(),||{
                    ledger.collect_processes();
                    ledger.step(|frame|{
                        let reconcile=|ticks|{
                            if !spawner.starts.borrow().idle(){return Err(-11);}
                            fsd_client::reconcile_own_channel(ticks)
                        };
                        let rebind=||{
                            if !fsd_client::standby_available(){return Err(-116);}
                            spawner.starts.borrow_mut().rebind_for_settlement(&mut NativeRecovery,Instant::now())
                        };
                        #[cfg(not(feature="fault-qualification"))]
                        let exchange=crate::split::settlement_exchange(frame.finish(),50,
                            |frame,ticks|fsd_client::request_on_within(0,frame,ticks),
                            reconcile,rebind);
                        #[cfg(feature="fault-qualification")]
                        let exchange=crate::split::qualification_exchange(forced.as_ref(),absd_runtime::ticks(),frame.finish(),50,
                            |frame,ticks|{
                                if forced.as_ref().is_some_and(|fault|fault.inject_read_error(&frame)){
                                    fsd_client::fail_receipt_read(frame,ticks)
                                }else{fsd_client::request_on_within(0,frame,ticks)}
                            },
                            reconcile,rebind);
                        exchange
                    })==Ok(absd_fsd::settlement::Outcome::Complete)
                },absd_runtime::ticks);
                // Witnesses count only from a pass whose both edges were
                // inside an interval, as before the hold.
                if result.counts(){
                    let (fs,done)=ledger.witnesses();
                    if fs && !*sealed{bus.report(SEALED,&[]);*sealed=true;}
                    if done && !*processes{bus.report(PROCESSES,&[]);*processes=true;}
                }
                match result{
                    crate::split::Settle::Complete=>{
                        info!("SSH OFFLINE remote settlement complete");
                        settled=retirement.take().map(|(_,ledger,_,_,_)|ledger);
                    }
                    crate::split::Settle::Held=>say!("SSH OFFLINE remote settlement held; old sessions stay sealed"),
                    crate::split::Settle::Rearmed=>info!("SSH OFFLINE remote settlement rearmed"),
                    crate::split::Settle::Pending|crate::split::Settle::Waiting=>{}
                }
            }
        }
        platform_button(&mut button, &mut button_cursor, &mut spawner);
        spawner.configuration_busy=stack.configuration_busy() || !documents.borrow().idle();
        spawner.step_tasks();
        spawner.configuration.tick(&mut NativeConfigurationStore,absd_runtime::ticks());
        let drive = stack.drive_address();
        let available = !matches!(drive, Some((_, 0)));
        spawner.network.sample(
            &watch,
            &stack,
            drive,
            shutdown.is_none()
                && spawner.requested.is_none()
                && spawner.configuration.runtime_available,
            stack.address_refusal(),
        );
        if absd_runtime::local_terminal_handle() != 0 {
            local_step(&mut local, &mut verifier, &mut derivation, &mut spawner);
        }
        crate::oplog::flush();
        documents.borrow_mut().step(
            &mut stack,
            available && !watch.disabled() && watch.carrier() == Carrier::Up
                && shutdown.is_none() && spawner.requested.is_none(),
        );
        // #225: link loss fences at once; shutdown, restart and a pending or
        // running configuration change drain briefly, then fence.
        appnet.borrow_mut().set_engine_busy(stack.configuration_busy());
        appnet.borrow_mut().set_policy_epoch(spawner.configuration.net_access_epoch);
        let binding = stack.ipv4_binding();
        let service_binding=(binding.ipv4.is_some() && available && !watch.disabled()
            && watch.carrier()==Carrier::Up && shutdown.is_none() && spawner.requested.is_none()
            && spawner.configuration.new_network_admission() && !spawner.config.safe_mode)
            .then_some(binding.generation);
        spawner.offers.management_port=port;
        spawner.offers.filtered=private_filter;
        spawner.offers.binding=service_binding;
        for (i,endpoint) in services.iter_mut().enumerate(){
            endpoint.step(&mut spawner,&mut stack,i,service_binding);
        }
        spawner.enroll_address=binding.ipv4.map(|v|v.address);
        spawner.enrollment.step(&mut stack,&mut appnet_cursor,absd_runtime::boot_millis(),binding.generation,
            available && !watch.disabled() && watch.carrier()==Carrier::Up && shutdown.is_none() && spawner.requested.is_none(),
            local.active_pid(),&spawner.configuration);
        appnet.borrow_mut().set_network_generation(binding.generation);
        let appnet_moved = appnet.borrow_mut().step(
            &mut crate::appnet_session::StackNic { stack: &mut stack, cursor: &mut appnet_cursor },
            available && !watch.disabled() && watch.carrier() == Carrier::Up,
            crate::appnet_session::administrative_drain(shutdown.is_some(), spawner.requested.is_some(),
                spawner.configuration.new_network_admission()),
            absd_runtime::boot_millis(),
            &|| crate::appnet_session::policy_of(spawner.configuration.net_access(), binding.resolver),
        );
        stack.poll();
        // A wait, a local command, or this poll may have crossed expiry.
        // Retire every dependent endpoint before admitting a successor.
        let current = stack.drive_address();
        let available = !matches!(current, Some((_, 0)));
        if current != lease {
            lease = current;
            if let Some((phase, expires)) = lease {
                if let absd_fsd::net_status::Dhcp::TooShort(seconds) = phase {
                    info!("DHCPv4 lease too short to use: {seconds} s");
                } else {
                    info!("DHCPv4 {} expires_ms={expires}", phase.word());
                }
            }
        }
        if !available {
            if let Some(old) = listener.take() {
                let _ = stack.unlisten(old);
            }
            for mut slot in slots.drain(..) {
                slot.conn.end_configuration_transition();
                let _ = stack.abort(slot.tcp);
            }
            configuration_reply_deadline = None;
            documents.borrow_mut().step(&mut stack, false);
        } else if lease.is_some() && listener.is_none() && !configuration_draining
            && configuration_listening && !starting && transport.as_ref().is_some_and(|link|link.ready())
            && spawner.configuration.ssh_admission()
            && !spawner.configuration.admission_blocked && shutdown.is_none()
            && spawner.requested.is_none() {
            match stack.listen(port, crate::capacity::sockets(config.max_connections).clamp(1, 8)) {
                Ok(next) => {
                    listener = Some(next);
                    if let Some(ip) = stack.effective_ipv4() {
                        say!("DHCPv4 installed {}/{} gateway {}", etc::dotted(ip.address),
                            ip.prefix, ip.gateway.map_or("none".to_string(), etc::dotted));
                    }
                    ssh_transport::report_listener(port, authorized.len(),
                        (absd_runtime::local_terminal_handle() != 0).then_some(&mut local));
                }
                Err(error) => say!("DHCPv4 listener failed: {error:?}"),
            }
        }
        if let Some(filter) = &filter {
            filter.reconcile_ssh(&stack);
            let now = absd_runtime::boot_millis();
            if now >= filter_report_after {
                filter_report_after = now.saturating_add(30_000);
                let counts = filter.counters();
                if counts != reported_filter_counts {
                    info!(
                        "SSH FILTER ingress-admitted={} ingress-dropped={} egress-admitted={} egress-dropped={} state-full={}",
                        counts.ingress_admitted, counts.ingress_dropped, counts.egress_admitted,
                        counts.egress_dropped, counts.state_full
                    );
                    reported_filter_counts = counts;
                }
            }
        }
        // A transport trial owns endpoint retirement until it installs or
        // restores the profile. Do not create a new SNTP endpoint meanwhile.
        if !configuration_draining && spawner.configuration.runtime_available && matches!(spawner.configuration.phase,
            crate::config_owner::Phase::Stable | crate::config_owner::Phase::Trial |
            crate::config_owner::Phase::UnknownConfirm) {
            time_service.poll(&mut stack,available&&!watch.disabled()&&watch.carrier()==Carrier::Up&&shutdown.is_none()&&spawner.requested.is_none());
        }
        let sample_start = absd_runtime::ticks();
        let sample = watch.sample_fresh(&stack).map(|changed| (changed, stack.effective_ipv4()));
        let sample_end = absd_runtime::ticks();
        if let Some((changed, ipv4)) = sample {
            if changed { say!("SSH NET {}", watch.fields(&stack)); }
                    diagnostics.set_appnet(crate::appnet_session::standing(
                spawner.configuration.net_access(),
                spawner.configuration.active_id,
                appnet.borrow().observation(absd_runtime::boot_millis()),
            ));
            diagnostics.fresh(&watch, crate::net_diagnostics::Sample {
                lease,
                start: sample_start,
                end: sample_end,
                device_changed: changed,
                ipv4,
                ipv4_source: stack.ipv4_source(),
                listener: if listener.is_some() {
                    absd_fsd::net_status::Listener::Listening
                } else {
                    absd_fsd::net_status::Listener::Absent
                },
                draining: shutdown.is_some()
                    || spawner.configuration.transport_draining(configuration_draining),
            });
        }
        // Refresh after DHCP and carrier transitions before answering the
        // remote shell on this pass.
        spawner.network.sample(
            &watch,
            &stack,
            current,
            shutdown.is_none()
                && spawner.requested.is_none()
                && spawner.configuration.runtime_available,
            stack.address_refusal(),
        );
        // Sends made later in this pass are reported on the next pass's line.
        if watch.tx_changed(&stack) {
            say!("SSH NET TX {}", watch.tx_fields(&stack));
        }
        if watch.disabled() || watch.carrier() != Carrier::Up {
            documents.borrow_mut().step(&mut stack, false);
        }
        // An operator shutdown or reboot already under way ends the
        // generation as requested. A session's request is latched into
        // `shutdown` in the same pass, so the `spawner.requested` term is a
        // redundant guard, kept for safety.
        if watch.disabled() && shutdown.is_none() && spawner.requested.is_none() && absd_runtime::local_terminal_handle() == 0 {
            nic_disabled_fault();
        }
        let now = Instant::now();
        class_capacity.borrow_mut().max_connections = config.max_connections;
        // #234 admission: max-connections ordinary + one management socket;
        // a pre-auth connection past its handshake allowance yields to the
        // next arrival, younger ones keep the backlog waiting in order, and
        // only a fully authenticated set of sockets refuses.
        while next_id!=0 && shutdown.is_none() && spawner.requested.is_none() && !watch.disabled() && configuration_listening && spawner.configuration.ssh_admission() {
            let Some(listener)=listener else {break};
            let live: Vec<usize> = (0..slots.len()).filter(|&i| slots[i].conn.ended().is_none()).collect();
            let views: Vec<crate::capacity::View> = live.iter().map(|&i| crate::capacity::View { class: slots[i].conn.class(), age: slots[i].conn.age(now), refused: slots[i].conn.capacity_refused() }).collect();
            let decision = crate::capacity::admit(&views, config.max_connections);
            let evict = match decision {
                crate::capacity::Admit::Accept => None,
                crate::capacity::Admit::Evict(view) => Some(live[view]),
                crate::capacity::Admit::Wait => break,
                crate::capacity::Admit::Refuse => {
                    // Give excess peers a readable, bounded transport refusal.
                    crate::admission::refuse_global(&mut stack, listener, config.max_connections, |peer| {
                        say!(
                            "SSH GLOBAL REFUSED source={peer:?} limit={} management={} slots={} pool={}",
                            config.max_connections, crate::capacity::MANAGEMENT_SLOTS,
                            slots.len(),
                            spawner.pool.borrow().sessions()
                        );
                    });
                    break;
                }
            };
            let source_victim = std::cell::Cell::new(None);
            let Some((tcp, (source, remote_port))) = crate::admission::accept(&mut stack, listener, |peer| {
                let Some((source, _)) = peer else {
                    say!("SSH PREAUTH REFUSED source=unknown reason=no-peer");
                    return false;
                };
                let allowed = conn::preauth_source_has_room(
                    &source,
                    slots.iter().filter(|slot| slot.conn.ended().is_none()).map(|slot| {
                        (&slot.source, slot.conn.is_authenticated())
                    }),
                    PREAUTH_PER_SOURCE,
                );
                if allowed { return true; }
                // #234: the source's own expired pre-auth connection yields.
                let mine: Vec<usize> = (0..slots.len()).filter(|&i| slots[i].source == source && slots[i].conn.ended().is_none() && !slots[i].conn.is_authenticated()).collect();
                let views: Vec<crate::capacity::View> = mine.iter().map(|&i| crate::capacity::View { class: None, age: slots[i].conn.age(now), refused: false }).collect();
                if let Some(view) = crate::capacity::source_victim(&views, PREAUTH_PER_SOURCE) {
                    source_victim.set(Some(mine[view]));
                    return true;
                }
                say!("SSH PREAUTH REFUSED source={source:?} reason=source-limit limit={PREAUTH_PER_SOURCE}");
                false
            }) else {
                break;
            };
            // One arrival evicts at most one connection.
            let source_choice = source_victim.take();
            if let Some(victim) = crate::capacity::one_victim(evict, source_choice) {
                let reason = if source_choice == Some(victim) { "source-limit" } else { "capacity" };
                say!("SSH PREAUTH EVICTED conn={} allowance_ms={} for={source:?} reason={reason}", crate::management::Managed::id(&slots[victim].conn), crate::capacity::HANDSHAKE_ALLOWANCE.as_millis());
                slots[victim].conn.yield_socket();
            }
            stack
                .disable_transport_timeout(tcp)
                .expect("accepted SSH timeout opt-out");
            info!("sshd: conn {next_id}: from {source:?}:{remote_port}");
            let mut connection=Connection::new(next_id,now);
            connection.configuration_generation(spawner.configuration.active_id);
            connection.admin_keys(admin_keys.clone());
            connection.capacity_ledger(class_capacity.clone());
            slots.push(Slot {
                conn: connection,
                tcp,
                source,
                net_eof: false,
                nagle_off: false,
            });
            next_id = next_id.checked_add(1).unwrap_or(0);
        }
        // poll() may admit application endpoint requests. Refresh after that
        // owner step so remote config admission does not use its earlier view.
        spawner.configuration_busy=stack.configuration_busy() || !documents.borrow().idle();
        let mut busy = appnet_moved || wire_moved;
        for slot in slots.iter_mut() {
            busy |= service(
                slot,
                &mut stack,
                &mut spawner,
                &Identity { authorized: &authorized },
                &config,
                &mut buf,
                now,
            );
        }
        // #234: no-spawn management words, answered across connections.
        {
            let census = crate::management::Census {
                max_connections: config.max_connections,
                starts: spawner.starts.borrow().status(now),
                endings: ENDING.with(|list| list.borrow().len()),
            };
            let mut conns: Vec<&mut dyn crate::management::Managed> = slots.iter_mut().map(|slot| &mut slot.conn as &mut dyn crate::management::Managed).collect();
            let starts = spawner.starts.clone();
            busy |= crate::management::serve_with(&mut conns, &census, now, &mut || starts.borrow_mut().rebind(&mut NativeRecovery, Instant::now()));
            busy |= spawner.starts.borrow_mut().maintain(&mut NativeRecovery, Instant::now());
        }
        if std::mem::take(&mut spawner.kill_shells) {
            for slot in slots.iter_mut() {
                if let Some(child) = slot.conn.child_mut() {
                    child.kill_without_end();
                }
            }
        }
        // Shutdown/configuration and connection reclamation below may enqueue
        // more roots. Observe only here; drive the cohort after those producers.
        let ending = ENDING.with(|list|!list.borrow().is_empty());
        if shutdown.is_none() {
            let transport_target=spawner.configuration.target().and_then(|(id,snapshot)|
                (configuration_draining || spawner.configuration.transport_changes(snapshot)).then_some(id));
            time_service.configuration_transition(&mut stack,transport_target);
            if let Some((target,snapshot))=spawner.configuration.target().map(|(id,s)|(id,s.clone())) {
                if !configuration_draining && (configuration_listening || transport.is_none()) && !spawner.configuration.transport_changes(&snapshot) {
                    let settings=etc::parse_sshd(&snapshot.0[1]).expect("owner validated sshd");
                    if let Some(route)=listener && settings.max_connections!=config.max_connections {
                        // Admission capacity changes the bounded listen backlog,
                        // not already accepted sockets or independent sessions.
                        let replacement=stack.unlisten(route).and_then(|_|stack.listen(settings.port,crate::capacity::sockets(settings.max_connections).clamp(1,8)));
                        match replacement {
                            Ok(next)=>listener=Some(next),
                            Err(error)=>{
                                configuration_listening=false;
                                if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),&format!("listener policy activation failed: {error:?}")) {
                                    say!("CONFIGURATION runtime activation failed: {}",spawner.configuration.error.as_deref().unwrap_or("unknown"));
                                }
                                continue;
                            }
                        }
                    }
                    install_configuration_settings(&mut config,&mut spawner,&mut authorized,&snapshot);
                    spawner.configuration.applied(target);
                    say!("CONFIGURATION observed-active={target} transport=unchanged active-sessions=retained");
                } else if !configuration_draining {
                    if stack.configuration_busy()||!documents.borrow().idle(){
                        if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),"application endpoint busy") {
                            say!("CONFIGURATION activation refused: {}",spawner.configuration.error.as_deref().unwrap_or("application endpoint busy"));
                            if spawner.configuration.admission_blocked && configuration_listening {
                                if let Some(route)=listener.take(){let _=stack.unlisten(route);}configuration_listening=false;
                            }
                        }
                    } else {
                        if configuration_listening{if let Some(route)=listener.take(){let _=stack.unlisten(route);}configuration_listening=false;}
                        let reply_session = spawner.configuration.transport_reply_session(target);
                        slots.retain_mut(|slot| {
                            if Some(crate::management::Managed::id(&slot.conn)) == reply_session {
                                slot.conn.begin_configuration_reply_drain();
                                configuration_reply_deadline = Some(Instant::now() + CONFIGURATION_REPLY_GRACE);
                                return true;
                            }
                            slot.conn.end_configuration_transition();
                            let _ = stack.abort(slot.tcp);
                            false
                        });
                        configuration_draining=true;
                    }
                } else if slots.is_empty() && !ending && stack.socket_count()==0 {
                    let network=etc::addressing(&snapshot.0[0]).expect("owner validated network");
                    let settings=etc::parse_sshd(&snapshot.0[1]).expect("owner validated sshd");
                    let replacement=ssh_transport::static_config(network);
                    spawner.network.stop_probe();
                    let active=transport.is_some() && !starting;
                    match ssh_transport::activate(&mut stack,replacement,settings.port,
                        crate::capacity::sockets(settings.max_connections).clamp(1,8),active) {
                        Ok((next,listening))=>{
                            listener=next;
                            configuration_listening=listening;
                            port=settings.port;
                            configuration_draining=false;
                            install_configuration_settings(&mut config,&mut spawner,&mut authorized,&snapshot);
                            spawner.configuration.applied(target);
                            diagnostics=crate::net_diagnostics::Diagnostics::new(boot_id,ledger.seq,true,port);
                            match network {
                                etc::Addressing::Static(net) => say!("CONFIGURATION observed-active={target} network={}/{} port={port}",etc::dotted(net.address),net.prefix_len),
                                etc::Addressing::Dhcp => say!("CONFIGURATION observed-active={target} network=dhcp waiting for lease port={port}"),
                            }
                        }
                        Err(error)=>{
                            if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),&format!("runtime activation failed: {error:?}")) {
                                say!("CONFIGURATION runtime activation failed: {}",spawner.configuration.error.as_deref().unwrap_or("unknown"));
                            }
                        }
                    }
                }
            }
        }
        if let (None, Some(request)) = (shutdown, spawner.requested) {
            spawner.network.stop_probe();
            if let Some(bus)=bridge.as_mut(){bus.report(END,&[]);let _=bus.poll();}
            // Nothing new is accepted; every session is told and its
            // child's input ends.
            if let Some(route)=listener.take(){let _=stack.unlisten(route);}
            configuration_listening=false;
            let notice = format!(
                "the system is going down for {}; this session ends",
                request.word()
            );
            for slot in slots.iter_mut() {
                slot.conn.begin_shutdown(&notice);
            }
            say!(
                "SSH SHUTDOWN REQUESTED action={} connections={}",
                request.word(),
                slots.len()
            );
            ended_by_shutdown = slots.len();
            shutdown = Some((request, now, false));
            busy = true;
        }
        if let Some((request, since, forced)) = shutdown.as_mut() {
            if !*forced && now >= *since + SHUTDOWN_GRACE {
                let running = slots.iter_mut().filter_map(|s| s.conn.child_mut()).count();
                say!("SSH SHUTDOWN GRACE OVER sessions_still_running={running}");
                for slot in slots.iter_mut() {
                    slot.conn.force_end();
                }
                *forced = true;
                busy = true;
            }
            if now >= *since + SHUTDOWN_GRACE + SHUTDOWN_CLOSE {
                for slot in slots.iter_mut() {
                    slot.conn.end_shutdown();
                }
            }
            // Every connection is closed and every session's child is gone
            // (an `END` still under way holds its slots until then).
            // #225: shutdown fences every application grant (admission is
            // withdrawn above); the generation ends only once none is live.
            if spawner.offers.drained() && slots.is_empty() && !ending && documents.borrow().idle() && appnet.borrow().idle() {
                let request = *request;
                finish_shutdown(&mut stack, request, ended_by_shutdown, spawner, &boot_id);
            }
        }
        slots.retain_mut(|slot| {
            if let Some(deadline) = configuration_reply_deadline {
                match slot.conn.configuration_reply_retirement(Instant::now(), deadline) {
                    conn::ConfigurationReplyRetirement::Wait => return true,
                    conn::ConfigurationReplyRetirement::Graceful => {
                        let _ = stack.close_with_timeout(slot.tcp, CONFIGURATION_CLOSE_MS);
                    }
                    conn::ConfigurationReplyRetirement::Abort => {
                        say!("CONFIGURATION initiating SSH reply did not drain before transport retirement");
                        let _ = stack.abort(slot.tcp);
                    }
                }
                slot.conn.end_configuration_transition();
                configuration_reply_deadline = None;
            } else if slot.conn.ended().is_none() {
                return true;
            } else {
                // FIN follows queued data. The stack acknowledges and
                // discards arriving bytes until close completes.
                let _ = stack.close(slot.tcp);
            }
            if let Some(since) = slot.conn.reclaim_started {
                info!("SSH SESSION RECLAIMED children_started={} reclaim_ms={}",
                      spawner.started, crate::foreground::elapsed_ticks(Instant::now(), since));
            } else {
                info!("SSH SESSION RECLAIMED children_started={} reclaim_ms=unknown", spawner.started);
            }
            accepted_reclaimed += 1;
            false
        });
        queue_document_ending(&documents,&mut stack);
        let start_moved = spawner.drive_pending();
        let ending=drive_endings(Instant::now());
        let pool_sessions = spawner.pool.borrow().sessions();
        if reported_reclaimed != Some(accepted_reclaimed)
            && slots.is_empty()
            && !ending
            && !spawner.starts.borrow().outstanding()
            && documents.borrow().idle()
            && stack.closing_count() == 0
            && pool_sessions == 0
        {
            report_quiescent_capacity(
                &boot,
                accepted_reclaimed,
                slots.len(),
                pool_sessions,
                &stack,
                watch.carrier(),
            );
            reported_reclaimed = Some(accepted_reclaimed);
        }
        // Nothing moved: one bounded wait over the NIC and the pipes that
        // can produce work. A non-NIC wake that produces no work gets one
        // legacy bounded wait next, so an intentionally unread input cannot
        // spin. Synchronous file-server exchanges keep their one-tick cadence.
        let children = spawner.offers.busy() || spawner.tasks.live() || ending || !documents.borrow().idle()
            || slots.iter_mut().any(|s| s.conn.child_mut().is_some())
            || local.active();
        if let Some(ticks) = crate::start_owner::pass_wait(busy || local.checking_login(), start_moved, children, spawner.starts.borrow().outstanding(), absd_net::MAX_WAIT_MS) {
            if crate::owner_readiness::legacy_wait_after_unread(unread_non_nic, busy, start_moved) {
                stack.wait(ticks);
                continue;
            }
            let mut inputs = Vec::new();
            for slot in &mut slots {
                if let Some(child) = slot.conn.child_mut() {
                    inputs.extend(child.readiness_handles());
                }
            }
            if let Some(bus)=bridge.as_ref(){inputs.push(bus.events);}
            inputs.extend(local.readiness_handles());
            let selected = crate::owner_readiness::window(&inputs, &mut readiness_cursor);
            non_nic_ready = stack.wait_inputs(&selected, ticks) & !1 != 0;
        }
    }
}

/// Every connection has ended and every session's slot is released: let
/// the TCP closes finish (bounded), then exit with the status that tells
/// init what the operator asked for.
#[cfg(feature = "ssh")]
fn finish_shutdown(
    stack: &mut (impl Service + ssh_transport::AddressOwner),
    request: MachineRequest,
    connections: usize,
    mut spawner: ServedOwner,
    boot_id: &absd_fsd::recovery::Boot,
) -> ! {
    let started = spawner.started;
    let fault_at_end = spawner.fault_at_end;
    let physical = spawner.physical.take();
    drop(spawner);
    let until = Instant::now() + SHUTDOWN_LINGER;
    while stack.closing_count() > 0 && Instant::now() < until {
        stack.poll();
        stack.wait(1);
    }
    match stack.release_address() {
        Some(Ok(())) => say!("DHCPv4 RELEASE submitted"),
        Some(Err(code)) => say!("DHCPv4 RELEASE failed code={code}"),
        None => {}
    }
    say!(
        "SSH SHUTDOWN COMPLETE action={} connections={connections} children_started={started} tcp_closing={}",
        request.word(),
        stack.closing_count()
    );
    crate::oplog::flush();
    // The operator's request, committed as the last act before exit: the
    // next generation clears the recovery streak only when this fact and
    // the file server's own stopped fact both name this boot
    // (absd_fsd::recovery). A fact that cannot be written clears nothing.
    if let Err(e) = write_fact(absd_fsd::recovery::SERVED_END, boot_id, Some(request.word())) {
        say!("{TAG} RECOVERY END FACT FAILED {e}");
        crate::oplog::flush();
    }
    if fault_at_end {
        say!("SERVED SERVICE FAULT component={COMPONENT} reason=qualification_at_end");
        std::process::exit(7);
    }
    if let Some(physical) = physical { physical.orderly_close(); }
    std::process::exit(match request {
        MachineRequest::Halt => 0,
        MachineRequest::Restart => SERVED_WORKER_RESTART_STATUS,
    })
}

#[cfg(not(feature = "ssh"))]
fn finish_shutdown(
    stack: &mut (impl Service + transport::ReleaseAddress),
    request: MachineRequest,
    connections: usize,
    mut spawner: ServedOwner,
    boot_id: &absd_fsd::recovery::Boot,
) -> ! {
    let started = spawner.started;
    let fault_at_end = spawner.fault_at_end;
    let physical = spawner.physical.take();
    drop(spawner);
    let until = Instant::now() + SHUTDOWN_LINGER;
    while stack.closing_count() > 0 && Instant::now() < until {
        stack.poll();
        stack.wait(1);
    }
    match stack.release_address() {
        Some(Ok(())) => say!("DHCPv4 RELEASE submitted"),
        Some(Err(code)) => say!("DHCPv4 RELEASE failed code={code}"),
        None => {}
    }
    say!(
        "SSH SHUTDOWN COMPLETE action={} connections={connections} children_started={started} tcp_closing={}",
        request.word(),
        stack.closing_count()
    );
    crate::oplog::flush();
    // The operator's request, committed as the last act before exit: the
    // next generation clears the recovery streak only when this fact and
    // the file server's own stopped fact both name this boot
    // (absd_fsd::recovery). A fact that cannot be written clears nothing.
    if let Err(e) = write_fact(absd_fsd::recovery::SERVED_END, boot_id, Some(request.word())) {
        say!("{TAG} RECOVERY END FACT FAILED {e}");
        crate::oplog::flush();
    }
    if fault_at_end {
        say!("SERVED SERVICE FAULT component={COMPONENT} reason=qualification_at_end");
        std::process::exit(7);
    }
    if let Some(physical) = physical { physical.orderly_close(); }
    std::process::exit(match request {
        MachineRequest::Halt => 0,
        MachineRequest::Restart => SERVED_WORKER_RESTART_STATUS,
    })
}

#[cfg(feature = "ssh")]
fn service<S: Service>(
    slot: &mut Slot<S::Connection>,
    stack: &mut S,
    spawner: &mut ServedOwner,
    identity: &Identity,
    config: &Config,
    buf: &mut [u8],
    now: Instant,
) -> bool {
    let conn = &mut slot.conn;
    let mut busy = false;
    // A bounded number of rounds per pass, so one busy connection cannot
    // keep the loop from accepting and serving the others.
    for _ in 0..ROUNDS_PER_PASS {
        let mut moved = false;
        if conn.wants_input() && !slot.net_eof {
            match ssh_transport::receive(stack, slot.tcp, buf) {
                Ok(0) => {}
                Ok(n) => {
                    conn.push_input(&buf[..n], now);
                    moved = true;
                }
                Err(reason) => {
                    slot.net_eof = true;
                    conn.input_closed(reason);
                    moved = true;
                }
            }
        }
        moved |= conn.pump(spawner, identity, &config.limits, now);
        // A session's prompt must not wait for the peer to acknowledge the
        // echo before it (the Linux backend sets TCP_NODELAY too). The
        // handshake keeps the default: with it off there, QEMU's user
        // network held the client's next key-exchange packet for our
        // delayed acknowledgement, about 40 ms more for each connection.
        if !slot.nagle_off && conn.is_authenticated() {
            slot.nagle_off = stack.disable_nagle(slot.tcp).is_ok();
        }
        while !conn.output().is_empty() {
            match stack.send(slot.tcp, conn.output()) {
                Ok(0) => break,
                Ok(n) => {
                    conn.consume_output(n, now);
                    moved = true;
                }
                Err(_) => {
                    slot.net_eof = true;
                    conn.input_closed(conn::InputClose::Failure);
                    break;
                }
            }
        }
        if moved {
            // Let the stack move what was just queued.
            stack.poll();
        }
        busy |= moved;
        if !moved || conn.ended().is_some() {
            return busy;
        }
    }
    busy
}

const ROUNDS_PER_PASS: usize = 8;

#[cfg(not(feature = "ssh"))]
fn run_with_transport<S>(
    config: Config,
    open: impl FnOnce(etc::Network, bool) -> Result<(S, Option<absd_net::PrivateFilter>), String>,
) -> !
where
    S: Host + Service + absd_net::stream::Service + absd_net::datagram::Service + transport::ReleaseAddress,
{
    // Storage is the file server's: sshd has its control channel (which
    // no child of sshd ever gets) and the client slots, no block handle.
    fsd_client::set_default_child(ChildFs::None);
    if absd_runtime::has_block_device() || !fsd_client::active() {
        fatal(&format!("{COMPONENT} needs file server channels and no block handle (an `fsd` boot)"));
    }
    #[cfg(feature = "ssh")]
    if config.regenerate_host_key {
        fatal("the file server regenerates the host key (absd-fsd --regenerate-host-key)");
    }
    // The runtime already refused this process unless the control
    // channel's server speaks this build's protocol; sshd also requires
    // it to serve this build's release (docs/RELEASE.md section 2), before
    // anything is read through it and long before it listens. A refusal
    // exits 104 pre-ready with `FSD PROTOCOL REFUSED ...`.
    let server = fsd_client::require_server(0, true);
    info!(
        "{TAG} RELEASE OK release={} fsd_protocol={}",
        String::from_utf8_lossy(&server.release),
        server.fsd_protocol
    );
    let mounts = fsd_client::mounts().unwrap_or_else(|e| fatal(&format!("control mounts: {e}")));
    let slots = fsd_client::channels().len() - 1;
    let shown: Vec<String> = mounts
        .iter()
        .map(|m| {
            format!(
                "{}:{}",
                String::from_utf8_lossy(&m.path),
                if m.writable { "rw" } else { "ro" }
            )
        })
        .collect();
    info!(
        "{TAG} STORAGE VIA FILE SERVER OK block=none control={} slots={slots}",
        shown.join(",")
    );
    CONSOLE.store(true, std::sync::atomic::Ordering::Relaxed);
    crate::oplog::open();
    if config.safe_mode {
        if absd_runtime::local_terminal_handle() == 0 || absd_runtime::nic::handle() != 0 {
            fatal("Safe mode needs a local console and no network handle");
        }
        run_local_only(config, slots, true)
    }
    if let Err(e) = entropy() { remote_unavailable(&config, slots, &format!("entropy: {e}")); }
    let mut appnet_seed = [0; 2];
    if let Err(e) = getrandom::fill(&mut appnet_seed) {
        remote_unavailable(&config, slots, &format!("entropy: {e}"));
    }
    let mut appnet_cursor = u16::from_be_bytes(appnet_seed);
    info!("{TAG} ENTROPY OK source=rdrand");
    println!("{COMPONENT}: service diagnostics: logs -u {COMPONENT} (stdout/stderr captured by init)");
    // Configuration: /etc/sshd.conf and /etc/network.conf, or the built-in
    // defaults when a file is absent; a malformed one refuses the start.
    let mut config = config;
    #[cfg(feature = "ssh")]
    let sshd_file = configuration(etc::SSHD_PATH, etc::parse_remote, &config, slots);
    #[cfg(not(feature = "ssh"))]
    let sshd_file: Option<etc::Remote> = None;
    let settings = sshd_file.unwrap_or(etc::Remote::DEFAULT);
    config.listen = format!("0.0.0.0:{}", settings.port);
    config.max_connections = settings.max_connections;
    config.limits.auth_timeout = settings.login_grace;
    config.limits.idle_timeout = settings.idle_timeout;
    config.limits.max_auth_failures = settings.max_auth_tries;
    let network_file = configuration(etc::NETWORK_PATH, etc::startup_network, &config, slots);
    let Some(network) = etc::boot_network(network_file) else {
        if absd_runtime::local_terminal_handle() != 0 {
            eprintln!("Network off. Local console remains available.");
            run_local_only(config, slots, true)
        }
        fatal("Network off. No local console available.")
    };
    let private_filter = private_filter_enabled(&config, slots);
    if private_filter
        && (network.address != absd_net::frame_policy::LOCAL
            || network.prefix_len != absd_net::frame_policy::PREFIX
            || network.gateway != Some(absd_net::frame_policy::GATEWAY)
            || settings.port != absd_net::frame_policy::SSH_PORT)
    {
        remote_unavailable(&config, slots, "qemu-private-v1 requires 10.0.2.15/24 via 10.0.2.2 and SSH port 22");
    }
    let time_config=configuration(etc::TIME_PATH, etc::parse_time, &config, slots).unwrap_or(etc::Time::DEFAULT);
    let mut time_service=crate::time_owner::Service::new(time_config);
    let from = |read: bool, path: &str| {
        if read {
            path.to_string()
        } else {
            format!("built-in defaults, no {path}")
        }
    };
    let startup_notice = |text: &str| {
        if let Err(code) = crate::oplog::startup_notice(text) {
            remote_unavailable(&config, slots, &format!("startup FSD console notice failed ({code})"));
        }
    };
    if network.dhcp {
        startup_notice(&format!("{COMPONENT}: network DHCP ({})", from(network_file.is_some(), etc::NETWORK_PATH)));
    } else {
        startup_notice(&format!(
            "{COMPONENT}: network {}/{} gateway {} ({})",
            etc::dotted(network.address),
            network.prefix_len,
            network.gateway.map_or("none".to_string(), etc::dotted),
            from(network_file.is_some(), etc::NETWORK_PATH)
        ));
    }
    #[cfg(feature = "ssh")]
    startup_notice(&format!(
        "sshd: port {}, at most {} connections, login grace {} s, idle timeout {} s, {} authentication tries ({})",
        settings.port,
        settings.max_connections,
        settings.login_grace.as_secs(),
        settings.idle_timeout.as_secs(),
        settings.max_auth_tries,
        from(sshd_file.is_some(), etc::SSHD_PATH)
    ));
    #[cfg(feature = "ssh")]
    let host = keys::load(&config.host_key).unwrap_or_else(|e| remote_unavailable(&config, slots, &format!("host key: {e}")));
    #[cfg(feature = "ssh")]
    say!(
        "{TAG} HOST KEY {} {} {}",
        if host.generated {
            "GENERATED"
        } else {
            "LOADED"
        },
        host.openssh_public(),
        host.fingerprint()
    );
    // In plain text on the console and in /var/log/sshd, in the form
    // `ssh-keygen -l` prints, so the operator can compare it with what
    // the client shows at the first connection.
    #[cfg(feature = "ssh")]
    startup_notice(&format!(
        "sshd: host key 256 {} (ED25519)",
        host.fingerprint()
    ));
    #[cfg(feature = "ssh")]
    startup_notice(&format!("sshd: host key {}", host.openssh_public()));
    #[cfg(feature = "ssh")]
    let mut authorized = keys::load_authorized(&config.authorized_keys)
        .unwrap_or_else(|e| remote_unavailable(&config, slots, &format!("authorized keys: {e}")));
    // #234: the management credential class. Absent: no management login;
    // unreadable or malformed: refused, never widened to ordinary keys.
    #[cfg(feature = "ssh")]
    let admin_keys: Rc<[[u8; 32]]> = match keys::load_authorized(&config.admin_keys) {
        Ok(keys) => Rc::from(keys),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Rc::from(Vec::new()),
        Err(error) => { say!("{TAG} MANAGEMENT KEYS REFUSED path={} error={error}", config.admin_keys.display()); Rc::from(Vec::new()) }
    };
    #[cfg(feature = "ssh")]
    info!("{TAG} MANAGEMENT KEYS count={} slots={}", admin_keys.len(), crate::capacity::MANAGEMENT_SLOTS);
    #[cfg(feature = "ssh")]
    let class_capacity = Rc::new(RefCell::new(crate::capacity::Ledger::new(config.max_connections)));

    let (mut stack, filter) = open(network, private_filter)
        .unwrap_or_else(|error| remote_unavailable(&config, slots, &error));
    if filter.is_some() {
        info!("{TAG} FILTER profile={} default=deny", absd_net::frame_policy::PROFILE);
    } else {
        info!("{TAG} FILTER profile=off default=pass");
    }
    transport::announce();
    // Which driver the kernel reported for the NIC and the receive burst
    // the engine took for it (kernel docs/NETWORK.md, backend tag).
    let (backend, frames) = stack.receive_burst();
    info!("{TAG} NET BURST backend={} frames={frames}", backend.word());
    let port = settings.port;
    #[cfg(feature = "ssh")]
    let mut listener = stack
        .listen(port, crate::capacity::sockets(config.max_connections).clamp(1, 8))
        .unwrap_or_else(|e| remote_unavailable(&config, slots, &format!("listen: {e:?}")));
    #[cfg(not(feature = "ssh"))]
    let listener: Option<S::Listener> = None;
    // A3: the first reading, before the readiness fact. A device that
    // disabled itself since `NicLink::open` gets the refusal `open` gives
    // (pre-ready, no reset); a link without carrier is not refused.
    let mut watch = NetWatch::new();
    let first_read_start = absd_runtime::ticks();
    watch.observe(&stack);
    let first_ipv4 = stack.effective_ipv4();
    let first_read_end = absd_runtime::ticks();
    if watch.disabled() {
        remote_unavailable(&config, slots, &format!("nic: {:?}", NetError::Nic(-5)));
    }
    let boot = absd_runtime::boot_id()
        .unwrap_or_else(|code| fatal(&format!("boot identity: {code}")))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    // The recovery ledger the file server charged for this generation
    // (absd_fsd::recovery), repeated for init, and this generation's
    // readiness fact, committed before readiness is advertised. Either
    // failing is a pre-ready refusal: nothing resets a generation whose
    // count is not established.
    let boot_id: absd_fsd::recovery::Boot = boot
        .as_bytes()
        .try_into()
        .unwrap_or_else(|_| fatal("boot identity is not 32 hex digits"));
    let ledger = recovery_ledger(&boot_id).unwrap_or_else(|e| fatal(&format!("recovery ledger: {e}")));
    let streak = ledger.streak;
    write_fact(absd_fsd::recovery::SERVED_READY, &boot_id, None)
        .unwrap_or_else(|e| fatal(&format!("recovery ready fact: {e}")));
    let diagnostics_port = if cfg!(feature = "ssh") { port } else { 0 };
    let mut diagnostics = crate::net_diagnostics::Diagnostics::new(boot_id, ledger.seq, network_file.is_some(), diagnostics_port);
    diagnostics.fresh(&watch, crate::net_diagnostics::Sample {
        lease: None,
        start: first_read_start,
        end: first_read_end,
        device_changed: true,
        ipv4: first_ipv4,
        ipv4_source: stack.ipv4_source(),
        listener: if cfg!(feature = "ssh") {
            absd_fsd::net_status::Listener::Listening
        } else {
            absd_fsd::net_status::Listener::Absent
        },
        draining: false,
    });
    let pool = Rc::new(RefCell::new(Pool::new(slots, absd_runtime::local_terminal_handle() != 0, config.max_connections)));
    let documents = Rc::new(RefCell::new(crate::document::native::Issuer::default()));
    let appnet = Rc::new(RefCell::new(AppnetIssuer::new(true, crate::appnet_session::getrandom_entropy)));
    appnet.borrow_mut().set_trust_source(crate::appnet_session::machine_trust);
    let mut spawner = ServedOwner {
        #[cfg(feature="ssh")]
        enrollment: Default::default(),
        #[cfg(feature="ssh")]
        enroll_address: None,
        network: crate::network::Network::default(),
        starts: Rc::default(),
        sessions: absd_fsd::session::Owner::new(Some(absd_fsd::generation::Generation { boot: boot_id, service: 1, number: 1 })),
        documents: documents.clone(),
        appnet: appnet.clone(),
        config: config.clone(),
        configuration: configuration_owner(&config,false).with_private_filter(private_filter),
        configuration_busy: false,
        started: 0,
        attempted: 0,
        pool,
        requested: None,
        kill_shells: false,
        fault_at_end: false,
        #[cfg(feature="ssh")]
        offers: offers::Offers::default(),
        tasks: task::Supervisor::new(),
        service: ServiceRelay::new(), physical: PhysicalSeat::from_startup(),
    };
    let mut verifier = local_verifier();
    let mut derivation = None;
    let mut local = crate::local_console::Manager::new(verifier.is_some());
    local.login_mode(matches!(verifier,Some(LocalLogin::Pending)), matches!(verifier,Some(LocalLogin::Saved(crate::local_auth::Verifier::Passphrase(..)))));
    if absd_runtime::local_terminal_handle() != 0 {
        local.set_cell_size(absd_runtime::terminal::console_size());
    }
    // Readiness follows the constructed local session and console owners, not
    // a listener, carrier, address lease, resolver, or clock synchronization.
    // The SSH build prints each legacy line first, unchanged and in its
    // established order, so init's observation and every existing consumer
    // see what they always saw; the neutral line follows it.
    #[cfg(feature = "ssh")]
    info!("SSH RECOVERY streak={streak}");
    info!("SERVED RECOVERY streak={streak}");
    for line in crate::presentation::net_lines(&watch.fields(&stack)) {
        info!("{line}");
    }
    #[cfg(feature = "ssh")]
    let listener_kind = crate::readiness::Listener::Ssh;
    #[cfg(not(feature = "ssh"))]
    let listener_kind = crate::readiness::Listener::None;
    #[cfg(feature = "ssh")]
    let authorized_count = authorized.len();
    #[cfg(not(feature = "ssh"))]
    let authorized_count = 0;
    let network_readiness = if watch.carrier() != Carrier::Up {
        crate::readiness::Network::NoLink
    } else if first_ipv4.is_none() {
        crate::readiness::Network::DhcpPending
    } else {
        crate::readiness::Network::Ready
    };
    #[cfg(feature = "ssh")]
    info!(
        "SSH LISTENING port={port} authorized_keys={} preauth_per_source={PREAUTH_PER_SOURCE}",
        authorized.len()
    );
    info!("{}", crate::readiness::served_ready_line(&boot, listener_kind, network_readiness, verifier.is_some(), authorized_count));
    info!("{TAG} SESSION STARTS mode={}", if resumable_starts() { "resumable" } else { "synchronous" });
    crate::oplog::flush();
    #[cfg(feature = "ssh")]
    let mut slots: Vec<Slot<S::Connection>> = Vec::new();
    #[cfg(feature = "ssh")]
    let mut next_id = 1u64;
    let mut accepted_reclaimed = 0u64;
    let mut reported_reclaimed = None;
    #[cfg(feature = "ssh")]
    let mut buf = vec![0u8; 4096];
    // (request, when, whether the grace has run out)
    let mut shutdown: Option<(MachineRequest, Instant, bool)> = None;
    let mut ended_by_shutdown = 0usize;
    let mut button = crate::power_button::Button::default();
    let mut button_cursor = absd_runtime::kernel_log::Cursor::new();
    let mut configuration_listening=cfg!(feature = "ssh");
    let mut configuration_draining=false;
    #[cfg(feature = "ssh")]
    let mut configuration_reply_deadline = None;
    let mut filter_report_after = 0;
    let mut reported_binding: Option<u64> = None;
    #[cfg(feature = "ssh")]
    let mut listening_port = port;
    let mut reported_filter_counts = absd_net::frame_policy::Counters::default();
    let mut readiness_cursor = 0;
    let mut non_nic_ready = false;
    loop {
        let unread_non_nic = crate::owner_readiness::take_unread(&mut non_nic_ready);
        // One liveness beat per pass of the server loop (kernel
        // docs/service-lifecycle-20261008/LIVENESS.md).
        absd_runtime::liveness_beat();
        platform_button(&mut button, &mut button_cursor, &mut spawner);
        spawner.configuration_busy=stack.configuration_busy() || !documents.borrow().idle();
        spawner.step_tasks();
        spawner.configuration.tick(&mut NativeConfigurationStore,absd_runtime::ticks());
        if absd_runtime::local_terminal_handle() != 0 {
            local_step(&mut local, &mut verifier, &mut derivation, &mut spawner);
        }
        crate::oplog::flush();
        documents.borrow_mut().step(
            &mut stack,
            !watch.disabled() && watch.carrier() == Carrier::Up
                && shutdown.is_none() && spawner.requested.is_none(),
        );
        // #225: link loss fences at once; shutdown, restart and a pending or
        // running configuration change drain briefly, then fence.
        appnet.borrow_mut().set_engine_busy(stack.configuration_busy());
        appnet.borrow_mut().set_policy_epoch(spawner.configuration.net_access_epoch);
        // The engine owns the IPv4 binding. What depends on it is derived
        // here, each pass, from that one value: the generation grants are
        // fenced on and the resolver of a `resolver dhcp` policy. No copy
        // of either is kept between passes.
        let binding = stack.ipv4_binding();
        appnet.borrow_mut().set_network_generation(binding.generation);
        let appnet_moved = appnet.borrow_mut().step(
            &mut crate::appnet_session::StackNic { stack: &mut stack, cursor: &mut appnet_cursor },
            !watch.disabled() && watch.carrier() == Carrier::Up,
            crate::appnet_session::administrative_drain(shutdown.is_some(), spawner.requested.is_some(),
                spawner.configuration.new_network_admission()),
            absd_runtime::boot_millis(),
            &|| crate::appnet_session::policy_of(spawner.configuration.net_access(), binding.resolver),
        );
        stack.poll();
        // One line per change of the binding, and one for the first pass:
        // acquire, renewal on other terms, expiry, static or DHCP applied.
        let binding = stack.ipv4_binding();
        if reported_binding != Some(binding.generation) {
            reported_binding = Some(binding.generation);
            #[cfg(feature = "ssh")]
            let listening = configuration_listening.then(|| (listening_port, stack.listener_address(listening_port)));
            #[cfg(not(feature = "ssh"))]
            let listening = None;
            info!("{}", crate::presentation::net_config_line(&binding, listening));
        }
        if let Some(filter) = &filter {
            filter.reconcile_ssh(&stack);
            let now = absd_runtime::boot_millis();
            if now >= filter_report_after {
                filter_report_after = now.saturating_add(30_000);
                let counts = filter.counters();
                if counts != reported_filter_counts {
                    info!(
                        "{TAG} FILTER ingress-admitted={} ingress-dropped={} egress-admitted={} egress-dropped={} state-full={}",
                        counts.ingress_admitted, counts.ingress_dropped, counts.egress_admitted,
                        counts.egress_dropped, counts.state_full
                    );
                    reported_filter_counts = counts;
                }
            }
        }
        // A transport trial owns endpoint retirement until it installs or
        // restores the profile. Do not create a new SNTP endpoint meanwhile.
        if !configuration_draining && spawner.configuration.runtime_available && matches!(spawner.configuration.phase,
            crate::config_owner::Phase::Stable | crate::config_owner::Phase::Trial |
            crate::config_owner::Phase::UnknownConfirm) {
            time_service.poll(&mut stack,!watch.disabled()&&watch.carrier()==Carrier::Up&&shutdown.is_none()&&spawner.requested.is_none());
        }
        let sample_start = absd_runtime::ticks();
        let sample = watch.sample_fresh(&stack).map(|changed| (changed, stack.effective_ipv4()));
        let sample_end = absd_runtime::ticks();
        if let Some((changed, ipv4)) = sample {
            if changed {
                for line in crate::presentation::net_lines(&watch.fields(&stack)) {
                    say!("{line}");
                }
            }
            diagnostics.set_appnet(crate::appnet_session::standing(
                spawner.configuration.net_access(),
                spawner.configuration.active_id,
                appnet.borrow().observation(absd_runtime::boot_millis()),
            ));
            diagnostics.fresh(&watch, crate::net_diagnostics::Sample {
                lease: None,
                start: sample_start,
                end: sample_end,
                device_changed: changed,
                ipv4,
                ipv4_source: stack.ipv4_source(),
                listener: if configuration_listening {
                    absd_fsd::net_status::Listener::Listening
                } else if cfg!(feature = "ssh") {
                    absd_fsd::net_status::Listener::Fault
                } else {
                    absd_fsd::net_status::Listener::Absent
                },
                draining: shutdown.is_some()
                    || spawner.configuration.transport_draining(configuration_draining),
            });
        }
        // Sends made later in this pass are reported on the next pass's line.
        if watch.tx_changed(&stack) {
            say!("{TAG} NET TX {}", watch.tx_fields(&stack));
        }
        if watch.disabled() || watch.carrier() != Carrier::Up {
            documents.borrow_mut().step(&mut stack, false);
        }
        // An operator shutdown or reboot already under way ends the
        // generation as requested. A session's request is latched into
        // `shutdown` in the same pass, so the `spawner.requested` term is a
        // redundant guard, kept for safety.
        if watch.disabled() && shutdown.is_none() && spawner.requested.is_none() && absd_runtime::local_terminal_handle() == 0 {
            nic_disabled_fault();
        }
        let now = Instant::now();
        #[cfg(feature = "ssh")]
        {
            class_capacity.borrow_mut().max_connections = config.max_connections;
        }
        // #234 admission: max-connections ordinary + one management socket;
        // a pre-auth connection past its handshake allowance yields to the
        // next arrival, younger ones keep the backlog waiting in order, and
        // only a fully authenticated set of sockets refuses.
        #[cfg(feature = "ssh")]
        while shutdown.is_none() && spawner.requested.is_none() && !watch.disabled() && configuration_listening && spawner.configuration.ssh_admission() {
            let live: Vec<usize> = (0..slots.len()).filter(|&i| slots[i].conn.ended().is_none()).collect();
            let views: Vec<crate::capacity::View> = live.iter().map(|&i| crate::capacity::View { class: slots[i].conn.class(), age: slots[i].conn.age(now), refused: slots[i].conn.capacity_refused() }).collect();
            let decision = crate::capacity::admit(&views, config.max_connections);
            let evict = match decision {
                crate::capacity::Admit::Accept => None,
                crate::capacity::Admit::Evict(view) => Some(live[view]),
                crate::capacity::Admit::Wait => break,
                crate::capacity::Admit::Refuse => {
                    // Give excess peers a readable, bounded transport refusal.
                    crate::admission::refuse_global(&mut stack, listener, config.max_connections, |peer| {
                        eprintln!(
                            "{TAG} GLOBAL REFUSED source={peer:?} limit={} management={} slots={} pool={}",
                            config.max_connections, crate::capacity::MANAGEMENT_SLOTS,
                            slots.len(),
                            spawner.pool.borrow().sessions()
                        );
                    });
                    break;
                }
            };
            let source_victim = std::cell::Cell::new(None);
            let Some((tcp, (source, remote_port))) = crate::admission::accept(&mut stack, listener, |peer| {
                let Some((source, _)) = peer else {
                    say!("{TAG} PREAUTH REFUSED source=unknown reason=no-peer");
                    return false;
                };
                let allowed = conn::preauth_source_has_room(
                    &source,
                    slots.iter().filter(|slot| slot.conn.ended().is_none()).map(|slot| {
                        (&slot.source, slot.conn.is_authenticated())
                    }),
                    PREAUTH_PER_SOURCE,
                );
                if allowed { return true; }
                // #234: the source's own expired pre-auth connection yields.
                let mine: Vec<usize> = (0..slots.len()).filter(|&i| slots[i].source == source && slots[i].conn.ended().is_none() && !slots[i].conn.is_authenticated()).collect();
                let views: Vec<crate::capacity::View> = mine.iter().map(|&i| crate::capacity::View { class: None, age: slots[i].conn.age(now), refused: false }).collect();
                if let Some(view) = crate::capacity::source_victim(&views, PREAUTH_PER_SOURCE) {
                    source_victim.set(Some(mine[view]));
                    return true;
                }
                say!("{TAG} PREAUTH REFUSED source={source:?} reason=source-limit limit={PREAUTH_PER_SOURCE}");
                false
            }) else {
                break;
            };
            // One arrival evicts at most one connection.
            let source_choice = source_victim.take();
            if let Some(victim) = crate::capacity::one_victim(evict, source_choice) {
                let reason = if source_choice == Some(victim) { "source-limit" } else { "capacity" };
                say!("{TAG} PREAUTH EVICTED conn={} allowance_ms={} for={source:?} reason={reason}", crate::management::Managed::id(&slots[victim].conn), crate::capacity::HANDSHAKE_ALLOWANCE.as_millis());
                slots[victim].conn.yield_socket();
            }
            stack
                .disable_transport_timeout(tcp)
                .expect("accepted SSH timeout opt-out");
            info!("sshd: conn {next_id}: from {source:?}:{remote_port}");
            let mut connection=Connection::new(next_id,now);
            connection.configuration_generation(spawner.configuration.active_id);
            connection.admin_keys(admin_keys.clone());
            connection.capacity_ledger(class_capacity.clone());
            slots.push(Slot {
                conn: connection,
                tcp,
                source,
                net_eof: false,
                nagle_off: false,
            });
            next_id += 1;
        }
        // poll() may admit application endpoint requests. Refresh after that
        // owner step so remote config admission does not use its earlier view.
        spawner.configuration_busy=stack.configuration_busy() || !documents.borrow().idle();
        let mut busy = appnet_moved;
        #[cfg(feature = "ssh")]
        for slot in slots.iter_mut() {
            busy |= service(
                slot,
                &mut stack,
                &mut spawner,
                &Identity{host_key:&host.key,authorized:&authorized},
                &config,
                &mut buf,
                now,
            );
        }
        // #234: no-spawn management words, answered across connections.
        #[cfg(feature = "ssh")]
        {
            let census = crate::management::Census {
                max_connections: config.max_connections,
                starts: spawner.starts.borrow().status(now),
                endings: ENDING.with(|list| list.borrow().len()),
            };
            let mut conns: Vec<&mut dyn crate::management::Managed> = slots.iter_mut().map(|slot| &mut slot.conn as &mut dyn crate::management::Managed).collect();
            let starts = spawner.starts.clone();
            busy |= crate::management::serve_with(&mut conns, &census, now, &mut || starts.borrow_mut().rebind(&mut NativeRecovery, Instant::now()));
        }
        busy |= spawner.starts.borrow_mut().maintain(&mut NativeRecovery, Instant::now());
        #[cfg(feature = "ssh")]
        if std::mem::take(&mut spawner.kill_shells) {
            for slot in slots.iter_mut() {
                if let Some(child) = slot.conn.child_mut() {
                    child.kill_without_end();
                }
            }
        }
        // Shutdown/configuration and connection reclamation below may enqueue
        // more roots. Observe only here; drive the cohort after those producers.
        let ending = ENDING.with(|list|!list.borrow().is_empty());
        #[cfg(not(feature = "ssh"))]
        if shutdown.is_none() {
            let transport_target=spawner.configuration.target().and_then(|(id,snapshot)|
                (configuration_draining || etc::parse_network(&snapshot.0[0]) != etc::parse_network(&spawner.configuration.active.0[0])).then_some(id));
            time_service.configuration_transition(&mut stack,transport_target);
            if let Some((target,snapshot))=spawner.configuration.target().map(|(id,s)|(id,s.clone())) {
                if !configuration_draining {
                    if stack.configuration_busy()||!documents.borrow().idle(){
                        if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),"application endpoint busy") {
                            say!("CONFIGURATION activation refused: {}",spawner.configuration.error.as_deref().unwrap_or("application endpoint busy"));
                        }
                    } else {
                        configuration_draining=true;
                    }
                } else if !ending && !stack.configuration_busy() {
                    let network=etc::parse_network(&snapshot.0[0]).expect("owner validated network");
                    let replacement=absd_net::Config{address:network.address.into(),prefix_len:network.prefix_len,gateway:network.gateway.map(Into::into),..stack.config()};
                    let activation = if network.dhcp { stack.enable_dhcp() } else { stack.reconfigure_ipv4(replacement) };
                    match activation {
                        Ok(())=>{
                            configuration_draining=false;
                            spawner.configuration.applied(target);
                            diagnostics=crate::net_diagnostics::Diagnostics::new(boot_id,ledger.seq,true,0);
                            say!("CONFIGURATION observed-active={target} network={}/{}",etc::dotted(network.address),network.prefix_len);
                        }
                        Err(error)=>{
                            if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),&format!("runtime activation failed: {error:?}")) {
                                say!("CONFIGURATION runtime activation failed: {}",spawner.configuration.error.as_deref().unwrap_or("unknown"));
                            }
                        }
                    }
                }
            }
        }
        #[cfg(feature = "ssh")]
        if shutdown.is_none() {
            let transport_target=spawner.configuration.target().and_then(|(id,snapshot)|
                (configuration_draining || spawner.configuration.transport_changes(snapshot)).then_some(id));
            time_service.configuration_transition(&mut stack,transport_target);
            if let Some((target,snapshot))=spawner.configuration.target().map(|(id,s)|(id,s.clone())) {
                if !configuration_draining && configuration_listening && !spawner.configuration.transport_changes(&snapshot) {
                    let settings=etc::parse_remote(&snapshot.0[1]).expect("owner validated sshd");
                    if settings.max_connections!=config.max_connections {
                        // Admission capacity changes the bounded listen backlog,
                        // not already accepted sockets or independent sessions.
                        let replacement=stack.unlisten(listener).and_then(|_|stack.listen(settings.port,crate::capacity::sockets(settings.max_connections).clamp(1,8)));
                        match replacement {
                            Ok(next)=>listener=next,
                            Err(error)=>{
                                configuration_listening=false;
                                if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),&format!("listener policy activation failed: {error:?}")) {
                                    say!("CONFIGURATION runtime activation failed: {}",spawner.configuration.error.as_deref().unwrap_or("unknown"));
                                }
                                continue;
                            }
                        }
                    }
                    install_configuration_settings(&mut config,&mut spawner,&mut authorized,&snapshot);
                    spawner.configuration.applied(target);
                    say!("CONFIGURATION observed-active={target} transport=unchanged active-sessions=retained");
                } else if !configuration_draining {
                    if stack.configuration_busy()||!documents.borrow().idle(){
                        if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),"application endpoint busy") {
                            say!("CONFIGURATION activation refused: {}",spawner.configuration.error.as_deref().unwrap_or("application endpoint busy"));
                            if spawner.configuration.admission_blocked && configuration_listening {
                                let _=stack.unlisten(listener);configuration_listening=false;
                            }
                        }
                    } else {
                        if configuration_listening{let _=stack.unlisten(listener);configuration_listening=false;}
                        let reply_session = spawner.configuration.transport_reply_session(target);
                        #[cfg(feature = "ssh")]
        slots.retain_mut(|slot| {
                            if Some(crate::management::Managed::id(&slot.conn)) == reply_session {
                                slot.conn.begin_configuration_reply_drain();
                                configuration_reply_deadline = Some(Instant::now() + CONFIGURATION_REPLY_GRACE);
                                return true;
                            }
                            slot.conn.end_configuration_transition();
                            let _ = stack.abort(slot.tcp);
                            false
                        });
                        configuration_draining=true;
                    }
                } else if slots.is_empty() && !ending && !stack.configuration_busy() {
                    let network=etc::parse_network(&snapshot.0[0]).expect("owner validated network");
                    let settings=etc::parse_remote(&snapshot.0[1]).expect("owner validated sshd");
                    let replacement=absd_net::Config{address:network.address.into(),prefix_len:network.prefix_len,gateway:network.gateway.map(Into::into),..stack.config()};
                    let activation = if network.dhcp { stack.enable_dhcp() } else { stack.reconfigure_ipv4(replacement) };
                    match activation.and_then(|_|stack.listen(settings.port,crate::capacity::sockets(settings.max_connections).clamp(1,8))) {
                        Ok(next)=>{
                            listener=next;configuration_listening=true;configuration_draining=false;
                            // Report the binding with its new listener, whether or not the address moved.
                            listening_port=settings.port;reported_binding=None;
                            install_configuration_settings(&mut config,&mut spawner,&mut authorized,&snapshot);
                            spawner.configuration.applied(target);
                            diagnostics=crate::net_diagnostics::Diagnostics::new(boot_id,ledger.seq,true,settings.port);
                            say!("CONFIGURATION observed-active={target} network={}/{} port={}",etc::dotted(network.address),network.prefix_len,settings.port);
                        }
                        Err(error)=>{
                            if spawner.configuration.activation_failed(&mut NativeConfigurationStore,absd_runtime::ticks(),&format!("runtime activation failed: {error:?}")) {
                                say!("CONFIGURATION runtime activation failed: {}",spawner.configuration.error.as_deref().unwrap_or("unknown"));
                            }
                        }
                    }
                }
            }
        }
        #[cfg(feature = "ssh")]
        let remote_empty = slots.is_empty();
        #[cfg(not(feature = "ssh"))]
        let remote_empty = true;
        if let (None, Some(request)) = (shutdown, spawner.requested) {
            // Nothing new is accepted; every session is told and its
            // child's input ends.
            #[cfg(feature = "ssh")]
            let _ = stack.unlisten(listener);
            #[cfg(feature = "ssh")]
            let notice = format!(
                "the system is going down for {}; this session ends",
                request.word()
            );
            #[cfg(feature = "ssh")]
            for slot in slots.iter_mut() {
                slot.conn.begin_shutdown(&notice);
            }
            #[cfg(feature = "ssh")]
            say!(
                "{TAG} SHUTDOWN REQUESTED action={} connections={}",
                request.word(),
                slots.len()
            );
            #[cfg(feature = "ssh")]
            {
                ended_by_shutdown = slots.len();
            }
            shutdown = Some((request, now, false));
            busy = true;
        }
        if let Some((request, since, forced)) = shutdown.as_mut() {
            if !*forced && now >= *since + SHUTDOWN_GRACE {
                #[cfg(feature = "ssh")]
                let running = slots.iter_mut().filter_map(|s| s.conn.child_mut()).count();
                #[cfg(feature = "ssh")]
                say!("{TAG} SHUTDOWN GRACE OVER sessions_still_running={running}");
                #[cfg(feature = "ssh")]
                for slot in slots.iter_mut() {
                    slot.conn.force_end();
                }
                *forced = true;
                busy = true;
            }
            if now >= *since + SHUTDOWN_GRACE + SHUTDOWN_CLOSE {
                #[cfg(feature = "ssh")]
                for slot in slots.iter_mut() {
                    slot.conn.end_shutdown();
                }
            }
            // Every connection is closed and every session's child is gone
            // (an `END` still under way holds its slots until then).
            // #225: shutdown fences every application grant (admission is
            // withdrawn above); the generation ends only once none is live.
            if remote_empty && !ending && documents.borrow().idle() && appnet.borrow().idle() {
                let request = *request;
                finish_shutdown(&mut stack, request, ended_by_shutdown, spawner, &boot_id);
            }
        }
        #[cfg(feature = "ssh")]
        slots.retain_mut(|slot| {
            if let Some(deadline) = configuration_reply_deadline {
                match slot.conn.configuration_reply_retirement(Instant::now(), deadline) {
                    conn::ConfigurationReplyRetirement::Wait => return true,
                    conn::ConfigurationReplyRetirement::Graceful => {
                        let _ = stack.close_with_timeout(slot.tcp, CONFIGURATION_CLOSE_MS);
                    }
                    conn::ConfigurationReplyRetirement::Abort => {
                        say!("CONFIGURATION initiating SSH reply did not drain before transport retirement");
                        let _ = stack.abort(slot.tcp);
                    }
                }
                slot.conn.end_configuration_transition();
                configuration_reply_deadline = None;
            } else if slot.conn.ended().is_none() {
                return true;
            } else {
                // FIN follows queued data. The stack acknowledges and
                // discards arriving bytes until close completes.
                let _ = stack.close(slot.tcp);
            }
            if let Some(since) = slot.conn.reclaim_started {
                info!("{TAG} SESSION RECLAIMED children_started={} reclaim_ms={}",
                      spawner.started, crate::foreground::elapsed_ticks(Instant::now(), since));
            } else {
                info!("{TAG} SESSION RECLAIMED children_started={} reclaim_ms=unknown", spawner.started);
            }
            accepted_reclaimed += 1;
            false
        });
        queue_document_ending(&documents,&mut stack);
        let start_moved = spawner.drive_pending();
        let ending=drive_endings(Instant::now());
        let pool_sessions = spawner.pool.borrow().sessions();
        if reported_reclaimed != Some(accepted_reclaimed)
            && remote_empty
            && !ending
            && !spawner.starts.borrow().outstanding()
            && documents.borrow().idle()
            && stack.closing_count() == 0
            && pool_sessions == 0
        {
            report_quiescent_capacity(
                &boot,
                accepted_reclaimed,
                0,
                pool_sessions,
                &stack,
                watch.carrier(),
            );
            reported_reclaimed = Some(accepted_reclaimed);
        }
        // Nothing moved: one bounded wait over the NIC and the pipes that
        // can produce work. A non-NIC wake that produces no work gets one
        // legacy bounded wait next, so an intentionally unread input cannot
        // spin. Synchronous file-server exchanges keep their one-tick cadence.
        #[cfg(feature = "ssh")]
        let remote_children = slots.iter_mut().any(|s| s.conn.child_mut().is_some());
        #[cfg(not(feature = "ssh"))]
        let remote_children = false;
        let children = spawner.tasks.live() || ending || !documents.borrow().idle() || remote_children || local.active();
        if let Some(ticks) = crate::start_owner::pass_wait(busy, start_moved, children, spawner.starts.borrow().outstanding(), absd_net::MAX_WAIT_MS) {
            if crate::owner_readiness::legacy_wait_after_unread(unread_non_nic, busy, start_moved) {
                stack.wait(ticks);
                continue;
            }
            let mut inputs = Vec::new();
            #[cfg(feature = "ssh")]
            for slot in &mut slots {
                if let Some(child) = slot.conn.child_mut() {
                    inputs.extend(child.readiness_handles());
                }
            }
            inputs.extend(local.readiness_handles());
            let selected = crate::owner_readiness::window(&inputs, &mut readiness_cursor);
            non_nic_ready = stack.wait_inputs(&selected, ticks) & !1 != 0;
        }
    }
}

enum LocalLogin {
    Pending,
    Saved(crate::local_auth::Verifier),
}

fn local_descriptor() -> Option<Vec<u8>> {
    if absd_runtime::local_terminal_handle()==0 {return None;}
    use std::io::Read;
    let mut descriptor = Vec::new();
    std::fs::File::open(crate::local_auth::VERIFIER_PATH).ok()?.take(128).read_to_end(&mut descriptor).ok()?;
    Some(descriptor)
}

fn local_verifier() -> Option<LocalLogin> {
    let descriptor = local_descriptor()?;
    if absd_fsd::write_guard::retry_local(&descriptor) {return Some(LocalLogin::Pending);}
    crate::local_auth::Verifier::parse(&descriptor).map(LocalLogin::Saved)
}

fn enroll_local(verifier:crate::local_auth::Verifier)->Option<LocalLogin> {
    use std::io::Write;
    if !matches!(local_verifier(),Some(LocalLogin::Pending)){return None;}
    // Never create, truncate, or retry a partial or uncertain write.
    let mut f=std::fs::OpenOptions::new().write(true).open(crate::local_auth::VERIFIER_PATH).ok()?;
    let bytes=verifier.encode();
    if f.write(&bytes).ok()?!=bytes.len(){return None;}
    f.sync_all().ok()?;
    drop(f);
    match local_verifier()? {
        LocalLogin::Saved(v @ crate::local_auth::Verifier::Passphrase(..)) if v.encode()==bytes=>Some(LocalLogin::Saved(v)),
        _=>None,
    }
}

// Only the private console owner calls this, after proving the current
// password. Compare again inside FSD, including for legacy base64 records.
fn replace_password(
    current: &crate::local_auth::Verifier,
    next: &crate::local_auth::Verifier,
) -> crate::local_console::Publication {
    use crate::local_console::Publication;
    use absd_fsd::proto::{Frame, op};
    let Some(old) = local_descriptor() else {
        return Publication::Unverified;
    };
    if !crate::local_auth::Verifier::parse(&old).is_some_and(|saved| current.matches(&saved)) {
        return Publication::Unverified;
    }
    let bytes = next.encode();
    let frame = Frame::request(op::PASSWD).bytes(&old).bytes(&bytes).finish();
    let Ok((status, payload)) = crate::config_owner::settled_exchange(
        |ticks| absd_runtime::fsd::request_on_within(0, frame, ticks),
        absd_runtime::fsd::reconcile_own_channel,
    ) else {
        return Publication::Unverified;
    };
    Publication::checked_reply(status, &payload, &old, &bytes, local_descriptor)
}

fn local_step(local: &mut crate::local_console::Manager<AbsdChild>, verifier: &mut Option<LocalLogin>, job: &mut Option<crate::local_auth::Derivation>, spawner: &mut ServedOwner) {
    let now = Instant::now();
    if spawner.requested.is_some() {
        if local.end_all(now) { spawner.starts.borrow_mut().local_cancelled(); }
        return;
    }
    let (input, _) = absd_runtime::standard_stream_handles();
    let mut physical = spawner.physical.take();
    use crate::local_auth::{Derivation,Verifier};
    use crate::local_console::Publication;
    if local.changing() {
        // One Manager owns both seats. While changing, neither seat can
        // authenticate, switch, or start another change against the old cache.
        let Some(LocalLogin::Saved(current)) = verifier.as_ref() else {
            if local.end_all(now) { spawner.starts.borrow_mut().local_cancelled(); }
            spawner.physical = physical;
            return;
        };
        let current = current.clone();
        local.password_pass(now, &current, |recovery,next| {
            if recovery {
                use absd_fsd::proto::{Frame, op};
                let Some(old)=local_descriptor() else {return Publication::Unverified};
                if !Verifier::parse(&old).is_some_and(|v|current.matches(&v)){return Publication::Unverified}
                let new=next.map(|v|v.encode()).unwrap_or_default();
                let frame=Frame::request(op::RECOVERY_LOGIN).bytes(&old).bytes(&new).finish();
                return match crate::config_owner::settled_exchange(
                    |ticks|absd_runtime::fsd::request_on_within(0,frame,ticks),
                    absd_runtime::fsd::reconcile_own_channel,
                ){
                    Ok((0,data)) if data.is_empty()=>Publication::Changed,
                    _=>Publication::Unverified,
                }
            }
            let Some(next)=next else {return Publication::Unverified};
            let result = replace_password(&current, &next);
            match result {
                Publication::Changed => *verifier = Some(LocalLogin::Saved(next)),
                Publication::Unchanged => {}
                Publication::Unverified => *verifier = None,
            }
            result
        }, spawner, &mut LocalConsole(input, physical.as_mut()));
        spawner.physical = physical;
        return;
    }
    local.pass(now, |token| {
        if let Some(input) = token {
            let salt = match verifier.as_ref() {
                Some(LocalLogin::Saved(v @ Verifier::Token(_))) => return Some(v.verify_token(input)),
                Some(LocalLogin::Saved(Verifier::Passphrase(salt,_))) => *salt,
                Some(LocalLogin::Pending) => {
                    let mut salt=[0;16];
                    if getrandom::fill(&mut salt).is_err() { return Some(false); }
                    salt
                }
                None => return Some(false),
            };
            *job = Derivation::start(input,salt);
        }
        let Some(work) = job.as_mut() else {return Some(false)};
        let result = work.step()?;
        *job = None;
        Some(match verifier {
            Some(LocalLogin::Saved(v)) => v.matches(&result),
            Some(LocalLogin::Pending) => {
                *verifier=enroll_local(result);
                verifier.is_some()
            }
            None => false,
        })
    }, spawner, &mut LocalConsole(input, physical.as_mut()));
    spawner.physical = physical;
}

/// The raw-input queue and the local terminal, each bounded to one tick.
struct LocalConsole<'a>(u64, Option<&'a mut PhysicalSeat>);
impl crate::local_console::Console for LocalConsole<'_> {
    fn physical_seat(&mut self) -> Option<&mut dyn crate::foreground::PhysicalSeat> {
        self.1.as_deref_mut().filter(|seat| seat.requests != 0)
            .map(|seat| seat as &mut dyn crate::foreground::PhysicalSeat)
    }
    fn info(&mut self) -> Result<[u64; 4], i64> {
        absd_runtime::fsd::pipe_info(self.0)
    }
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, i64> {
        absd_runtime::read_within(self.0, bytes, 1)
    }
    fn write(&mut self, bytes: &[u8]) -> usize {
        absd_runtime::write_within(absd_runtime::local_terminal_handle(), bytes, 1).unwrap_or(0)
    }
}

struct PhysicalSeat {
    requests: u64,
    events: u64,
    active: bool,
}

impl PhysicalSeat {
    fn from_startup() -> Option<Self> {
        let (requests, events) = absd_runtime::graphics::physical_channel()?;
        Some(Self { requests, events, active: false })
    }

    fn fail(&mut self) {
        for handle in [&mut self.requests, &mut self.events] {
            let current = std::mem::take(handle);
            if current != 0 { let _ = absd_runtime::close(current); }
        }
    }

    fn orderly_close(self) {
        // Init accepts this terminal request only after the seat is retired.
        // On refusal or transport loss its normal EOF handling reports distress.
        if self.requests != 0 && !self.active {
            let _ = absd_runtime::write_within(self.requests, &[3], 1);
        }
    }

    fn frame(&mut self, ticks: u64) -> Result<[u8; 4], ()> {
        let mut frame = [0; 4];
        if absd_runtime::read_within(self.events, &mut frame, ticks) == Ok(4) {
            Ok(frame)
        } else {
            self.fail();
            Err(())
        }
    }

    fn change(&mut self, request: u8) -> Result<u8, ()> {
        if absd_runtime::write_within(self.requests, &[request], 1) != Ok(1) {
            self.fail();
            return Err(());
        }
        // At most a pipe of pre-retirement edges precedes its acknowledgement.
        let deadline = absd_runtime::ticks().saturating_add(5_000);
        while absd_runtime::ticks() < deadline {
            let frame = self.frame(deadline.saturating_sub(absd_runtime::ticks()).max(1))?;
            match frame {
                [1 | 2, 0, 0, 0] if request == 1 => return Ok(frame[0]),
                [3, 0, 0, 0] if request == 2 => return Ok(3),
                [4..=6, ..] if request == 2 => {}
                _ => break,
            }
        }
        self.fail();
        Err(())
    }
}

impl crate::foreground::PhysicalSeat for PhysicalSeat {
    fn acquire(&mut self) -> Result<bool, ()> {
        self.active = self.change(1)? == 1;
        Ok(self.active)
    }

    fn retire(&mut self) -> Result<(), ()> {
        self.change(2)?;
        self.active = false;
        Ok(())
    }

    fn active(&self) -> bool { self.active }

    fn edge(&mut self) -> Result<Option<[u8; 4]>, ()> {
        let [available, _, _, writers] = absd_runtime::fsd::pipe_info(self.events).map_err(|_| ())?;
        if available == 0 && writers != 0 {
            return Ok(None);
        }
        match self.frame(1)? {
            [kind @ (4 | 5), low, high, modifiers] => Ok(Some([u8::from(kind == 4), low, high, modifiers])),
            _ => Err(()),
        }
    }
}

/// Same shell/session authority and cleanup as SSH, with no network dependency.
/// Called after control-channel validation when the NIC cannot start.
pub fn run_local_only(config: Config, slots: usize, offline: bool) -> ! {
    let boot = absd_runtime::boot_id().unwrap_or_else(|e| fatal(&format!("boot identity: {e}")));
    let boot: String = boot.iter().map(|b| format!("{b:02x}")).collect();
    let boot_id = boot.as_bytes().try_into().unwrap();
    let ledger = recovery_ledger(&boot_id).unwrap_or_else(|e| fatal(&e));
    write_fact(absd_fsd::recovery::SERVED_READY, &boot_id, None).unwrap_or_else(|e| fatal(&format!("local ready: {e}")));
    let mut verifier = local_verifier();
    let mut derivation = None;
    let mut local = crate::local_console::Manager::new(verifier.is_some());
    local.login_mode(matches!(verifier,Some(LocalLogin::Pending)), matches!(verifier,Some(LocalLogin::Saved(crate::local_auth::Verifier::Passphrase(..)))));
    if absd_runtime::local_terminal_handle() != 0 {
        local.set_cell_size(absd_runtime::terminal::console_size());
    }
    if config.safe_mode {
        local.announce_safe_mode();
    } else if offline {
        local.announce_offline();
    }
    let mut spawner = ServedOwner {
        #[cfg(feature="ssh")]
        enrollment: Default::default(),
        #[cfg(feature="ssh")]
        enroll_address: None,
        network: crate::network::Network::local_only(offline, absd_runtime::nic::handle() != 0),
        starts: Rc::default(),
        sessions: absd_fsd::session::Owner::new(Some(absd_fsd::generation::Generation { boot: boot_id, service: 1, number: 1 })),
        documents: Rc::new(RefCell::new(crate::document::native::Issuer::default())),
        appnet: Rc::new(RefCell::new(AppnetIssuer::new(false, crate::appnet_session::getrandom_entropy))),
        config: config.clone(), configuration: configuration_owner(&config,true), configuration_busy: true, started: 0, attempted: 0,
        pool: Rc::new(RefCell::new(Pool::new(slots, true, config.max_connections))),
        requested: None, kill_shells: false, fault_at_end: false,
        #[cfg(feature="ssh")]
        offers: offers::Offers::default(),
        tasks: task::Supervisor::new(),
        service: ServiceRelay::new(), physical: PhysicalSeat::from_startup(),
    };
    // Same ordered stream as LOCAL READY (see the networked readiness path).
    #[cfg(feature = "ssh")]
    info!("SSH RECOVERY streak={}", ledger.streak);
    info!("SERVED RECOVERY streak={}", ledger.streak);
    #[cfg(feature = "ssh")]
    info!("LOCAL READY boot={boot} enrolled={}", u8::from(matches!(verifier,Some(LocalLogin::Saved(_)))));
    info!("{}", crate::readiness::served_ready_line(&boot, crate::readiness::Listener::None, crate::readiness::Network::NoLink, matches!(verifier,Some(LocalLogin::Saved(_))), 0));
    let mut button = crate::power_button::Button::default();
    let mut button_cursor = absd_runtime::kernel_log::Cursor::new();
    loop {
        absd_runtime::liveness_beat();
        platform_button(&mut button, &mut button_cursor, &mut spawner);
        spawner.step_tasks();
        spawner.configuration.tick(&mut NativeConfigurationStore,absd_runtime::ticks());
        local_step(&mut local, &mut verifier, &mut derivation, &mut spawner);
        drive_endings(Instant::now());
        if let Some(request) = spawner.requested {
            if local.end_all(Instant::now()) { spawner.starts.borrow_mut().local_cancelled(); }
            while drive_endings(Instant::now()) { absd_runtime::sleep_ticks(1); }
            let _ = write_fact(absd_fsd::recovery::SERVED_END, &boot_id, Some(request.word()));
            if let Some(physical) = spawner.physical.take() { physical.orderly_close(); }
            std::process::exit(match request { MachineRequest::Halt => 0, MachineRequest::Restart => SERVED_WORKER_RESTART_STATUS });
        }
        absd_runtime::sleep_ticks(1);
    }
}

/// Bounded reads on the existing grant, before admission. This uses exactly
/// the same owner method as an authenticated operator's machine request.
fn platform_button(button: &mut crate::power_button::Button,
    cursor: &mut absd_runtime::kernel_log::Cursor, spawner: &mut ServedOwner) {
    for _ in 0..16 {
        let Ok(read) = absd_runtime::kernel_log::read(cursor) else { break; };
        let Some(record) = read.record else { break; };
        button.observe(record.source(), record.flags, record.text(), || {
            let accepted = spawner.machine_request(MachineRequest::Halt).is_ok();
            say!("SSH POWER BUTTON request=halt accepted={accepted}");
        });
    }
}

/// A session child's end, with the kernel's fault facts when it faulted.
pub(crate) fn session_exit(status: std::process::ExitStatus) -> Exit {
    use std::os::absd::process::ExitStatusExt;
    conn::exit_of(
        status.code(),
        status.fault().map(|fault| crate::fault::Fault {
            vector: fault.vector(),
            address: fault.address(),
            error: fault.error_code(),
            pc: fault.pc(),
        }),
    )
}
