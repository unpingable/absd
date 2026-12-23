// The ABSD body of `absd-fsd` (see `fsd_main.rs`).

use absd_fs::{Error, Fs, Kind, OpenFlags};
use absd_fsd::log::{self as logfile, LogFile};
use absd_fsd::proto::{self, Mount};
use absd_fsd::recovery;
use absd_fsd::{readiness, slow, write_guard};
use absd_fsd::lease_service::{Reserve, reserve_reply};
use absd_fsd::{CONTROL, CommitWork, Event, Inbox, PipeState, Server, Taken};
use absd_fs::{CycleKind, Step};
use absd_runtime::fsd::pipe_info;
use absd_runtime::storage::{self, RegionDevice};

mod service_journal;
mod fsd_leases;

#[cfg(feature = "ssh")]
const SEED_PATH: &[u8] = b"/ssh/host_ed25519_seed";
#[cfg(feature = "ssh")]
const SEED_STAGING: &[u8] = b"/ssh/host_ed25519_seed.new";
const ERROR_TIMEOUT: i64 = -110;
/// The read unit of the management paths (a bind's discard, a withdrawn
/// row's bounded drain, the standby's REBIND probe). The serving turn moves
/// `readiness::TRANSFER_BYTES` at a time instead.
const MAX_TRANSFER: usize = 256;
const _: () = assert!(readiness::TRANSFER_BYTES <= absd_runtime::pipe_ready::MAX_BYTES);
/// Mirror the kernel's `absd_abi::program::FSD_ENTRY_UNFENCED_STATUS` and
/// `FSD_ENTRY_STATE_REFUSED_STATUS`: the exit statuses of a refused writable
/// entry, so init's local maintenance banner names the refusal rather than
/// the worker that lost its server. Other fatal exits keep status 3.
const ENTRY_UNFENCED_STATUS: i32 = 93;
const ENTRY_STATE_REFUSED_STATUS: i32 = 92;

fn fatal(message: &str) -> ! {
    crate::stderr_line::line(format!("FSD FAILED {message}"));
    std::process::exit(3);
}

/// `/var/log/fsd`: the server's own lines, written into its own
/// filesystem (`absd_fsd::log` has the bound). Every line also goes to the
/// console as before.
struct Log {
    file: LogFile,
}

impl Log {
    fn say(&mut self, server: &mut Server<RegionDevice>, text: &str) {
        println!("{text}");
        self.write(server, text);
    }

    /// Into the file only (a line already on the console).
    fn write(&mut self, server: &mut Server<RegionDevice>, text: &str) {
        let wall = absd_runtime::wall_clock_seconds().ok();
        let line = logfile::line(wall, "fsd", text);
        server.fs.set_clock(wall);
        if self.file.append(&mut server.fs, wall, &line).is_ok() {
            server.note_write(absd_runtime::ticks());
        }
    }
}

/// Software civil seconds for `mtime`; `None` when the kernel has no time.
fn wall_clock() -> Option<u64> {
    absd_runtime::wall_clock_seconds().ok()
}

fn refresh_civil_clock(server:&mut Server<RegionDevice>,ticks:u64) {
    match absd_runtime::civil_clock::info() {
        Ok(info)=>{
            let seconds=info.unix_ns.map(|ns|ns/1_000_000_000);
            if seconds.is_some(){server.observe_clock_generation(info.generation);}else{server.forget_clock();}
            server.clock(ticks,||seconds);
        },
        // Old kernel: preserve its original bounded raw RTC read behavior.
        Err(-38)=>server.clock(ticks,wall_clock),
        Err(_)=>{server.forget_clock();server.clock(ticks,||None);},
    }
}

fn ensure_dir(fs: &mut Fs<RegionDevice>, path: &[u8]) -> Result<(), Error> {
    match fs.stat(path) {
        Ok(attr) if attr.kind == Kind::Dir => Ok(()),
        Ok(_) => Err(Error::NotDir),
        Err(Error::NotFound) => fs.mkdir(path),
        Err(error) => Err(error),
    }
}

/// Loads, or creates, the host key seed. Creation: `.new` create-new, the
/// seed, sync, rename over the seed (a commit), as sshd did before.
#[cfg(feature = "ssh")]
fn host_key(fs: &mut Fs<RegionDevice>, regenerate: bool) -> Result<&'static str, String> {
    ensure_dir(fs, b"/ssh").map_err(|e| format!("/ssh: {e:?}"))?;
    if !regenerate {
        match fs.stat(SEED_PATH) {
            Ok(attr) if attr.kind == Kind::File && attr.size == 32 => return Ok("PRESENT"),
            Ok(attr) => return Err(format!("host key seed is {} bytes, not 32", attr.size)),
            Err(Error::NotFound) => {}
            Err(error) => return Err(format!("host key: {error:?}")),
        }
    }
    let mut seed = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut seed) {
        // Only an absent initial key can wait. Never serve a clone under
        // its predecessor's identity if explicit regeneration fails.
        if regenerate {
            return Err(format!("entropy: {e}"));
        }
        return Ok("DEFERRED entropy unavailable");
    }
    match fs.unlink(SEED_STAGING) {
        Ok(()) | Err(Error::NotFound) => {}
        Err(error) => return Err(format!("staging: {error:?}")),
    }
    let flags = OpenFlags { read: false, write: true, create: false, create_new: true, truncate: false };
    let handle = fs.open(SEED_STAGING, flags).map_err(|e| format!("create: {e:?}"))?;
    fs.write_at(handle, 0, &seed).map_err(|e| format!("write: {e:?}"))?;
    fs.sync().map_err(|e| format!("sync: {e:?}"))?;
    fs.close(handle).map_err(|e| format!("close: {e:?}"))?;
    fs.rename(SEED_STAGING, SEED_PATH, false).map_err(|e| format!("install: {e:?}"))?;
    Ok("GENERATED")
}

struct Io {
    request: u64,
    reply: u64,
    /// What the request pipe delivered so far (`absd_fsd::inbox`: the
    /// framing decision and the release-versus-bind rule live there).
    inbox: Inbox,
    output: Vec<u8>,
    sent: usize,
    quiet: readiness::Quiet,
    request_ended: bool,
    /// Frames are delimited in both directions (`absd_fsd::delimit`): the
    /// logger's channel, which init hands to every logd generation in turn.
    delimited: Option<absd_fsd::delimit::Requests>,
    /// The last idle wait spent on this reply moved nothing (`readiness::drain_wait`).
    reply_stalled: bool,
}

impl Io {
    fn new(request:u64,reply:u64)->Self{Self{request,reply,inbox:Inbox::new(),output:Vec::new(),sent:0,quiet:readiness::Quiet::default(),request_ended:false,delimited:None,reply_stalled:false}}
    fn pending(&self) -> bool {
        self.sent < self.output.len()
    }
}

fn state(io: &Io) -> Option<PipeState> {
    let request = pipe_info(io.request).ok()?;
    let reply = pipe_info(io.reply).ok()?;
    Some(PipeState {
        // Bytes read but not yet taken count as waiting too: a request
        // read halfway is work the binding checks must not let a bind
        // discard.
        request_available: request[0] + io.inbox.len() as u64,
        request_writers: request[3],
        reply_available: reply[0],
        reply_readers: reply[2],
    })
}

/// Records a CONTROL reply in its transport's dispatch record once the
/// reply is final: at dispatch when it is answered at once, or when a
/// reply split commit held for a cycle is released. A successful lease
/// reserve's observation names the root constructor, which must be the PID
/// CONTROL's frames carry (contract 3.4); a mismatch fences the primary.
fn record_control(transport:&mut Option<absd_fsd::control::Control>,events:&mut Vec<Event>,op:u8,reply:&[u8]){
    let Some(t)=transport.as_mut() else{return};
    let Some((_,seq))=reply.get(..proto::HEADER).and_then(proto::parse_header) else{return};
    if matches!(op,proto::op::LEASE_CHILD|proto::op::LEASE_ROOT){
        let mut reader=proto::Reader(reply.get(proto::HEADER..reply.len().saturating_sub(proto::TRAILER)).unwrap_or(&[]));
        if reader.i64()==Some(0) && let Ok(observation)=absd_fsd::lease_status::LeaseStatus::from_bytes(reader.rest())
            && !t.confirm_constructor(observation.target().words()[0]) {
            events.push(Event::ControlFenced{generation:t.primary_gen(),reason:absd_fsd::control::Fence::Identity.name()});
        }
    }
    t.record(seq,reply);
}

/// File data blocks the serving file server keeps for re-reads
/// (`absd_fs::Fs::set_read_cache`), least recently used first out, and the
/// window it reads ahead of a small sequential reader
/// (`absd_fs::Fs::set_read_ahead`), whose buffer is that many blocks of
/// heap. Together 1,024 blocks: 4 MiB, an eighth of the 32 MiB service
/// heap, the same as the cache alone took before read-ahead.
/// Program images and headers are read again and again; each cached block
/// saves one device command. Finalize, enrollment and the read-only
/// assessments mount without either.
const READ_AHEAD_BLOCKS: usize = absd_fs::MAX_READ_AHEAD_BLOCKS;
const READ_CACHE_BLOCKS: usize = 1024 - READ_AHEAD_BLOCKS;

/// Longest run of ticks one channel is served back to back before the
/// others are looked at (each idle one costs at most a tick).
const HOT_TICKS: u64 = 10;

/// Console only, like `FSD DERIVE`: a slow-request line never writes the
/// filesystem, so reporting one cannot itself make the server slow.
fn slow_record(line: &str) {
    println!("{line}");
}

/// Local VM controls a qualification boot sets on the command line; a
/// normal boot sets neither, and neither adds a protocol operation.
#[derive(Clone, Copy)]
struct QualificationControls {
    /// `--qualification-exit-on-notice`: exit on the NOTICE
    /// `FSD QUALIFICATION EXIT`.
    exit_on_notice: bool,
    /// `--qualification-hang-on-notice`: spin on the NOTICE
    /// `FSD QUALIFICATION HANG`.
    hang_on_notice: bool,
}

fn report(server: &mut Server<RegionDevice>, log: &mut Log, events: Vec<Event>, qualification: QualificationControls) {
    // Session-chosen paths: the whole list is console text
    // (absd_fsd::console_text), the last field of its line.
    let list = |mounts: &[Mount]| {
        let joined = mounts
            .iter()
            .map(|m| [&m.path[..], if m.writable { &b":rw"[..] } else { &b":ro"[..] }].concat())
            .collect::<Vec<_>>()
            .join(&b","[..]);
        absd_fsd::console_text::render(&joined)
    };
    for event in events {
        let text = match event {
            Event::Bound { slot, spares, mounts } => {
                format!("FSD BIND slot={slot} spares={spares:?} mounts={}", list(&mounts))
            }
            Event::BindRefused { slot, status } => format!("FSD BIND REFUSED slot={slot} status={status}"),
            // Not a leak: the released slot's last request is still to be
            // read and refused, or its refusal drained. The matrices count
            // REFUSED as a leftover holder and this line as a retry.
            Event::BindDeferred { slot } => format!("FSD BIND DEFERRED slot={slot}"),
            Event::Released { slot, closed, scratch } => {
                let (bound, opens, draining) = server.capacity();
                format!(
                    "FSD RELEASE slot={slot} closed={closed} scratch_removed={scratch} fs_objects={} bound={bound} opens={opens} draining={draining}",
                    server.fs.object_count()
                )
            }
            // One per command a shell starts: the console only, so that
            // a command's start never writes the filesystem.
            Event::Derived { spare, owner, mounts } => {
                println!("FSD DERIVE spare={spare} owner={owner} mounts={}", list(&mounts));
                continue;
            }
            Event::DeriveRefused { owner, status } => format!("FSD DERIVE REFUSED owner={owner} status={status}"),
            // `effect op= authority= event=` (absd_fsd::effects): the console,
            // and so the kernel log as service.fsd, and /var/log/fsd.
            Event::Effect(record) => format!("{record}"),
            Event::ControlFenced { generation, reason } => format!("FSD CONTROL FENCED gen={generation} reason={reason}"),
            Event::Rebound { old, new, executed_through, not_executed, partial, opens } => format!(
                "FSD REBIND old={old} new={new} executed_through={executed_through} not_executed={not_executed} partial={partial} opens={opens}"),
            Event::StandbyRefused { generation } => format!("FSD STANDBY REFUSED gen={generation}"),
            Event::Recycled { generation } => format!("FSD RECYCLE standby={generation}"),
            Event::RebindBusy { undispatched } => format!("FSD REBIND BUSY undispatched={undispatched}"),
            // sshd's line for the console: sshd has none of its own, and
            // logs the line itself (/var/log/sshd).
            Event::Notice(text) => {
                if qualification.exit_on_notice && text.as_slice() == b"FSD QUALIFICATION EXIT" {
                    // Local VM control: retire the file server while sshd is
                    // waiting for the NOTICE reply. Normal boots never set
                    // the flag, and no protocol operation is added.
                    println!("FSD QUALIFICATION EXIT status=7");
                    std::process::exit(7);
                }
                if qualification.hang_on_notice && text.as_slice() == b"FSD QUALIFICATION HANG" {
                    // Local VM control: stop making progress while sshd is
                    // waiting for the NOTICE reply. The spin is in user
                    // mode, so the process stays live and runnable and
                    // never beats its liveness cell again: init's liveness
                    // judgment, not a process exit, has to end it (kernel
                    // docs/service-lifecycle-20261008/LIVENESS.md). Normal
                    // boots never set the flag.
                    println!("FSD QUALIFICATION HANG kind=spin");
                    loop {
                        std::hint::spin_loop();
                    }
                }
                // Never a line in a kernel record's or init frame's form,
                // nor a piece of one (absd_fsd::console_text).
                println!("{}", absd_fsd::console_text::notice_line(&text));
                continue;
            }
        };
        log.say(server, &text);
    }
}

/// Direct console record at a settled dispatcher boundary. The two fixed
/// rotated logs may first appear during churn; no other object growth is
/// exempted from the capacity comparison.
fn report_capacity(server: &Server<RegionDevice>, boot: &str) {
    let settled_releases = server.settled();
    let mut rotated_logs = 0usize;
    for path in [&b"/var/log/fsd.0"[..], absd_fsd::journal::WORKER_LOG_ROTATED] {
        match server.fs.stat(path) {
            Ok(_) => rotated_logs += 1,
            Err(Error::NotFound) => {}
            Err(error) => fatal(&format!("capacity stat {}: {error:?}", String::from_utf8_lossy(path))),
        }
    }
    let (bound, opens, draining) = server.capacity();
    let heap_free_pages = absd_runtime::heap_free_pooled_pages();
    // Sample outside println: never log while holding the allocator guard.
    println!(
        "FSD CAPACITY boot={boot} settled_releases={settled_releases} fs_objects={} rotated_logs={rotated_logs} bound={bound} opens={opens} logger_opens={} draining={draining} heap_pages_peak={} heap_free_pages={heap_free_pages}",
        server.fs.object_count(),
        server.logger_opens(),
        absd_runtime::heap_mapped_pages(),
    );
}

/// Idle commits this generation timed (`FSD STATS`): how many, their
/// ticks in all, and the slowest. Commits made inside a request (namespace
/// operations, a client's sync or commit) are counted by `WriteStats` but
/// not timed here.
#[derive(Default)]
struct IdleCommits {
    count: u64,
    ticks: u64,
    max: u64,
}

/// Direct console record of what the filesystem costs this process
/// (docs/storage-sizing-20261102): the heap now and its true high-water
/// mark (`heap_peak_pages`, unlike CAPACITY's sampled `heap_pages_peak`),
/// commit totals since mount (`WriteStats`), and the block counts. At
/// `stop` it adds the idle commits' timing and the final commit's, in PIT
/// ticks (about 1 ms); at `ready` nothing has been timed, so it says
/// `timing=none`. Console only, so it writes nothing.
fn report_stats(server: &Server<RegionDevice>, phase: &str, timing: Option<(&IdleCommits, u64)>) {
    let stats = server.fs.write_stats();
    let heap_free_pages = absd_runtime::heap_free_pooled_pages();
    let timing = match timing {
        Some((idle, last)) => format!(
            "idle_commits={} idle_commit_ticks_total={} idle_commit_ticks_max={} final_commit_ticks={last}",
            idle.count, idle.ticks, idle.max
        ),
        None => String::from("timing=none"),
    };
    println!(
        "FSD STATS phase={phase} heap_pages={} heap_peak_pages={} heap_free_pages={heap_free_pages} commits={} image_bytes={} superblock_sectors={} {timing} data_blocks={} free_blocks={} fs_objects={}",
        absd_runtime::heap_mapped_pages(),
        absd_runtime::heap_mapped_pages_peak(),
        stats.commits,
        stats.image_bytes,
        stats.superblock_sectors,
        server.fs.geometry().data_blocks,
        server.fs.free_blocks(),
        server.fs.object_count(),
    );
}

/// A new binding: discards what an earlier holder left, our buffers and
/// the bytes still waiting in the request pipe. Only a bind asks for this
/// (`server.resets`); a release discards nothing, and the loop goes on
/// reading the released channel until whatever its session left has gone.
/// A channel dropped something its client sent; the server serves on.
fn channel_dropped(channel: usize, text: &str) {
    crate::stderr_line::line(format!("FSD CHANNEL DROPPED channel={channel} {text}"));
}

fn reset(io: &mut Io) {
    io.inbox.discard();
    io.output.clear();
    io.sent = 0;
    io.quiet.reset();
    io.request_ended = false;
    let mut chunk = [0u8; MAX_TRANSFER];
    while let Ok([available, ..]) = pipe_info(io.request) {
        if available == 0 {
            break;
        }
        let take = (available as usize).min(MAX_TRANSFER);
        if absd_runtime::pipe_ready::read(io.request, &mut chunk[..take]).unwrap_or(0) == 0 {
            break;
        }
    }
}

/// Finalize mode (`--finalize`): started by init after an orderly end
/// completed (file server reaped with status 0, every orphan drained,
/// worker stream clean), with the block handle and no channels, to leave
/// init's verdict for the next generation's recovery ledger
/// (absd_fsd::recovery::SERVED_COMPLETED). After a bounded diagnostic drain,
/// the fact is committed before exit 0; no client is served. Any failure exits 3
/// so the streak stays (conservative).
fn finalize(bounded: bool) -> ! {
    if !absd_runtime::has_block_device() {
        println!("FSD FINALIZE FAILED no block handle");
        std::process::exit(3);
    }
    let boot = absd_runtime::boot_id().unwrap_or_else(|code| {
        println!("FSD FINALIZE FAILED boot identity: {code}");
        std::process::exit(3);
    });
    let hex = boot.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let boot_id: recovery::Boot = hex.as_bytes().try_into().expect("32 hex digits");
    let (_, reader) = storage::mount_read_only_authority()
        .unwrap_or_else(|error| fatal(&format!("finalize read-only mount: {error:?}")));
    let mut fs = storage::take_mounted().unwrap_or_else(|| fatal("finalize read-only mount vanished"));
    write_guard::assess_finalization(&mut fs, &boot_id, bounded)
        .unwrap_or_else(|error| fatal(&format!("finalize state: {error:?}")));
    drop(fs);
    absd_runtime::close(reader).unwrap_or_else(|code| fatal(&format!("finalize reader close: {code}")));
    storage::mount(false, true).unwrap_or_else(|error| fatal(&format!("finalize mount: {error:?}")));
    let mut fs = storage::take_mounted().unwrap_or_else(|| fatal("finalize mount vanished"));
    let mut journal = service_journal::Collector::new(&mut fs, boot_id);
    journal.drain(&mut fs);
    match write_guard::finish(&mut fs, &boot_id, bounded) {
        Ok(()) => {
            println!("FSD FINALIZED boot={hex}");
            std::process::exit(0);
        }
        Err(e) => {
            println!("FSD FINALIZE FAILED {e:?}");
            std::process::exit(3);
        }
    }
}

// Keep the diagnostic line for operators. Status 92 keeps the local
// explanation visible and never offers inspection of an unverified view.
// A failure after the writer opened may already have had disk effects.
fn storage_entry_failed(message: &str) -> ! {
    crate::stderr_line::line(format!("FSD FAILED {message}"));
    crate::stderr_line::line("ABSD could not start this disk safely. Keep the disk offline and get help copying your files. Do not reinstall.".into());
    std::process::exit(ENTRY_STATE_REFUSED_STATUS);
}

/// Every file-server generation assesses the durable entry guard and
/// history through a read-only block duplicate. An unclean or unknown
/// state refuses before any write or flush (docs/WRITABLE-ENTRY.md).
/// A served refusal is pre-ready and never resets the machine. This is
/// the one entry that may be admitted by an operator's resume record
/// (`Resume::Allowed`, docs/WRITABLE-ENTRY.md "Operator-authorized
/// resume"); the finalizer, enrollment and bounded updates never are.
fn refuse_unfenced_recovery(mode: write_guard::Resume) -> (write_guard::Admission, Vec<u8>) {
    let reader = match storage::mount_read_only_authority() {
        Ok((_, reader)) => reader,
        Err(e) => storage_entry_failed(&format!("read-only mount: {e:?}")),
    };
    let mut fs = storage::take_mounted().unwrap_or_else(|| storage_entry_failed("read-only mount vanished"));
    let admission = write_guard::assess(&mut fs, mode).unwrap_or_else(|refusal| {
        let status = match refusal {
            recovery::Refusal::Unfenced(previous) => {
                println!("RECOVERY WRITABLE REFUSED reason=storage_fence previous={} fence=none", previous.name());
                println!("Earlier writes may still reach this disk. Keep it offline for recovery. Do not reinstall.");
                ENTRY_UNFENCED_STATUS
            }
            recovery::Refusal::Storage(e) => {
                println!("RECOVERY STATE REFUSED reason=storage error={e:?}");
                ENTRY_STATE_REFUSED_STATUS
            }
            other => {
                println!("RECOVERY STATE REFUSED reason={}", other.reason());
                ENTRY_STATE_REFUSED_STATUS
            }
        };
        if status == ENTRY_STATE_REFUSED_STATUS {
            println!("ABSD could not verify the disk recovery records. Keep the disk offline and get help copying your files.");
        }
        std::process::exit(status);
    });
    let release =
        absd_fsd::release::select(&mut fs, &absd_release::compiled()).unwrap_or_else(|refusal| {
            println!("RELEASE REFUSED reason={}", refusal.reason());
            std::process::exit(3);
        });
    drop(fs);
    absd_runtime::close(reader).unwrap_or_else(|code| storage_entry_failed(&format!("read-only handle close: {code}")));
    (admission, release)
}

// A separate init invocation with no session channels. Even with a write
// grant we inspect a read-only mount first, and recheck after authentication.
fn repair_profile(apply: bool) -> ! {
    use std::io::Read;
    use absd_fsd::repair;
    let (_, reader) = storage::mount_read_only_authority()
        .unwrap_or_else(|_| fatal("Cannot inspect installation"));
    let mut fs = storage::take_mounted().unwrap_or_else(|| fatal("Missing rescue mount"));
    let release = absd_fsd::release::select(&mut fs, &absd_release::compiled())
        .unwrap_or_else(|_|fatal("Use rescue media matching the installed release"));
    let checked = repair::inspect(&mut fs).unwrap_or_else(|reason|fatal(reason));
    println!("Rescue release {}. Operator profile {} bytes.",String::from_utf8_lossy(&release),checked.bytes());
    if !apply {std::process::exit(0)}
    let verifier=absd_served_core::local_auth::Verifier::parse(checked.verifier())
        .filter(|v|v.password()).unwrap_or_else(||fatal("Recovery unavailable"));
    let mut input=[0u8;129];
    let mut n=0;
    while n<input.len(){
        match std::io::stdin().read(&mut input[n..]) {
            Ok(0)=>break,
            Ok(used)=>n+=used,
            Err(_)=>{input.fill(0);std::process::exit(43)}
        }
    }
    let authorized=n<=128 && verifier.verify(&input[..n]);
    input.fill(0);
    if !authorized {std::process::exit(43)}
    drop(fs);
    absd_runtime::close(reader).unwrap_or_else(|_|fatal("Cannot close rescue reader"));
    storage::mount(false,true).unwrap_or_else(|_|fatal("Cannot open rescue writer"));
    let mut writer=storage::take_mounted().unwrap_or_else(||fatal("Missing rescue writer"));
    repair::set_aside(&mut writer,checked).unwrap_or_else(|reason|fatal(reason));
    std::process::exit(0);
}

fn main() {
    link_anchor();
    if std::env::args().len()==2 {
        match std::env::args().nth(1).as_deref() {
            Some("--inspect-profile")=>repair_profile(false),
            Some("--repair-profile")=>repair_profile(true),
            _=>{}
        }
    }
    if std::env::args().any(|arg| arg == "--local-read-only") {
        readonly::run();
    }
    // A separate init child with a read-only block grant. It exits before
    // the operator decides, without serving or holding any writer.
    if std::env::args().any(|arg| arg == "--check-local") {
        let (_, reader) = storage::mount_read_only_authority()
            .unwrap_or_else(|e| fatal(&format!("check mount: {e:?}")));
        let mut fs = storage::take_mounted().unwrap_or_else(|| fatal("check mount vanished"));
        let dirty = write_guard::state(&mut fs)==Ok(write_guard::State::Dirty);
        let entry = write_guard::check_local(&mut fs)
            .unwrap_or_else(|e| fatal(&format!("check guard: {e:?}")));
        println!("LOCAL CHECK fs_seq={} previous={} dirty={dirty}",fs.sequence(),entry.previous.name());
        drop(fs);
        absd_runtime::close(reader).unwrap_or_else(|_|fatal("check reader close"));
        std::process::exit(if entry.needs_confirmation() { 42 } else { 0 });
    }
    if std::env::args().any(|arg| arg == "--finalize") {
        finalize(false);
    }
    if std::env::args().any(|arg| arg == "--finalize-bounded") {
        finalize(true);
    }
    // Init installs this noncopyable capability directly in this exact FSD
    // child before startup delivery. The argument names that existing object.
    let issuer = absd_runtime::fsd_escrow::startup_issuer(std::env::args())
        .and_then(|handle| handle.map(absd_runtime::fsd_escrow::Issuer::open).transpose())
        .unwrap_or_else(|code| fatal(&format!("issuer bootstrap: {code}")));
    absd_runtime::pipe_ready::require()
        .unwrap_or_else(|code| fatal(&format!("kernel lacks ready-only pipe transfers: {code}")));
    match absd_runtime::wait_readable(&[], absd_runtime::WAIT_READABLE_POLL) {
        Err(-22) => {} // The supported call validates the deliberately empty set.
        Err(-38) => fatal("kernel lacks wait_readable"),
        result => fatal(&format!("wait_readable support probe {result:?}")),
    }
    let regenerate = cfg!(feature = "regenerate-host-key") || std::env::args().any(|arg| arg == "--regenerate-host-key");
    let qualification = QualificationControls {
        exit_on_notice: std::env::args().any(|arg| arg == "--qualification-exit-on-notice"),
        hang_on_notice: std::env::args().any(|arg| arg == "--qualification-hang-on-notice"),
    };
    let lease_mode=std::env::args().any(|arg|arg=="--fsd-leases=v1");
    if lease_mode && issuer.is_none(){fatal("lease profile needs issuer");}
    let ends = absd_runtime::server::channels();
    let logger_channel=std::env::args().find_map(|a|a.strip_prefix("--logger-channel=").map(str::to_string)).map(|s|s.parse::<usize>().unwrap_or(usize::MAX));
    if logger_channel.is_some_and(|n|n==0 || n+1!=ends.len()) {fatal("invalid private logger channel");}
    // Init's one maintenance inspector channel: never the control channel,
    // never the logger's, inside the vector.
    let maintenance_channel = std::env::args()
        .find_map(|a| a.strip_prefix("--maintenance-channel=").map(str::to_string))
        .map(|s| s.parse::<usize>().unwrap_or(usize::MAX));
    if maintenance_channel.is_some_and(|n| n == 0 || n >= ends.len() || Some(n) == logger_channel) {
        fatal("invalid private maintenance channel");
    }
    // Init's standby control pair (lane fsd-release-20261120): lease
    // profile only, never the control, logger or maintenance channel.
    let standby_channel = std::env::args()
        .find_map(|a| a.strip_prefix("--standby-channel=").map(str::to_string))
        .map(|s| s.parse::<usize>().unwrap_or(usize::MAX));
    if standby_channel.is_some_and(|n| !lease_mode || n == 0 || n >= ends.len() || Some(n) == logger_channel || Some(n) == maintenance_channel) {
        fatal("invalid standby control channel");
    }
    if ends.len() < if lease_mode{1}else{2} || !absd_runtime::has_block_device() {
        fatal("needs the block handle and at least the control channel and one slot");
    }
    // Every writable entry is assessed, including net-fsd boots without a
    // liveness cell. No caller-supplied declaration establishes a fence.
    let args: Vec<String> = std::env::args().collect();
    let budget_period = args.iter().find_map(|arg| arg.strip_prefix("--recovery-budget-period="))
        .map(|period| period.parse::<u64>().ok().filter(|&ticks| ticks != 0)
            .unwrap_or_else(|| fatal("invalid recovery budget period")));
    let fence = recovery::Fence::from_args(args.iter().map(String::as_str));
    // The private init startup record and its kernel-minted issuer are
    // both required. Boot declarations have no path to this branch.
    let local = args.iter().any(|arg| arg=="--resume-local");
    let checked_local = local || args.iter().any(|arg| arg=="--checked-local");
    if checked_local && (issuer.is_none() || budget_period.is_none() || regenerate) {
        fatal("local recovery requires init's serving grant");
    }
    let (admission, release) = refuse_unfenced_recovery(if local {
        write_guard::Resume::Local
    } else { write_guard::Resume::Allowed });
    let mounted = storage::mount(false, true).unwrap_or_else(|e| match e {
        Error::UnsupportedFormat => storage_entry_failed(
            "mount: UnsupportedFormat: the disk holds another filesystem format; this release \
             reads format 2 only (docs/FILESYSTEM.md); migrate the image on the host",
        ),
        e => storage_entry_failed(&format!("mount: {e:?}")),
    });
    let mut fs = storage::take_mounted().unwrap_or_else(|| storage_entry_failed("mount vanished"));
    // A failed identity draw cannot be charged. Leave a clean marker
    // clean and preserve any pending resume until we can proceed.
    let boot = absd_runtime::boot_id()
        .unwrap_or_else(|code| {
            if code == -38 {
                crate::stderr_line::line("Boot identity unavailable. Check CPU or VM support for working RDRAND.".to_owned());
            }
            fatal(&format!("boot identity: {code}"))
        })
        .iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let boot_id: recovery::Boot = boot.as_bytes().try_into()
        .unwrap_or_else(|_| fatal("boot identity is not 32 hex digits"));
    // Arming is the first mutation and touches only the preallocated
    // marker sector. Charge precedes every directory, key or log write.
    write_guard::begin(&mut fs, admission)
        .unwrap_or_else(|error| storage_entry_failed(&format!("writable entry: {error:?}")));
    // An entry admitted by an operator's resume record: the record was
    // consumed by `begin` as the first device write; the line is printed
    // after consumption and before charge (ACCEPTANCE-v5 predicate A), and
    // repeated into /var/log/fsd once the log exists.
    let resumed = admission.resumed().map(|record| format!(
        "RECOVERY WRITABLE RESUMED id={} previous={} fs_seq={} ledger_seq={}",
        String::from_utf8_lossy(&record.id), record.previous.name(), record.seq, record.ledger_seq));
    if let Some(line) = &resumed {
        println!("{line}");
    }
    let (ledger, previous) = recovery::charge(&mut fs, &boot_id)
        .unwrap_or_else(|error| storage_entry_failed(&format!("recovery charge: {error:?}")));
    if local {
        println!("LOCAL RECOVERY committed generation={} previous={} guard=dirty", ledger.seq, previous.name());
    }
    let fsd_generation = ledger.seq;
    // All carried resets precede this boot. The kernel's tick counter
    // starts at zero each boot, so only this boot's uptime proves age.
    let mut budget_check = budget_period.filter(|_| ledger.streak != 0);
    if previous != admission.previous { storage_entry_failed("recovery changed after assessment"); }
    // `mtime` comes from the wall clock; the loop refreshes it per request.
    fs.set_clock(absd_runtime::wall_clock_seconds().ok());
    for dir in [&b"/tmp"[..], b"/home", b"/home/operator", b"/var", logfile::DIR] {
        ensure_dir(&mut fs, dir).unwrap_or_else(|e| fatal(&format!("{}: {e:?}", String::from_utf8_lossy(dir))));
    }
    // Only a fresh, admitted installation receives the default. Upgrades
    // preserve the existing decision, including absence of enrollment.
    if matches!(previous, recovery::Previous::None) {
        if let Err(error) = absd_fsd::provision_personal_history(&mut fs) {
            println!("Personal history unavailable: {error:?}. Check versions status.");
        }
    }
    // A no-SSH image keeps local login under /accounts. An image installed
    // with the SSH layout and then given a no-SSH release brings its
    // enrollment across here, before anything is served
    // (absd_fsd::accounts). An SSH image's disk is left exactly as it was.
    #[cfg(not(feature = "ssh"))]
    match absd_fsd::accounts::prepare(&mut fs) {
        Ok(outcome) => println!("FSD ACCOUNTS local_login={}", outcome.word()),
        Err(error) => fatal(&format!("accounts: {error:?}")),
    }
    // The inspector's report directory is startup work only in a boot that
    // selected the inspection; an ordinary boot does not touch the path.
    absd_fsd::maintenance::prepare(&mut fs, maintenance_channel.is_some()).unwrap_or_else(|e| {
        fatal(&format!("{}: {e:?}", String::from_utf8_lossy(absd_fsd::maintenance::DIR)))
    });
    #[cfg(feature = "ssh")]
    let key = host_key(&mut fs, regenerate).unwrap_or_else(|e| fatal(&e));
    #[cfg(not(feature = "ssh"))]
    let _ = regenerate;
    fs.sync().unwrap_or_else(|e| fatal(&format!("sync: {e:?}")));
    // The worker reads its account namespace, configuration and commands.
    // An SSH image's list is the established one (/ssh holds its host key,
    // keys and local login); a no-SSH image has /accounts in that place and
    // no /ssh at all.
    let mut control = vec![
        #[cfg(not(feature = "no-ssh"))]
        Mount::new(b"/ssh", false),
        #[cfg(feature = "no-ssh")]
        Mount::new(absd_fsd::accounts::DIR, false),
        Mount::new(b"/bin", false),
        Mount::new(b"/etc", false),
        Mount::new(logfile::DIR, true),
        Mount::new(absd_fsd::journal::DIR, false),
        Mount::new(b"/var/log/journal-health", false),
        // The recovery ledger (absd_fsd::recovery) sshd reads but never
        // writes, and the facts directory it writes; the server refuses
        // either in any session's mount list.
        Mount::new(recovery::DIR, false),
        Mount::new(recovery::FACTS, true),
    ];
    // Only staging paths for the three explicitly selected service programs.
    // The operator supplies the independent digest. No application data or
    // general home mount is granted to the control client.
    #[cfg(feature="ssh")]
    for path in [b"/home/operator/Services/bin/notebook-a".as_slice(),
                 b"/home/operator/Services/bin/notebook-b",
                 b"/home/operator/Services/bin/absd_publish"] {
        control.push(Mount::new(path, false));
    }
    if write_guard::enrollment_pending(&mut fs) {
        // A single preallocated file, only on the private control channel.
        control.push(Mount::new(write_guard::LOCAL_PATH,true));
    }
    if logger_channel.is_some() {
        if let Err(e)=ensure_dir(&mut fs,absd_fsd::journal::DIR){crate::stderr_line::line(format!("FSD JOURNAL PREPARE {e:?}"));}
        for path in [b"/var/log/journal/current".as_slice(),b"/var/log/journal/current.0",b"/var/log/journal/previous",b"/var/log/journal/previous.0",b"/var/log/journal-health",absd_fsd::journal::WORKER_LOG] {
            match fs.open(path,OpenFlags{write:true,create:true,..Default::default()}){Ok(h)=>{let _=fs.close(h);},Err(e)=>crate::stderr_line::line(format!("FSD JOURNAL PREPARE {e:?}"))}
        }
    }
    // Lease rows are logical slots, not preallocated physical pipes. Raw
    // private logger/maintenance channels follow them without changing their
    // init-owned handles. Legacy profiles retain their original vector.
    if lease_mode && (1..ends.len()).any(|index|Some(index)!=logger_channel && Some(index)!=maintenance_channel && Some(index)!=standby_channel){fatal("lease profile contains legacy client pipes");}
    let logger_channel=logger_channel.map(|index|if lease_mode{index+48}else{index});
    let maintenance_channel=maintenance_channel.map(|index|if lease_mode{index+48}else{index});
    let standby_channel=standby_channel.map(|index|index+48);
    // CONTROL's transport custody: the dispatch record, fencing and in-place
    // replacement by the standby pair (absd_fsd::control).
    let mut transport=lease_mode.then(||absd_fsd::control::Control::new(standby_channel));
    let logical_count=ends.len()+if lease_mode{48}else{0};
    let mut server = Server::new(fs, logical_count - 1, control)
        .with_generation(absd_fsd::generation::Generation { boot: boot_id, service: 1, number: 1 });
    server.fs.set_read_cache(READ_CACHE_BLOCKS);
    server.fs.set_read_ahead(READ_AHEAD_BLOCKS);
    // Opt-in: one console line per lease filesystem effect (absd_fsd::effects).
    // Identity: the kernel boot and this file server's recovery generation.
    if std::env::args().any(|arg|arg=="--effect-records=v1"){server.enable_effect_records(boot.as_bytes(),fsd_generation);}
    let mut leases=if lease_mode{
        server.enable_lease_mode().unwrap_or_else(|code|fatal(&format!("lease dispatcher: {code}")));
        Some(absd_fsd::lease_service::Registry::new(fsd_leases::LeaseKernel(issuer.unwrap())))
    }else{None};
    let mut lease_error=None;

    server.recover_config().unwrap_or_else(|error|fatal(&format!("configuration recovery refused: {error:?}")));
    if let Some(channel)=logger_channel {if !server.attach_logger(channel){fatal("private logger construction");}}
    if let Some(channel) = maintenance_channel {
        if !server.attach_maintenance(channel) {
            fatal("private maintenance channel construction");
        }
    }
    let mut journal = if logger_channel.is_none(){Some(service_journal::Collector::new(&mut server.fs, boot_id))}else{None};
    let mut log = Log { file: LogFile::new(b"/var/log/fsd", "fsd") };
    log.write(&mut server, &format!("started: boot {boot}, uptime {} ms", absd_runtime::boot_millis()));
    if let Some(line) = &resumed {
        log.write(&mut server, line);
    }
    #[cfg(feature = "ssh")]
    log.say(&mut server, &format!("FSD HOST KEY {key} path={}", String::from_utf8_lossy(SEED_PATH)));
    // Scratch of sessions an earlier boot's reset left bound: gone before
    // anything is served, so the baseline counts nothing of theirs and no
    // session of this boot meets it.
    refresh_civil_clock(&mut server,absd_runtime::ticks());
    let swept = server.sweep_scratch().unwrap_or_else(|e| fatal(&format!("sweep: {e:?}")));
    log.say(&mut server, &format!("FSD SWEEP scratch_removed={swept}"));
    server.bind_release(&release);
    log.say(&mut server, &format!("RELEASE OK release={}", String::from_utf8_lossy(&release)));
    if let Err(error) = recovery::publish_projection(&mut server.fs, &ledger) {
        log.say(&mut server, &format!("RECOVERY PROJECTION UNAVAILABLE reason=storage error={error:?}"));
    }
    if let Err(error) = recovery::publish_health_projection(&mut server.fs, &ledger, previous) {
        log.say(&mut server, &format!("HEALTH RECOVERY PROJECTION UNAVAILABLE reason=storage error={error:?}"));
    }
    log.say(
        &mut server,
        &format!("FSD RECOVERY seq={} streak={} previous={}", ledger.seq, ledger.streak, previous.name()),
    );
    // Its own line: FSD RECOVERY's fields are parsed exactly by the
    // harnesses. `assessed` is what the read-only check saw; it equals
    // `previous` unless the disk changed in between.
    log.say(&mut server,
        &format!("FSD STORAGE FENCE fence={} previous={} assessed={}",
            if checked_local { "checked-local" } else { fence.name() }, previous.name(), admission.previous.name()));
    let mut io:Vec<Io>=Vec::with_capacity(logical_count);
    io.push(Io::new(ends[0].0,ends[0].1));
    if lease_mode{for _ in 0..48{io.push(Io::new(0,0));}}
    io.extend(ends.iter().skip(1).map(|&(request,reply)|Io::new(request,reply)));
    // The lease profile's logd speaks delimited frames (`delimit::LOGGER`).
    if lease_mode && let Some(channel)=logger_channel {io[channel].delimited=Some(absd_fsd::delimit::Requests::new());}
    let ready_objects = server.fs.object_count();
    log.say(
        &mut server,
        &format!(
            "FSD READY channels={} slots={} fs_seq={} formatted={} fs_objects={}",
            io.len(),
            io.len() - 1 - usize::from(logger_channel.is_some()) - usize::from(standby_channel.is_some()),
            mounted.sequence,
            mounted.formatted,
            ready_objects
        ),
    );
    report_capacity(&server, &boot);
    report_stats(&server, "ready", None);
    let mut idle_commits = IdleCommits::default();
    let mut served = 0u64;
    let mut next = 0usize;
    // The channel served back to back, and since which tick.
    let mut hot: Option<(usize, u64)> = None;
    // Requests that held the server long (`absd_fsd::slow`).
    let mut slow = slow::Slow::default();
    // Ticks the commit cycle in flight has taken so far, step by step.
    let mut cycle_ticks = 0u64;
    let mut stopping:Option<u64>=None;
    loop {
        // One liveness beat per pass, and one more for every transfer
        // that moves bytes for a client below: a beat says the server made
        // progress. Idle requests are polled; the bounded idle wait uses argument
        // one (up to two delivered ticks), plus one idle commit. A client that
        // trickles a frame or drains a reply a few bytes at a time keeps
        // the server in the transfer loops, and those beat on progress, so
        // a beat missing for init's bound means the server stopped moving
        // (kernel docs/service-lifecycle-20261008/LIVENESS.md).
        absd_runtime::liveness_beat();
        if let Some(due) = budget_check
            && stopping.is_none()
            && absd_runtime::ticks() >= due
        {
            budget_check = None;
            match recovery::stage_budget_age(&mut server.fs, &ledger) {
                Ok(false) => budget_check = absd_runtime::ticks().checked_add(1_000),
                Ok(true) => match server.sync() {
                    Ok(()) => println!("FSD RECOVERY BUDGET AGED"),
                    Err(error) => crate::stderr_line::line(format!("FSD RECOVERY BUDGET AGE FAILED {error:?}")),
                },
                Err(error) => crate::stderr_line::line(format!("FSD RECOVERY BUDGET AGE FAILED {error:?}")),
            }
        }
        // Effect records settled outside a dispatch (lease management's
        // fence, the idle commit) are reported on the next pass.
        server.observe_effects();
        if !server.events.is_empty(){let events=std::mem::take(&mut server.events);report(&mut server,&mut log,events,qualification);}
        if let Some(journal)=&mut journal {if journal.poll(&mut server.fs) { server.note_write(absd_runtime::ticks()); }}
        if server.config_expiry_pending() {
            match server.expire_config(absd_runtime::ticks()) {
                Ok(true)=>log.say(&mut server,"CONFIGURATION trial expired; known-good selection restored"),
                Ok(false)=>{},Err(error)=>crate::stderr_line::line(format!("CONFIGURATION rollback persistence UNKNOWN: {error:?}")),
            }
        }
        // Forwarded requests past their deadline are answered now, with the
        // other released replies below: a helper is never waited for.
        let mut progress = server.routed_pending() != 0
            && server.expire_routes(absd_runtime::ticks()) > 0;
        // Round robin over the channels served now, starting after the one
        // last served. Poll every request, then wait once on at most eleven
        // sources after an idle pass; omitted sources rotate each idle wait.
        // Reply transfers poll atomically: a full reply cannot put FSD
        // to sleep while it holds this channel's mutable service state.
        let count = io.len();
        for channel in readiness::round_robin(next, count) {
            if let Some(registry)=leases.as_mut(){
                // Management advances even when this visit finds full output.
                // A row withdrawn at its requester's death: before its ends
                // close, read what is queued on the request end (bounded) and
                // let the server refuse each whole frame. `active` stays the
                // only serving truth; this never serves, it records `refused`.
                // Best-effort up to 64 reads: past the bound, or with a partial
                // frame left, one `refused-unrecorded count>=1` record says so;
                // the rest closes with the request end, with no effect.
                let managed=registry.management_with(&mut server,&mut |server,row,request|{
                    let mut inbox=Inbox::new();let mut chunk=[0u8;MAX_TRANSFER];let mut drained=false;
                    for _ in 0..64 {
                        match absd_runtime::pipe_ready::read(request,&mut chunk){Ok(count) if count>0=>inbox.push(&chunk[..count]),_=>{drained=true;break}}
                        while let Ok(Taken::Frame{body,..})=inbox.take_exact(){
                            let _=server.dispatch(row+1,&body,&|_:usize|None,absd_runtime::ticks());
                        }
                    }
                    let more=!drained && absd_runtime::pipe_ready::read(request,&mut chunk).is_ok_and(|count|count>0);
                    if more || inbox.len()>0 {server.refuse_unrecorded(row+1,1);}
                });
                if let Some(reference)=registry.take_violation(){
                    let [row,issue]=reference.words();
                    crate::stderr_line::line(format!("FSD LEASE CONTRACT VIOLATION row={row} issue={issue} state=fenced-before-commit"));
                }
                if let Err(code)=managed{
                    if !matches!(code,-5|-11|-16) || server.fs.poisoned(){fatal(&format!("lease authority unavailable code={code}"));}
                    if !matches!(code,-11|-16) && lease_error!=Some(code){
                        crate::stderr_line::line(format!("FSD LEASE management retained code={code}"));lease_error=Some(code);
                    }
                }
                for row in 0..48{
                    let ends=registry.endpoints(row).unwrap_or([0,0]);
                    if [io[row+1].request,io[row+1].reply]!=ends{io[row+1]=Io::new(ends[0],ends[1]);}
                }
            }
            if transport.as_ref().is_some_and(|t|t.owns(channel)) {
                // The standby or retiring control pair is never dispatched
                // through the server. Only a valid first-frame REBIND acts.
                let t=transport.as_mut().unwrap();
                let mut rebound=false;
                let this=&mut io[channel];
                if !this.request_ended && stopping.is_none() {
                    let mut chunk=[0u8;MAX_TRANSFER];
                    match absd_runtime::pipe_ready::read(this.request,&mut chunk){
                        Ok(0)=>this.request_ended=true,
                        Ok(count)=>{this.inbox.push(&chunk[..count]);progress=true;}
                        Err(-11)=>{},
                        Err(_)=>this.request_ended=true,
                    }
                }
                // One refusal on the standby's reply end, only if it has room
                // for the whole frame; never retried.
                let refuse=|reply:u64,code:i64,seq:u64|{
                    let mut refusal=proto::Frame::reply(code).finish();proto::stamp_seq(&mut refusal,seq);
                    if pipe_info(reply).is_ok_and(|p|p[1] as usize>=refusal.len()){let _=absd_runtime::pipe_ready::write(reply,&refusal);}
                };
                let generation=match t.other(){absd_fsd::control::Other::Standby(generation)=>Some(generation),absd_fsd::control::Other::Retiring(_)=>None};
                // Contract 2.2 step 1: a REBIND waits while CONTROL holds a
                // durability reply (split commit's `parked`); that reply
                // then becomes the dispatch record's last reply.
                let taken=match generation {
                    None=>{this.inbox.discard();None},
                    Some(_) if server.parked(CONTROL)=>None,
                    Some(_)=>Some(this.inbox.take_exact()),
                };
                let reply_end=this.reply;
                match (generation,taken) {
                    (Some(generation),Some(Err(_)))=>{
                        // Not a frame at all: -116 once, then the pair retires.
                        refuse(reply_end,absd_fsd::control::REFUSED,0);
                        t.standby_invalid();io[channel].inbox.discard();server.events.push(Event::StandbyRefused{generation});
                    }
                    (Some(generation),Some(Ok(Taken::Frame{seq,body})))=>{
                        // The old transport's undispatched whole frames, counted
                        // exactly before anything changes.
                        let mut probe=io[CONTROL].inbox.clone();let mut undispatched=Vec::new();
                        while let Ok(Taken::Frame{seq,..})=probe.take_exact(){undispatched.push(seq);}
                        let holders=state(&io[channel]).is_some_and(|p|p.request_writers==1&&p.reply_readers==1);
                        let valid=t.rebind_valid(seq,&body,holders);
                        if valid.is_ok() && !absd_fsd::control::Control::rebind_fits(undispatched.len()) {
                            // Not encodable exactly: refused with no effect; the
                            // standby stays usable and the client retries.
                            refuse(reply_end,proto::status::BUSY,seq);
                            server.events.push(Event::RebindBusy{undispatched:undispatched.len()});
                        } else {
                            match t.rebind(seq,&body,holders) {
                                Err(code)=>{
                                    refuse(reply_end,code,seq);
                                    io[channel].inbox.discard();server.events.push(Event::StandbyRefused{generation});
                                }
                                Ok((old_gen,new_gen,executed_through,last_reply))=>{
                                    // Contract 2.2: what the old transport carried and
                                    // never dispatched is listed, then dropped.
                                    let (fenced_frames,fenced_bytes)=t.fenced_counts_before_rebind();
                                    let old=&mut io[CONTROL];
                                    let partial_dropped=probe.len() as u64;
                                    old.inbox.discard();old.output=Vec::new();old.sent=0;
                                    io.swap(CONTROL,channel);
                                    let report=absd_fsd::control::RebindReply{old_gen,new_gen,executed_through,last_reply,not_executed:undispatched,partial_dropped,
                                        fenced_frames,fenced_bytes,opens:server.open_handles(CONTROL),root_rows:leases.as_ref().map_or(Vec::new(),|r|r.custody_rows())};
                                    let mut reply=proto::Frame::reply(0).bytes(&report.payload()).finish();proto::stamp_seq(&mut reply,seq);
                                    t.record(seq,&reply);
                                    io[CONTROL].output=reply;io[CONTROL].sent=0;rebound=true;
                                    server.events.push(Event::Rebound{old:old_gen,new:new_gen,executed_through,not_executed:report.not_executed.len(),partial:partial_dropped,opens:report.opens.len()});
                                }
                            }
                        }
                    }
                    _=>{},
                }
                let events=std::mem::take(&mut server.events);
                report(&mut server,&mut log,events,qualification);
                // Like a dispatch, a REBIND ends the pass; its reply goes first.
                if rebound {progress=true;next=CONTROL;break;}
                continue;
            }
            if (stopping.is_some() && channel==CONTROL) || !server.active(channel) {
                continue;
            }
            // A file helper's channel (`absd_fsd::route`, absd-coord#124): a
            // session's spare that became one. Nothing is served on it; the
            // server writes forwarded requests and reads their answers.
            let helper = server.is_helper(channel);
            // A helper whose process is gone (only the spare's keepers hold
            // its ends) is ended now: its askers are answered at once.
            if helper && server.check_helper(channel, state(&io[channel])) {
                progress = true;
                continue;
            }
            // The next forwarded request, once the last was written whole.
            // It is written as a reply is: only what the pipe takes now.
            if helper && !io[channel].pending() && let Some(frame) = server.helper_outbound(channel) {
                io[channel].output = frame;
                io[channel].sent = 0;
            }
            // Bound transfer work too: a reader draining one byte at a time
            // must not monopolize FSD before the dispatch-level hot bound.
            let mut transfer_budget = readiness::transfer_budget(HOT_TICKS, absd_runtime::ticks);
            let mut transfers=0usize;
            {
                let this = &mut io[channel];
                let reply = this.reply;
                let before = this.sent;
                match readiness::reply_turn(
                    &this.output, &mut this.sent, &mut transfers,
                    &mut transfer_budget,
                    |bytes| {
                        let result = absd_runtime::pipe_ready::write(reply, bytes);
                        if result.is_ok_and(|count| count > 0) { absd_runtime::liveness_beat(); }
                        result
                    },
                ) {
                    Ok(moved) => {
                        progress |= moved;
                        if moved { this.reply_stalled = false; }
                    }
                    // No reader left, or an invalid transfer: the client is gone.
                    Err(_) => {
                        if lease_mode && (1..=48).contains(&channel){if let Some(registry)=leases.as_mut(){registry.mark_dead(&mut server,channel-1);}}
                        // CONTROL: the reply is kept in the dispatch record
                        // (last_reply); the transport is fenced for REBIND.
                        if channel==CONTROL && let Some(t)=transport.as_mut() && t.fence(absd_fsd::control::Fence::ReplyWrite) {
                            server.events.push(Event::ControlFenced{generation:t.primary_gen(),reason:absd_fsd::control::Fence::ReplyWrite.name()});
                        }
                        progress |= this.sent > before;
                        this.output = Vec::new();
                        this.sent = 0;
                        // A helper nobody reads: its askers are answered.
                        if helper { server.helper_dead(channel); }
                    }
                }
            }
            // A death transition in the reply turn withdrew the row at once.
            if !server.active(channel){continue;}
            debug_assert!(!lease_mode || !(1..=48).contains(&channel)
                || leases.as_ref().is_some_and(|registry|registry.endpoints(channel-1).is_some()),
                "a served lease row has endpoints");
            // A helper's answers are read even while a request to it is
            // still being written: neither side waits for the other.
            if io[channel].pending() && !helper {
                continue;
            }
            if !io[channel].pending() && !io[channel].output.is_empty() {
                // Sent whole: the buffer goes back to the allocator for any
                // channel's next reply, instead of each channel keeping its
                // last (a 64 KiB read's reply per channel, otherwise).
                io[channel].output = Vec::new();
                io[channel].sent = 0;
            }
            let this = &mut io[channel];
            // Take the request whole while the client is still writing it.
            // `quiet`: the existing empty-poll quiet interval elapsed.
            let mut quiet = false;
            while this.inbox.wants_more() && transfers<readiness::MAX_TURN_TRANSFERS && transfer_budget() {
                transfers+=1;
                {
                    if this.request_ended {
                        quiet = true;
                        break;
                    }
                    match absd_runtime::wait_readable(&[this.request], absd_runtime::WAIT_READABLE_POLL) {
                        Ok(0) => {
                            // An empty poll is not the old read timeout. Keep
                            // its quiet period before recovering partial frames
                            // or settling a released holder's channel.
                            quiet = this.quiet.poll_empty(absd_runtime::ticks);
                            break;
                        }
                        Ok(_) => {}
                        Err(code) => fatal(&format!("request readiness {code}")),
                    }
                }
                let mut chunk = [0u8; readiness::TRANSFER_BYTES];
                match absd_runtime::pipe_ready::read(this.request, &mut chunk) {
                    Ok(0) if channel == CONTROL => {
                        // Keep serving only bounded outstanding logger work;
                        // init independently closes its stop pipe on worker exit.
                        stopping.get_or_insert_with(absd_runtime::ticks);
                        if let Some(registry)=leases.as_mut(){registry.begin_shutdown(&mut server);}
                        break;
                    }
                    // A bound slot always has a writer (sshd keeps one).
                    Ok(0) => {
                        if helper { server.helper_dead(channel); }
                        if lease_mode && (1..=48).contains(&channel){if let Some(registry)=leases.as_mut(){registry.mark_dead(&mut server,channel-1);}}
                        this.request_ended = true;
                        quiet = true;
                        break;
                    }
                    Ok(count) => {
                        this.quiet.reset();
                        if let Some(requests)=this.delimited.as_mut() {
                            // A damaged run is dropped and reported; the next
                            // whole request is served, whoever sends it.
                            requests.push(&chunk[..count],&mut this.inbox);
                            if let Some((runs,bytes,claimed))=requests.take_damage(){
                                let claimed=claimed.map_or("none".to_string(),|pid|pid.to_string());
                                channel_dropped(channel,&format!("reason=damaged-request runs={runs} bytes={bytes} last_claimed_pid={claimed} (unauthenticated)"));
                            }
                        } else {
                            this.inbox.push(&chunk[..count]);
                        }
                        progress = true;
                        absd_runtime::liveness_beat();
                    }
                    Err(-11) => {
                        quiet = this.quiet.poll_empty(absd_runtime::ticks);
                        break;
                    }
                    Err(code) => fatal(&format!("request read {code}")),
                }
            }
            if lease_mode && this.request_ended{continue;}
            // Parked: its served request waits for a commit cycle. Its next
            // request (none, from a client that waits for the reply) stays
            // in the inbox, so per-channel order is kept. A request that ran
            // out of space is served again on this channel's turn once its
            // cycle has completed: this pass's one served request.
            if server.parked(channel){
                let Some(retry)=server.take_retry(channel) else{continue;};
                let lookup = |index: usize| io.get(index).and_then(state);
                let now = absd_runtime::ticks();
                let reply = server.serve_retry(&retry, &lookup, now);
                for index in std::mem::take(&mut server.resets) {
                    reset(&mut io[index]);
                }
                if let Some(reply) = reply {
                    if channel==CONTROL {record_control(&mut transport,&mut server.events,retry.body.first().copied().unwrap_or(0),&reply);}
                    io[channel].output = if io[channel].delimited.is_some() {absd_fsd::delimit::encode(&reply)} else {reply};
                    io[channel].sent = 0;
                }
                let events = std::mem::take(&mut server.events);
                report(&mut server, &mut log, events, qualification);
                if server.fs.poisoned() {
                    fatal("filesystem poisoned by a device failure");
                }
                progress = true;
                next = (channel + 1) % count;
                break;
            }
            if channel==CONTROL && let Some(t)=transport.as_mut() && t.fenced().is_some() {
                // A fenced primary dispatches nothing; what it drops is
                // counted exactly for the next REBIND.
                let mut frames=0;while let Ok(Taken::Frame{..})=this.inbox.take_exact(){frames+=1;}
                t.fenced_dropped(frames,this.inbox.len() as u64);this.inbox.discard();continue;
            }
            let mut taken = if lease_mode{
                match this.inbox.take_exact(){Ok(taken)=>taken,Err(_)=>{
                    if (1..=48).contains(&channel){
                        if let Some(registry)=leases.as_mut(){registry.mark_dead(&mut server,channel-1);}continue;
                    }
                    // CONTROL's framing is lost: fence its transport, keep
                    // its client record, and wait for REBIND on the standby.
                    if channel==CONTROL && let Some(t)=transport.as_mut() {
                        let fenced=t.fence(absd_fsd::control::Fence::Malformed);
                        t.fenced_dropped(0,this.inbox.len() as u64);this.inbox.discard();
                        if fenced {
                            server.events.push(Event::ControlFenced{generation:t.primary_gen(),reason:absd_fsd::control::Fence::Malformed.name()});
                            let events=std::mem::take(&mut server.events);report(&mut server,&mut log,events,qualification);
                        }
                        continue;
                    }
                    // Legacy CONTROL and maintenance: plain frames, no boundary to
                    // resume at. The exit hands recovery to init. A delimited
                    // channel never reaches this: only whole frames enter its inbox.
                    fatal("malformed fixed private channel frame");
                }}
            }else{this.inbox.take()};
            if !lease_mode && taken == Taken::Nothing && quiet {
                // Quiet with a frame not all here: if it is a dead
                // holder's, the next holder's whole frame is behind it.
                this.inbox.idle();
                taken = this.inbox.take();
            }
            match taken {
                Taken::Nothing => {
                    // A released channel is read until whatever its
                    // session left behind has gone: each whole request
                    // sent while the binding was live is answered
                    // (refused). Once it is quiet, what remains can never
                    // complete (a dead holder's part of a frame) and is
                    // dropped, so the channel settles.
                    if quiet && server.draining(channel) {
                        this.inbox.discard();
                        refresh_civil_clock(&mut server,absd_runtime::ticks());
                        if server.settle(channel, state(this)) {
                            report_capacity(&server, &boot);
                        }
                    }
                }
                Taken::Frame { seq, body } => {
                    // The binding checks look at every channel's pipes.
                    let lookup = |index: usize| io.get(index).and_then(state);
                    let now = absd_runtime::ticks();
                    let commits = server.fs.write_stats().commits;
                    refresh_civil_clock(&mut server,now);
                    // `None`: the reply promises durability and is held for a
                    // commit cycle, run a step at a time below; the channel
                    // is parked until then (docs/fsd-split-commit-20261120/CONTRACT.md).
                    // A lease reserve parks its requester the same way while
                    // its scratch preparation commits; the registry answers it
                    // (`advance`, below) before any kernel call publishes it.
                    // CONTROL admission (contract 3.4): PID half and a fresh
                    // seq, or the frame never enters a handler.
                    let admitted=match transport.as_mut() {Some(t) if channel==CONTROL=>t.admit(seq),_=>Ok(())};
                    let reply = if let Err(code)=admitted {Some(proto::Frame::reply(code).finish_seq(seq))}
                    else if channel==CONTROL && transport.is_some() && body.first()==Some(&proto::op::RECYCLE) {
                        let t=transport.as_mut().unwrap();
                        let quiet=t.standby_index().and_then(|index|io.get(index)).is_some_and(|pair|!pair.request_ended
                            && pair.inbox.is_empty() && pair.output.is_empty()
                            && state(pair).is_some_and(|p|p.request_available==0&&p.reply_available==0&&p.request_writers==1&&p.reply_readers==1));
                        match t.recycle(&body,quiet) {
                            Ok(generation)=>{server.events.push(Event::Recycled{generation});Some(proto::Frame::reply(0).u64(generation).finish_seq(seq))},
                            Err(code)=>Some(proto::Frame::reply(code).finish_seq(seq)),
                        }
                    } else if channel==CONTROL && transport.is_some() && body.first()==Some(&proto::op::LEASE_CUSTODY) {
                        if body.len()!=1 {Some(proto::Frame::reply(proto::status::INVALID).finish_seq(seq))} else {
                            let mut rows=Vec::new();absd_fsd::control::encode_rows(&mut rows,&leases.as_ref().map_or(Vec::new(),|r|r.custody_rows()));
                            Some(proto::Frame::reply(0).bytes(&rows).finish_seq(seq))
                        }
                    } else if channel==CONTROL && body.first()==Some(&proto::op::SESSION_SEAL) {
                        let result = absd_fsd::settlement::control(&mut server, leases.as_mut(), channel, &body);
                        Some(result.unwrap_or_else(proto::Frame::reply).finish_seq(seq))
                    } else if server.lease_request(channel,&body){
                        // By opcode, but never a helper's frame: its first
                        // byte is the low byte of an answer's status.
                        match leases.as_mut(){
                            Some(registry)=>{
                                let reserved=registry.reserve_deferred(&mut server,channel,seq,&body,now);
                                // Reserve observes too: record its violation now, before
                                // a later management call can set another.
                                if let Some(reference)=registry.take_violation(){
                                    let [row,issue]=reference.words();
                                    crate::stderr_line::line(format!("FSD LEASE CONTRACT VIOLATION row={row} issue={issue} state=fenced-before-commit"));
                                }
                                match reserved{
                                    Reserve::Done(result)=>Some(reserve_reply(result).stamp(seq)),
                                    Reserve::Held=>None,
                                }
                            },
                            None=>Some(proto::Frame::reply(proto::status::UNSUPPORTED).finish_seq(seq)),
                        }
                    }else{server.serve(channel, seq, &body, &lookup, now)};
                    let held = absd_runtime::ticks().saturating_sub(now);
                    let op = slow::Op::Request(body.first().copied().unwrap_or(0));
                    let committed = server.fs.write_stats().commits != commits;
                    if let Some(line) = slow.observe(now + held, slow::Client::Channel(channel), op, held, committed) {
                        slow_record(&line);
                    }
                    served += 1;
                    for index in std::mem::take(&mut server.resets) {
                        reset(&mut io[index]);
                    }
                    if let Some(reply) = reply {
                        // Invariant D: every frame that entered a handler is
                        // recorded with its whole reply before anything else is
                        // dispatched or rebound. A held reply (`None`) is
                        // recorded when it is released, below.
                        if channel==CONTROL && admitted.is_ok() {record_control(&mut transport,&mut server.events,body.first().copied().unwrap_or(0),&reply);}
                        io[channel].output = if io[channel].delimited.is_some() {absd_fsd::delimit::encode(&reply)} else {reply};
                        io[channel].sent = 0;
                    }
                    let events = std::mem::take(&mut server.events);
                    report(&mut server, &mut log, events, qualification);
                    if server.fs.poisoned() {
                        fatal("filesystem poisoned by a device failure");
                    }
                    progress = true;
                    // Serve this client again first: it is about to read
                    // its reply and most likely send another request. But
                    // not for longer than `HOT_TICKS` in a row: then the
                    // round robin goes on, or a client that never pauses
                    // would keep every other channel (sshd's control
                    // channel included) from ever being looked at.
                    let now = absd_runtime::ticks();
                    next = match hot {
                        Some((last, since)) if last == channel && now >= since + HOT_TICKS => {
                            hot = None;
                            (channel + 1) % count
                        }
                        Some((last, _)) if last == channel => channel,
                        _ => {
                            hot = Some((channel, now));
                            channel
                        }
                    };
                    break;
                }
            }
        }
        // Commit work: at most one bounded step of a cycle per pass, so
        // between two served requests the server never spends more than one
        // step (image runs, a flush, or the superblock) on a commit.
        let commits = server.fs.write_stats().commits;
        let start = absd_runtime::ticks();
        let work = server.commit_step(start).unwrap_or_else(|e| fatal(&format!("commit: {e:?}")));
        if work != CommitWork::None {
            progress = true;
            let ticks = absd_runtime::ticks().saturating_sub(start);
            cycle_ticks += ticks;
            let committed = server.fs.write_stats().commits != commits;
            let step = match work {
                CommitWork::Began { kind: CycleKind::Image, .. } => "commit-begin",
                CommitWork::Began { .. } => "flush",
                CommitWork::Stepped(Step::Wrote) => "commit-write",
                CommitWork::Stepped(Step::Flushed) => "commit-flush",
                CommitWork::Stepped(Step::Superblock) => "commit-super",
                CommitWork::Stepped(Step::Completed { .. }) | CommitWork::None => "commit-done",
            };
            if let Some(line) = slow.observe(start + ticks, slow::Client::Server, slow::Op::Commit(step), ticks, committed) {
                slow_record(&line);
            }
            if let CommitWork::Stepped(Step::Completed { .. }) = work {
                if committed && server.idle_cycle() {
                    idle_commits.count += 1;
                    idle_commits.ticks += cycle_ticks;
                    idle_commits.max = idle_commits.max.max(cycle_ticks);
                }
                cycle_ticks = 0;
            }
        }
        // Lease reserves whose scratch preparation is durable now: their
        // kernel calls run and their answers join the released replies.
        if let Some(registry) = leases.as_mut() {
            if registry.advance(&mut server) > 0 {
                progress = true;
            }
            // Completing a reserve observes too.
            if let Some(reference)=registry.take_violation(){
                let [row,issue]=reference.words();
                crate::stderr_line::line(format!("FSD LEASE CONTRACT VIOLATION row={row} issue={issue} state=fenced-before-commit"));
            }
        }
        // Held replies whose cycle completed: the reply is true now.
        let mut release_tick = None;
        for released in server.take_released() {
            let now = *release_tick.get_or_insert_with(absd_runtime::ticks);
            let waited = now.saturating_sub(released.since);
            if let Some(line) = slow.observe_held(now, slow::Client::Channel(released.channel), slow::Op::Request(released.op), waited) {
                slow_record(&line);
            }
            // Split-commit seam (fsd-release contract section 8): a held
            // CONTROL reply enters the dispatch record now, whole and
            // stamped. CONTROL took no frame while parked, and a REBIND
            // waits for `parked`, so the record is complete before either.
            if released.channel==CONTROL {record_control(&mut transport,&mut server.events,released.op,&released.frame);}
            io[released.channel].output = if io[released.channel].delimited.is_some() {absd_fsd::delimit::encode(&released.frame)} else {released.frame};
            io[released.channel].sent = 0;
        }
        if readiness::round_handoff(progress, io.iter().any(|entry| entry.pending())) {
            absd_runtime::sleep_ticks(0);
        }
        if let Some(since)=stopping {
            let done=logger_channel.is_none_or(|index| {
                let pipe=pipe_info(io[index].request).ok();
                pipe.is_some_and(|p|p[3]<=1&&p[0]==0)&&io[index].inbox.is_empty()&&!io[index].pending()&&!server.parked(index)
            });
            let pending=leases.as_ref().map_or(0,|registry|registry.pending());
            let ready=readiness::stop_ready(done,pending,absd_runtime::ticks().saturating_sub(since))
                .unwrap_or_else(|code|fatal(&format!("lease cleanup incomplete pending={pending} code={code}")));
            if ready {
                if !done {crate::stderr_line::line("FSD JOURNAL STOP logger grace expired; final commit follows".into());}
                if let Some(channel)=logger_channel {server.retire_logger(channel);}

                        // End of file: sshd, the only holder of the control
                        // channel's client end, is gone.
                        let commits = server.fs.write_stats().commits;
                        // The server's own fact for the next generation's
                        // ledger: it reached its orderly end. It rides the
                        // final commit; if that fails nothing is cleared.
                        if let Err(e) = recovery::stopped(&mut server.fs, &boot_id) {
                            log.say(&mut server, &format!("FSD RECOVERY STOPPED FACT FAILED {e:?}"));
                        }
                        log.say(&mut server, &format!("FSD STOPPED served={served} commits={commits}"));
                        if let Some(journal)=&mut journal {journal.drain(&mut server.fs);}
                        let start = absd_runtime::ticks();
                        match server.sync() {
                            Ok(()) => {
                                let ticks = absd_runtime::ticks() - start;
                                report_stats(&server, "stop", Some((&idle_commits, ticks)));
                                std::process::exit(0);
                            }
                            Err(e) => fatal(&format!("final commit: {e:?}")),
                        }

            }
        }
        if !progress {
            let wait_start = next;
            next = readiness::next_idle_start(next, io.len());
            {
                let plan = readiness::WaitPlan::collect(readiness::round_robin(wait_start, io.len()).map(|channel| {
                    let io = &io[channel];
                    readiness::Channel {
                        request: io.request,
                        active: (server.active(channel) && !(stopping.is_some() && channel == CONTROL))
                            || (stopping.is_none() && transport.as_ref().is_some_and(|t| t.owns(channel))),
                        reply_pending: io.pending(),
                        buffered_work: !io.inbox.wants_more(),
                        request_ended: io.request_ended,
                    }
                }));
                if plan.buffered_work { continue; }
                // A reply its client is draining takes this wait instead:
                // the write ends as soon as the client reads.
                let draining = readiness::round_robin(wait_start, io.len()).find(|&channel| {
                    io[channel].pending() && !io[channel].reply_stalled
                        && server.active(channel) && !(stopping.is_some() && channel == CONTROL)
                });
                if let Some(channel) = draining {
                    let this = &mut io[channel];
                    let reply = this.reply;
                    if readiness::drain_wait(&this.output, &mut this.sent, &mut this.reply_stalled, |bytes| {
                        absd_runtime::fsd::write_fsd_within(reply, bytes, readiness::IDLE_TICKS)
                    }) {
                        absd_runtime::liveness_beat();
                    }
                } else if plan.handles().is_empty() {
                    // Read readiness cannot notify that a reply gained room.
                    // Preserve bounded retry for the existing timed writes.
                    absd_runtime::sleep_ticks(readiness::IDLE_TICKS);
                } else {
                    match absd_runtime::wait_readable(plan.handles(), readiness::IDLE_TICKS) {
                        Ok(_) | Err(ERROR_TIMEOUT) => {}
                        Err(code) => fatal(&format!("idle readiness {code}")),
                    }
                }
            }
        }
    }
}
