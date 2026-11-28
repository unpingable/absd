//! #234's resumable spawn (process.rs pending_spawn.rs), its pure part: the startup record `prepare` encodes
//! from captured presences and handles, the copy list `construct` builds from the same captures in the same
//! order, and `prepare`'s order (refusal before the job). Only absd_broker and a few runtime constants, so
//! scripts/test-startup-layout.py builds it on the host with tests/fixtures/startup_layout.rs.in.
use crate::process::{COPY_CONSOLE, SPAWN_INVALID, SPAWN_TOO_LARGE, STDIO_INHERIT, STDIO_PARENT_STDERR, STDIO_PARENT_STDOUT};
use crate::{RIGHT_READ, RIGHT_WRITE};
use absd_broker::{MAX_STARTUP, RequestError, encode_startup, role};
use alloc::vec::Vec;

/// The copies a resumable (accounted) child's vector carries. Its roles follow process.rs's VectorShape
/// order for an accounted child (no view, no legacy channels, no playback): `[startup, stdin, stdout, stderr]`,
/// session control, foreground, terminal, networks, diagnostics, the console, and an escrow child's two FSD
/// positions reserved just before the console.
#[derive(Clone, Copy)]
struct Shape { control: bool, foreground: bool, terminal: bool, nets: usize, diagnostics: bool, escrow: bool }

impl Shape {
    fn roles(&self) -> (Vec<(u8, u8)>, usize) {
        let mut roles = alloc::vec![(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3)];
        let mut at = 4;
        let mut put = |roles: &mut Vec<(u8, u8)>, role: u8| {
            roles.push((role, at as u8));
            at += 1;
        };
        if self.control { put(&mut roles, role::SESSION_EVENTS); put(&mut roles, role::SESSION_REQUESTS); }
        if self.foreground { put(&mut roles, role::FOREGROUND_EVENTS); put(&mut roles, role::FOREGROUND_REQUESTS); }
        if self.terminal { put(&mut roles, role::TERMINAL); }
        for _ in 0..self.nets { put(&mut roles, role::NET_REQUESTS); put(&mut roles, role::NET_REPLIES); }
        if self.diagnostics { put(&mut roles, role::DIAGNOSTICS); }
        let console = at;
        if self.escrow {
            roles.push((role::FS_REQUEST, console as u8));
            roles.push((role::FS_REPLY, (console + 1) as u8));
        }
        (roles, console + 1 + if self.escrow { 2 } else { 0 })
    }
}

fn startup_error(error: RequestError) -> i64 {
    match error {
        RequestError::Invalid => SPAWN_INVALID,
        RequestError::TooManyArguments | RequestError::TooLarge => SPAWN_TOO_LARGE,
    }
}

/// What #234's `prepare` captures, once, before anything is constructed. `live_terminal` and
/// `live_diagnostics` are the process's handles as read at that moment; nothing later re-reads them.
pub(crate) struct Captured<'a> {
    pub(crate) stdio: [u32; 3],
    pub(crate) live_terminal: u64,
    pub(crate) live_diagnostics: u64,
    pub(crate) control: bool,
    pub(crate) foreground: bool,
    pub(crate) terminal_intent: bool,
    pub(crate) nets: usize,
    pub(crate) escrow: bool,
    pub(crate) args: &'a [Vec<u8>],
    pub(crate) env: &'a [Vec<u8>],
    pub(crate) cwd: &'a [u8],
    pub(crate) path: &'a [u8],
    /// The synchronous spawn's own verdicts on this request, computed by the
    /// caller from the shared functions (process.rs preflight_stdio and
    /// validate_child_cwd) before anything exists: a refusal ends `begin_job`
    /// before the record, the job or any create, pipe or FSD step.
    pub(crate) stdio_verdict: Result<(), i64>,
    pub(crate) cwd_verdict: Result<(), i64>,
}

/// The encoded startup record, its vector length, and the handles it was encoded for.
pub(crate) struct Layout {
    pub(crate) record: Vec<u8>,
    pub(crate) vector: usize,
    pub(crate) inherited_terminal: u64,
    pub(crate) diagnostics: u64,
}

/// `prepare`'s refusal point: every refusal the request decides (sizes, counts, NUL bytes, duplicate keys),
/// with the record encoded for the vector the captured presences fix.
pub(crate) fn layout(captured: &Captured) -> Result<Layout, i64> {
    let inherited_terminal = if captured.stdio.iter().any(|mode| matches!(*mode, STDIO_INHERIT | STDIO_PARENT_STDOUT | STDIO_PARENT_STDERR)) { captured.live_terminal } else { 0 };
    let shape = Shape {
        control: captured.control, foreground: captured.foreground,
        terminal: captured.terminal_intent || inherited_terminal != 0,
        nets: captured.nets, diagnostics: captured.live_diagnostics != 0, escrow: captured.escrow,
    };
    let (roles, vector) = shape.roles();
    let mut record = alloc::vec![0u8; MAX_STARTUP];
    let length = encode_startup(&roles, captured.args.iter().map(|a| a.as_slice()), captured.env.iter().map(|e| e.as_slice()),
        captured.cwd, captured.path, vector, &mut record).map_err(startup_error)?;
    record.truncate(length);
    Ok(Layout { record, vector, inherited_terminal, diagnostics: captured.live_diagnostics })
}

/// #234 `prepare`'s order: the layout (every request-decided refusal) first, and only after it succeeds is
/// `job` called to make the job, whose Construction does every create, pipe and FSD step. A refused layout
/// never calls `job`.
pub(crate) fn begin_job<J>(captured: &Captured, job: impl FnOnce(Layout) -> J) -> Result<J, i64> {
    captured.stdio_verdict?;
    captured.cwd_verdict?;
    let layout = layout(captured)?;
    Ok(job(layout))
}

/// The handles `construct` made, plus the materialized terminal intent's handle (0 when there is none:
/// the layout's captured inherited terminal is used instead, never a live read).
pub(crate) struct Made<'a> {
    pub(crate) startup_reader: u64,
    pub(crate) child_ends: [u64; 3],
    pub(crate) control: Option<(u64, u64)>,
    pub(crate) foreground: Option<(u64, u64)>,
    pub(crate) terminal_intent: Option<u64>,
    pub(crate) nets: &'a [(u64, u64)],
    pub(crate) escrow: bool,
}

/// `construct`'s copy list, in Shape::roles order, from the layout's captured handles. A vector that
/// differs from the encoded one is a defect here, never a request refusal.
pub(crate) fn copies(layout: &Layout, made: &Made) -> Result<Vec<[u64; 3]>, i64> {
    let terminal = made.terminal_intent.unwrap_or(layout.inherited_terminal);
    let mut copies: Vec<[u64; 3]> = Vec::with_capacity(8);
    copies.push([made.startup_reader, RIGHT_READ, 0]);
    copies.push([made.child_ends[0], RIGHT_READ, 0]);
    copies.push([made.child_ends[1], RIGHT_WRITE, 0]);
    copies.push([made.child_ends[2], RIGHT_WRITE, 0]);
    if let Some((events, requests)) = made.control {
        copies.push([events, RIGHT_READ, 0]);
        copies.push([requests, RIGHT_WRITE, 0]);
    }
    if let Some((events, requests)) = made.foreground {
        copies.push([events, RIGHT_READ, 0]);
        copies.push([requests, RIGHT_WRITE, 0]);
    }
    if terminal != 0 { copies.push([terminal, RIGHT_READ, 0]); }
    for &(requests, replies) in made.nets {
        copies.push([requests, RIGHT_WRITE, 0]);
        copies.push([replies, RIGHT_READ, 0]);
    }
    if layout.diagnostics != 0 { copies.push([layout.diagnostics, RIGHT_READ, 0]); }
    copies.push([made.child_ends[1], RIGHT_WRITE, COPY_CONSOLE]);
    if copies.len() + if made.escrow { 2 } else { 0 } != layout.vector { return Err(SPAWN_INVALID); }
    Ok(copies)
}
