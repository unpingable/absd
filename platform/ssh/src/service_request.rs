//! Operator service control (absd-coord #134), the platform's half: the
//! `svc` words a session's shell sends, the frame sshd relays to init, and
//! the reply sshd reads back. Init decides and acts (kernel
//! `user/src/service_control.rs`, "Operator service control" in
//! `docs/PROCESS-STARTUP.md`); neither the shell nor sshd holds any right
//! over a service. The shell sends a request frame on its session control
//! channel; sshd stamps the request id and its session number, whatever the
//! shell wrote, and relays it on the channel init gave it alone.
//!
//! Frames (little endian), shared golden `tests/fixtures/service-control-v1.hex`:
//! request `ABSDSC01 id:u32 action:u8 service:u8 session:u16 generation:u64
//! pid:u64`; reply `ABSDSR01 id:u32 verdict:u8 reason:u8 length:u16` then
//! `length` bytes of text.
// Some items are used only by the shell or only by sshd.
#![allow(dead_code)]

pub const REQUEST_MAGIC: [u8; 8] = *b"ABSDSC01";
pub const REPLY_MAGIC: [u8; 8] = *b"ABSDSR01";
pub const REQUEST_BYTES: usize = 32;
pub const REPLY_HEADER_BYTES: usize = 16;
pub const MAX_REPLY_TEXT: usize = 4096;
/// How long sshd waits for init's answer before reporting it unknown.
pub const ANSWER_TICKS: u64 = 2000;
/// How the shell waits for an outcome: polls of the history, a pause apart.
pub const OUTCOME_POLLS: u32 = 120;
pub const OUTCOME_PAUSE_TICKS: u64 = 100;

pub const STATUS: u8 = 1;
pub const HISTORY: u8 = 2;
pub const STOP: u8 = 3;
pub const KILL: u8 = 4;
pub const START: u8 = 5;

pub const SERVICES: [(&str, u8); 3] = [("sshd", 1), ("fsd", 2), ("logd", 3)];

pub const USAGE: &str = "usage: svc status [SERVICE] | svc history SERVICE | svc stop|kill|start|restart SERVICE@GENERATION[:PID]\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: u32,
    pub action: u8,
    pub service: u8,
    pub session: u16,
    pub generation: u64,
    pub pid: u64,
}

impl Request {
    pub fn encode(&self) -> [u8; REQUEST_BYTES] {
        let mut out = [0u8; REQUEST_BYTES];
        out[..8].copy_from_slice(&REQUEST_MAGIC);
        out[8..12].copy_from_slice(&self.id.to_le_bytes());
        out[12] = self.action;
        out[13] = self.service;
        out[14..16].copy_from_slice(&self.session.to_le_bytes());
        out[16..24].copy_from_slice(&self.generation.to_le_bytes());
        out[24..32].copy_from_slice(&self.pid.to_le_bytes());
        out
    }
    /// What sshd accepts from a shell: one whole frame with a known action.
    /// The id and session the shell wrote are ignored (sshd stamps them).
    pub fn from_shell(bytes: &[u8]) -> Result<Self, String> {
        let bytes: &[u8; REQUEST_BYTES] = bytes
            .try_into()
            .map_err(|_| "svc: malformed request (length)\n".to_string())?;
        if bytes[..8] != REQUEST_MAGIC || !(STATUS..=START).contains(&bytes[12]) {
            return Err("svc: malformed request\n".into());
        }
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        Ok(Self {
            id: 0,
            action: bytes[12],
            service: bytes[13],
            session: 0,
            generation: word(16),
            pid: word(24),
        })
    }
    pub fn mutating(&self) -> bool {
        matches!(self.action, STOP | KILL | START)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Answered,
    Dispatched,
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyHeader {
    pub id: u32,
    pub verdict: Verdict,
    pub reason: u8,
    pub length: u16,
}

impl ReplyHeader {
    pub fn decode(bytes: &[u8; REPLY_HEADER_BYTES]) -> Result<Self, String> {
        if bytes[..8] != REPLY_MAGIC {
            return Err("malformed reply from init".into());
        }
        let verdict = match bytes[12] {
            0 => Verdict::Answered,
            1 => Verdict::Dispatched,
            2 => Verdict::Refused,
            _ => return Err("malformed reply verdict from init".into()),
        };
        if (verdict == Verdict::Refused) != (bytes[13] != 0) {
            return Err("malformed reply reason from init".into());
        }
        let length = u16::from_le_bytes([bytes[14], bytes[15]]);
        if length as usize > MAX_REPLY_TEXT {
            return Err("oversized reply from init".into());
        }
        Ok(Self {
            id: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
            verdict,
            reason: bytes[13],
            length,
        })
    }
}

/// sshd's request identity: a boot-unique id, never reused (refused once
/// exhausted), and the session number, which must fit the frame's 16 bits
/// (refused otherwise, never merged into another session's number).
pub struct Stamper {
    next: Option<u32>,
}

impl Default for Stamper {
    fn default() -> Self {
        Self::new()
    }
}

impl Stamper {
    pub const fn new() -> Self {
        Self { next: Some(1) }
    }
    #[cfg(test)]
    pub const fn starting_at(next: u32) -> Self {
        Self { next: Some(next) }
    }
    pub fn stamp(&mut self, mut request: Request, session: u64) -> Result<Request, String> {
        let session = u16::try_from(session).map_err(|_| {
            format!("svc: session number {session} does not fit the request frame; refused\n")
        })?;
        let id = self
            .next
            .ok_or_else(|| "svc: request ids for this boot are used up; refused\n".to_string())?;
        self.next = id.checked_add(1);
        request.id = id;
        request.session = session;
        Ok(request)
    }
}

/// What one relayed exchange came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Exchange {
    Reply { verdict: Verdict, text: String },
    /// Init did not answer in time: the request may or may not have acted.
    NoAnswer,
    /// The channel failed; sshd stops using it.
    Broken(String),
}

/// One request and its answer. `read_exact` fills the buffer, or returns
/// `Ok(false)` once the answer deadline has passed. A reply whose id is not
/// this request's (a late answer to an earlier request that timed out) is
/// read and discarded.
pub fn exchange(
    request: &Request,
    write_all: impl FnOnce(&[u8]) -> Result<(), String>,
    mut read_exact: impl FnMut(&mut [u8]) -> Result<bool, String>,
) -> Exchange {
    if let Err(error) = write_all(&request.encode()) {
        return Exchange::Broken(error);
    }
    loop {
        let mut header = [0u8; REPLY_HEADER_BYTES];
        match read_exact(&mut header) {
            Ok(true) => {}
            Ok(false) => return Exchange::NoAnswer,
            Err(error) => return Exchange::Broken(error),
        }
        let header = match ReplyHeader::decode(&header) {
            Ok(header) => header,
            Err(error) => return Exchange::Broken(error),
        };
        let mut text = vec![0u8; header.length as usize];
        match read_exact(&mut text) {
            Ok(true) => {}
            // A header without its text leaves the stream misaligned.
            Ok(false) => return Exchange::Broken("reply text did not arrive".into()),
            Err(error) => return Exchange::Broken(error),
        }
        if header.id != request.id {
            continue;
        }
        return Exchange::Reply {
            verdict: header.verdict,
            text: String::from_utf8_lossy(&text).into_owned(),
        };
    }
}

/// sshd's answer to the shell: exit status and text. 0 answered or
/// dispatched, 1 refused, 3 outcome unknown.
pub fn answer(request: &Request, exchange: &Exchange) -> (u8, String) {
    match exchange {
        Exchange::Reply { verdict: Verdict::Refused, text } => (1, text.clone()),
        Exchange::Reply { text, .. } => (0, text.clone()),
        Exchange::NoAnswer => (
            3,
            format!(
                "svc: init did not answer request id={} within {ANSWER_TICKS} ticks; its outcome is unknown (see svc history)\n",
                request.id
            ),
        ),
        Exchange::Broken(error) => (
            3,
            format!("svc: service control channel failed ({error}); request id={} outcome unknown\n", request.id),
        ),
    }
}

/// What a `svc` command line asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command {
    pub request: Request,
    /// `restart`: a graceful stop, then a start naming the same incarnation.
    pub restart: bool,
}

fn service(name: &str) -> Result<u8, String> {
    SERVICES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, code)| *code)
        .ok_or_else(|| format!("svc: unknown service {name}\n{USAGE}"))
}

/// `SERVICE@GENERATION[:PID]`: the incarnation is required, never implied.
/// Without a pid the shell fills in the one init reports for that
/// generation (see [`pid_for`]), so the request names the kernel's process
/// identity too.
fn incarnation(word: &str) -> Result<(u8, u64, u64), String> {
    let Some((name, named)) = word.split_once('@') else {
        return Err(format!(
            "svc: name the incarnation as {word}@GENERATION (svc status {word} shows it)\n"
        ));
    };
    let (generation, pid) = match named.split_once(':') {
        Some((generation, pid)) => (
            generation,
            pid.parse::<u64>()
                .ok()
                .filter(|pid| *pid != 0)
                .ok_or_else(|| format!("svc: {pid:?} is not a pid\n"))?,
        ),
        None => (named, 0),
    };
    let generation = generation
        .parse::<u64>()
        .ok()
        .filter(|generation| *generation != 0)
        .ok_or_else(|| format!("svc: {generation:?} is not a generation\n"))?;
    Ok((service(name)?, generation, pid))
}

/// The refusal when init names no pid for the requested generation.
pub fn no_such_incarnation(request: &Request) -> String {
    let name = SERVICES.iter().find(|(_, code)| *code == request.service).map_or("?", |(name, _)| *name);
    format!(
        "svc: init reports no {name}@{generation} (see svc status {name}); nothing sent (name its pid, as {name}@{generation}:PID, to send the request to init anyway)\n",
        generation = request.generation
    )
}

/// The pid `svc status` reports for `generation` of `service` (the running
/// incarnation, or the last one that ended), if it reports that generation.
pub fn pid_for(status: &str, service: u8, generation: u64) -> Option<u64> {
    let name = SERVICES.iter().find(|(_, code)| *code == service)?.0;
    status
        .lines()
        .filter(|line| field(line, "service") == Some(name))
        .filter(|line| field(line, "generation").and_then(|g| g.parse::<u64>().ok()) == Some(generation))
        .find_map(|line| field(line, "pid")?.parse::<u64>().ok())
        .filter(|pid| *pid != 0)
}

pub fn parse(args: &[&str]) -> Result<Command, String> {
    let request = |action, service, generation, pid| Request {
        id: 0,
        action,
        service,
        session: 0,
        generation,
        pid,
    };
    let (request, restart) = match args {
        ["status"] => (request(STATUS, 0, 0, 0), false),
        ["status", name] => (request(STATUS, service(name)?, 0, 0), false),
        ["history", name] => (request(HISTORY, service(name)?, 0, 0), false),
        [verb @ ("stop" | "kill" | "start" | "restart"), target] => {
            let (code, generation, pid) = incarnation(target)?;
            if code==1 && *verb=="restart" {
                return Err("svc: use separate local stop and start requests for sshd\n".into());
            }
            let action = match *verb {
                "kill" => KILL,
                "start" => START,
                _ => STOP,
            };
            (request(action, code, generation, pid), *verb == "restart")
        }
        _ => return Err(USAGE.into()),
    };
    Ok(Command { request, restart })
}

/// The `key=value` word of a record line.
pub fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_ascii_whitespace()
        .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
}

/// The request id in a dispatched reply.
pub fn dispatched_id(text: &str) -> Option<u32> {
    text.lines()
        .find(|line| field(line, "transition") == Some("dispatched"))
        .and_then(|line| field(line, "id")?.parse().ok())
}

/// How a request ended, as init's history records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Final {
    /// A correlated, reaped end (`exited`/`killed ... reaped=yes
    /// settlement=unknown`) or a correlated `started replaces=G`.
    Done,
    /// init reported `outcome-unknown` (a stop keeps waiting for the reap).
    OutcomeUnknown,
    /// A final record that does not carry this request's identity or the
    /// reap marker: never success; the outcome is unknown.
    Unverified,
}

fn action_word(action: u8) -> &'static str {
    match action {
        STOP => "stop",
        KILL => "kill",
        START => "start",
        _ => "?",
    }
}

/// The outcome lines of `request` (by `id`) in a history answer, and what
/// they mean. A stop or kill is done only at an `exited`/`killed` record of
/// the same action, service and generation that says `reaped=yes
/// settlement=unknown`; a start only at `started` of the same service whose
/// `replaces=` is the named generation. Any other final record is
/// `Unverified`. `outcome-unknown` is reported; a stop keeps waiting.
pub fn outcome(history: &str, id: u32, request: &Request) -> (Vec<String>, Option<Final>) {
    let start = request.action == START;
    let service = SERVICES.iter().find(|(_, code)| *code == request.service).map_or("?", |(name, _)| *name);
    let generation = request.generation.to_string();
    let mut lines = Vec::new();
    let mut result = None;
    for line in history.lines() {
        if field(line, "id").and_then(|value| value.parse::<u32>().ok()) != Some(id) {
            continue;
        }
        let mine = field(line, "service") == Some(service) && field(line, "action") == Some(action_word(request.action));
        match field(line, "transition") {
            Some("stopped") if !start && request.service==1 => {
                lines.push(line.to_string());
                result=Some(if mine && field(line,"generation")==Some(generation.as_str())
                    && field(line,"reaped")==Some("yes") && field(line,"settlement")==Some("complete"){
                    Final::Done
                }else{Final::Unverified});
            }
            Some("exited" | "killed") if !start && request.service!=1 => {
                lines.push(line.to_string());
                let reaped = field(line, "reaped") == Some("yes") && field(line, "settlement") == Some("unknown");
                if mine && reaped && field(line, "generation") == Some(generation.as_str()) {
                    result = Some(Final::Done);
                } else if result != Some(Final::Done) {
                    result = Some(Final::Unverified);
                }
            }
            Some("started") if start => {
                lines.push(line.to_string());
                let mine = mine && (request.service != 1 || (field(line, "listener") == Some("yes")
                    && field(line, "generation").and_then(|v| v.parse::<u64>().ok()).is_some_and(|g| g > request.generation)));
                if mine && field(line, "replaces") == Some(generation.as_str()) {
                    result = Some(Final::Done);
                } else if result != Some(Final::Done) {
                    result = Some(Final::Unverified);
                }
            }
            Some("exited" | "killed" | "started") => {
                // A final record of the wrong kind for this request.
                lines.push(line.to_string());
                if result != Some(Final::Done) {
                    result = Some(Final::Unverified);
                }
            }
            Some("outcome-unknown") => {
                lines.push(line.to_string());
                result.get_or_insert(Final::OutcomeUnknown);
            }
            Some("dispatched") if field(line, "cause") == Some("deadline") => {
                lines.push(line.to_string());
            }
            _ => {}
        }
    }
    (lines, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn golden() -> Vec<String> {
        include_str!("../../tests/fixtures/service-control-v1.hex")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(str::to_string)
            .collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
    }

    #[test]
    fn frames_match_the_kernel_golden() {
        let golden = golden();
        let request = Request { id: 7, action: STOP, service: 3, session: 2, generation: 3, pid: 12 };
        assert_eq!(hex(&request.encode()), golden[0]);
        let dispatched = ReplyHeader::decode(&unhex(&golden[1]).try_into().unwrap()).unwrap();
        assert_eq!(dispatched, ReplyHeader { id: 7, verdict: Verdict::Dispatched, reason: 0, length: 120 });
        let refused = ReplyHeader::decode(&unhex(&golden[2]).try_into().unwrap()).unwrap();
        assert_eq!((refused.verdict, refused.reason), (Verdict::Refused, 4));
    }

    #[test]
    fn sshd_ignores_the_shells_id_and_session_and_rejects_malformed_frames() {
        let mut frame = Request { id: 99, action: KILL, service: 3, session: 77, generation: 2, pid: 0 }.encode();
        let request = Request::from_shell(&frame).unwrap();
        assert_eq!((request.id, request.session), (0, 0));
        assert!(Request::from_shell(&frame[..31]).is_err());
        assert!(Request::from_shell(&[&frame[..], &[0]].concat()).is_err(), "one whole frame, no more");
        frame[12] = 6;
        assert!(Request::from_shell(&frame).is_err());
        frame[12] = 0;
        assert!(Request::from_shell(&frame).is_err());
        frame[12] = KILL;
        frame[0] = b'X';
        assert!(Request::from_shell(&frame).is_err());
    }

    #[test]
    fn the_command_line_requires_an_incarnation_for_every_action() {
        assert_eq!(parse(&["status"]).unwrap().request.action, STATUS);
        assert_eq!(parse(&["status", "logd"]).unwrap().request.service, 3);
        assert_eq!(parse(&["history", "fsd"]).unwrap().request.service, 2);
        let stop = parse(&["stop", "logd@3"]).unwrap();
        assert_eq!((stop.request.action, stop.request.service, stop.request.generation, stop.restart), (STOP, 3, 3, false));
        let restart = parse(&["restart", "logd@4"]).unwrap();
        assert_eq!((restart.request.action, restart.restart), (STOP, true));
        assert_eq!(parse(&["kill", "logd@1"]).unwrap().request.action, KILL);
        assert_eq!(parse(&["start", "logd@1"]).unwrap().request.action, START);
        let named = parse(&["kill", "logd@2:17"]).unwrap().request;
        assert_eq!((named.generation, named.pid), (2, 17));
        assert_eq!(parse(&["stop", "logd@2"]).unwrap().request.pid, 0);
        for bad in [
            &["stop", "logd"][..],
            &["stop", "logd@"],
            &["stop", "logd@0"],
            &["stop", "logd@x"],
            &["stop", "nosuch@1"],
            &["kill"],
            &["status", "logd", "extra"],
            &["history"],
            &[],
            &["signal", "logd@1"],
            &["stop", "logd@1:"],
            &["stop", "logd@1:0"],
            &["stop", "logd@1:x"],
            &["stop", "logd@:4"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert!(parse(&["stop", "logd"]).unwrap_err().contains("svc status logd"));
    }

    fn reply(id: u32, verdict: u8, reason: u8, text: &str) -> Vec<u8> {
        let mut out = REPLY_MAGIC.to_vec();
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&[verdict, reason]);
        out.extend_from_slice(&(text.len() as u16).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out
    }

    fn reader(mut stream: Vec<u8>) -> impl FnMut(&mut [u8]) -> Result<bool, String> {
        move |buffer: &mut [u8]| {
            if stream.len() < buffer.len() {
                return Ok(false);
            }
            buffer.copy_from_slice(&stream[..buffer.len()]);
            stream.drain(..buffer.len());
            Ok(true)
        }
    }

    #[test]
    fn a_late_answer_to_an_earlier_request_is_discarded() {
        let request = Request { id: 5, action: STOP, service: 3, session: 1, generation: 2, pid: 0 };
        let mut stream = reply(4, 1, 0, "late\n");
        stream.extend(reply(5, 2, 4, "refused reason=stale_incarnation\n"));
        let mut sent = Vec::new();
        let result = exchange(&request, |bytes| { sent.extend_from_slice(bytes); Ok(()) }, reader(stream));
        assert_eq!(sent, request.encode());
        assert_eq!(result, Exchange::Reply { verdict: Verdict::Refused, text: "refused reason=stale_incarnation\n".into() });
        assert_eq!(answer(&request, &result).0, 1);
    }

    #[test]
    fn no_answer_is_outcome_unknown_not_success_or_refusal() {
        let request = Request { id: 6, action: KILL, service: 3, session: 1, generation: 2, pid: 0 };
        let result = exchange(&request, |_| Ok(()), reader(Vec::new()));
        assert_eq!(result, Exchange::NoAnswer);
        let (status, text) = answer(&request, &result);
        assert_eq!(status, 3);
        assert!(text.contains("outcome is unknown"), "{text}");
        let result = exchange(&request, |_| Err("closed".into()), reader(Vec::new()));
        assert_eq!(answer(&request, &result).0, 3);
        let mut truncated = reply(6, 1, 0, "dispatched\n");
        truncated.pop();
        assert!(matches!(exchange(&request, |_| Ok(()), reader(truncated)), Exchange::Broken(_)));
        let result = exchange(&request, |_| Ok(()), reader(reply(6, 1, 0, "x\n")));
        assert_eq!(answer(&request, &result), (0, "x\n".into()));
        assert!(matches!(exchange(&request, |_| Ok(()), reader(reply(6, 1, 3, ""))), Exchange::Broken(_)));
        assert!(matches!(exchange(&request, |_| Ok(()), reader(reply(6, 2, 0, ""))), Exchange::Broken(_)));
    }

    #[test]
    fn outcomes_are_read_for_the_one_request_id() {
        let stop = Request { id: 7, action: STOP, service: 3, session: 0, generation: 3, pid: 12 };
        let start = Request { action: START, ..stop };
        let base = "tick=1 service-control id=7 session=2 action=stop service=logd generation=3 pid=12";
        let history = format!("{base} transition=requested\n{base} transition=dispatched mode=graceful deadline_ticks=2000\n\
tick=9 service-control id=17 session=2 action=stop service=logd generation=3 pid=12 transition=exited status=0 reaped=yes settlement=unknown\n");
        assert_eq!(dispatched_id(&history), Some(7));
        assert_eq!(outcome(&history, 7, &stop), (vec![], None));
        let history = format!("{history}{base} transition=dispatched mode=forced cause=deadline\n\
{base} transition=outcome-unknown reason=no_reap_within_ticks=1000\n");
        let (lines, result) = outcome(&history, 7, &stop);
        assert_eq!(result, Some(Final::OutcomeUnknown));
        assert_eq!(lines.len(), 2);
        let done = format!("{history}{base} transition=killed reaped=yes settlement=unknown\n");
        assert_eq!(outcome(&done, 7, &stop).1, Some(Final::Done));
        assert_eq!(outcome(&done, 7, &start).1, Some(Final::Unverified), "a start never ends at killed");
        let started = "tick=5 service-control id=8 session=2 action=start service=logd generation=4 pid=13 transition=started replaces=3\n";
        assert_eq!(outcome(started, 8, &Request { id: 8, ..start }).1, Some(Final::Done));
        assert_eq!(outcome(started, 8, &Request { id: 8, ..stop }).1, Some(Final::Unverified));
    }

    #[test]
    fn an_end_without_the_reap_marker_or_this_requests_identity_is_never_success() {
        let stop = Request { id: 7, action: STOP, service: 3, session: 0, generation: 3, pid: 12 };
        let base = "service-control id=7 session=2 action=stop service=logd generation=3 pid=12";
        for (line, why) in [
            (format!("{base} transition=exited status=0\n"), "no reap marker"),
            (format!("{base} transition=killed reaped=yes\n"), "no settlement"),
            (format!("{base} transition=exited status=0 reaped=no settlement=unknown\n"), "not reaped"),
            (format!("{base} transition=exited status=0 reaped=yes settlement=complete\n"), "claims settlement"),
            ("service-control id=7 session=2 action=stop service=fsd generation=3 pid=12 transition=exited status=0 reaped=yes settlement=unknown\n".to_string(), "another service"),
            ("service-control id=7 session=2 action=stop service=logd generation=4 pid=12 transition=exited status=0 reaped=yes settlement=unknown\n".to_string(), "another generation"),
            ("service-control id=7 session=2 action=kill service=logd generation=3 pid=12 transition=killed reaped=yes settlement=unknown\n".to_string(), "another action"),
            (format!("{base} transition=started replaces=3\n"), "a start record for a stop"),
        ] {
            assert_eq!(outcome(&line, 7, &stop).1, Some(Final::Unverified), "{why}");
        }
        let start = Request { action: START, ..stop };
        let wrong = "service-control id=7 session=2 action=start service=logd generation=5 pid=14 transition=started replaces=2\n";
        assert_eq!(outcome(wrong, 7, &start).1, Some(Final::Unverified), "replaces another generation");
    }

    #[test]
    fn the_pid_is_the_one_init_reports_for_that_generation_only() {
        let status = "service=sshd state=running pid=3 control=essential\n\
service=logd state=running generation=4 pid=21 crash_restarts=0 control=operator\n";
        assert_eq!(pid_for(status, 3, 4), Some(21));
        assert_eq!(pid_for(status, 3, 3), None, "another generation names no pid");
        assert_eq!(pid_for(status, 1, 4), None, "another service's line is not read");
        let stopped = "service=logd state=stopped generation=4 pid=21 by=operator reaped=yes settlement=unknown crash_restarts=0\n";
        assert_eq!(pid_for(stopped, 3, 4), Some(21));
        assert_eq!(pid_for("service=logd state=pending crash_restarts=0\n", 3, 4), None);
        assert_eq!(pid_for("service=logd state=running generation=4 pid=0 crash_restarts=0\n", 3, 4), None, "pid 0 names no process");
    }

    #[test]
    fn identities_are_boot_unique_and_sessions_never_merge() {
        let request = Request::from_shell(&Request { id: 0, action: STATUS, service: 0, session: 0, generation: 0, pid: 0 }.encode()).unwrap();
        let mut stamper = Stamper::new();
        let first = stamper.stamp(request, 7).unwrap();
        let second = stamper.stamp(request, 7).unwrap();
        assert_eq!((first.id, second.id, first.session), (1, 2, 7));
        assert_eq!(stamper.stamp(request, 65_535).unwrap().session, 65_535);
        assert!(stamper.stamp(request, 65_536).unwrap_err().contains("does not fit"));
        assert!(stamper.stamp(request, u64::MAX).is_err());
        let mut last = Stamper::starting_at(u32::MAX - 1);
        assert_eq!(last.stamp(request, 1).unwrap().id, u32::MAX - 1);
        assert_eq!(last.stamp(request, 1).unwrap().id, u32::MAX);
        assert!(last.stamp(request, 1).unwrap_err().contains("used up"), "never wraps to a used id");
        assert!(last.stamp(request, 1).is_err());
    }

    #[test]
    fn an_unnamed_pid_is_refused_with_the_incarnation_and_where_to_look() {
        let request = Request { id: 0, action: STOP, service: 3, session: 0, generation: 2, pid: 0 };
        assert_eq!(no_such_incarnation(&request), "svc: init reports no logd@2 (see svc status logd); nothing sent (name its pid, as logd@2:PID, to send the request to init anyway)\n");
    }
}

#[test]
fn ssh_outcomes_require_listener_or_complete_custody(){
    let ask=parse(&["start","sshd@4"]).unwrap().request;
    let result=|text:&str|outcome(text,8,&ask).1;
    let record="service=sshd id=8 action=start generation=5 transition=started replaces=4";
    assert_ne!(result(record),Some(Final::Done));
    assert_eq!(result(&format!("{record} listener=yes")),Some(Final::Done));
    let stop=parse(&["stop","sshd@5"]).unwrap().request;
    let record="service=sshd id=9 action=stop generation=5 transition=stopped reaped=yes";
    assert_ne!(outcome(record,9,&stop).1,Some(Final::Done));
    assert_eq!(outcome(&format!("{record} settlement=complete"),9,&stop).1,Some(Final::Done));
    assert!(parse(&["restart","sshd@5"]).is_err());
}
