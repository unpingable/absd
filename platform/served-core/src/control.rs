//! The session control protocol: what sshd and an interactive session's
//! shell say to each other on the session control channel (startup roles
//! 16 and 17, the runtime's `absd_runtime::session`), beside the session's
//! standard streams. Pure and platform-independent; `/bin/absd-sh`
//! includes this file by path.
//!
//! A frame is `u8 kind, u16 length (little-endian), length bytes`.
//! CONFIG permits [`MAX_APPLY_REQUEST`] payload bytes; other kinds, including
//! bounded replies, permit at most [`MAX_PAYLOAD`].
//!
//! sshd to the shell (the events pipe):
//!
//! * [`INTERRUPT`]: ^C was typed on the session's terminal (no payload).
//!   The shell acts on it while a command line runs; one that waits in the
//!   channel when the shell reads its next line was typed at the prompt,
//!   and the shell discards it.
//! * [`REPLY`]: the answer to the shell's request, `u8 status` then text.
//! * [`END`]: the session has ended (the client went away, the idle
//!   timeout passed, or the system is going down) (no payload). The shell
//!   kills and reaps every command it is running and exits; sshd gives it
//!   a bounded time to do so before it kills the shell itself.
//!
//! The shell to sshd (the requests pipe), one at a time, each answered by
//! one [`REPLY`]:
//!
//! * [`MACHINE`]: the words of a `shutdown` or `reboot` command, decided by
//!   sshd exactly as the same `exec` would be;
//! * [`LIST`]: this session's processes (no payload). The channel names
//!   the session: there is no way to ask about another.
//! * [`INPUT_MODE`]: one byte, 1 for the primary prompt, 2 for a continuation, 0 for
//!   program/script input. A primary-prompt request may append NUL and sorted
//!   newline-separated UTF-8 command names read by the shell from /bin. The
//!   terminal uses them for command-name completion. Other modes carry no
//!   candidates. The acknowledgement precedes
//!   the prompt/read or command. Commands never inherit these ends; no shared reply race.
//!   Value 3 acknowledges a just-read shell line: disarm collection while
//!   retaining pending shell input for a possible continuation. It is not
//!   program mode; a matched shell enters mode 0 before execution.
//!   Following terminal cancellation, mode 0 also acknowledges a paused
//!   stdin producer with status INPUT_PAUSED. Only that explicit reply permits
//!   a drain; an ordinary mode-0 acknowledgement does not. The shell drains
//!   its inherited pipe before mode 1/2
//!   resumes input. Prompt acknowledgements never discard the interrupt.
//!   Value 4 refuses the shell's interactive source bound into terminal
//!   quarantine. Status INPUT_REFUSED acknowledges that bounded state; it
//!   does not end the channel. PTY acknowledgements carry paste-record-v2,
//!   selecting the matched length-prefixed stdin reader.
//!   The local console instead advertises plain-discard-v1, without records.
//!   Its mode-4 reply is INPUT_PAUSED; explicit cancellation must then arrive
//!   before mode 0 can acknowledge recovery with INPUT_PAUSED. The shell drains
//!   while paused. Mode 1/2 refuses rearm until the local pending input is empty.
//!   Value 5 releases an ordinary program-input cancellation after the shell
//!   observes an ignored INT. It has no reply. Prompt and quarantine fences
//!   keep their existing recovery paths.
//!
//! * [`PROMPT_TEXT`] sets the primary prompt for terminal redraws. Acknowledged.
//!
//! * [`PATH_QUERY`] and [`PATH_ANSWER`] are asynchronous, correlated
//!   editor messages, outside the request/acknowledgement exchange. The
//!   query goes to the primary prompt reader and never into session stdin.
//!
//! * [`NET_RELEASE`]: one byte, the index (0 or 1) of one of the shell's
//!   #225 network request channels (startup roles 26/27). sshd answers with
//!   a [`REPLY`] once it has *observed* that no command holds that channel
//!   any more (and revoked the scope that ended with it), so the shell
//!   never hands a channel to a new command while the old scope is live.
//!   The message defines no scope boundary: those come from the channel's
//!   holders as the kernel counts them (`appnet_session.rs`).
//!
//! A malformed frame ends the conversation: the reader stops using the
//! channel.

pub const INTERRUPT: u8 = 1;
pub const REPLY: u8 = 2;
pub const END: u8 = 3;
pub const MACHINE: u8 = 16;
pub const LIST: u8 = 17;
/// Program input (0), primary prompt (1), continuation prompt (2). Acknowledged.
pub const INPUT_MODE: u8 = 18;
pub const INPUT_RESUME: u8 = 5;
pub const CLOCK: u8 = 19;
pub const INPUT_REFUSED: u8 = 3;
/// The server has actually paused its stdin producer. Only this reply
/// permits the shell to drain that pipe before rearming input.
pub const INPUT_PAUSED: u8 = 4;
/// Shell-only bounded administration request, validated by the actual owner.
pub const CONFIG: u8 = 20;
pub const FOREGROUND: u8 = 21;
pub const FOREGROUND_EVENT: u8 = 4;
/// #225 channel release (see the module text).
pub const NET_RELEASE: u8 = 22;
/// Operator service control (absd-coord #134): one whole request frame of
/// `service_request.rs`, relayed by sshd to init, which decides.
pub const SERVICE: u8 = 23;
pub const PATH_QUERY: u8 = 5;
pub const PATH_ANSWER: u8 = 24;
pub const PROMPT_TEXT: u8 = 25;
/// Outbound shell requests understood by the installed worker.
pub const PASSWD: u8 = 26;
pub const NETWORK: u8 = 27;
/// A service request frame is exactly this long.
pub const SERVICE_PAYLOAD: usize = 32;

/// Kinds sshd sends.
pub const EVENTS: &[u8] = &[INTERRUPT, REPLY, END, FOREGROUND_EVENT, PATH_QUERY];
/// Kinds the shell sends.
pub const REQUESTS: &[u8] = &[MACHINE, LIST, INPUT_MODE, CLOCK, CONFIG, FOREGROUND, NET_RELEASE, SERVICE, PATH_ANSWER, PROMPT_TEXT, PASSWD, NETWORK];

pub const MAX_PAYLOAD: usize = 8192;
// Each includer keeps its own copy of the constants, so the file is loaded twice on purpose.
#[allow(clippy::duplicate_mod)]
#[allow(dead_code)]
#[path = "../../fsd/src/config_components.rs"]
mod config_bounds;
pub use config_bounds::MAX_APPLY_REQUEST;
fn payload_limit(kind: u8) -> usize {
    if matches!(kind, PASSWD | NETWORK) {
        0
    } else if matches!(kind, FOREGROUND | FOREGROUND_EVENT) {
        60
    } else if kind == NET_RELEASE {
        1
    } else if kind == SERVICE {
        SERVICE_PAYLOAD
    } else if kind == CONFIG {
        MAX_APPLY_REQUEST
    } else {
        MAX_PAYLOAD
    }
}
const HEADER: usize = 3;

pub fn encode(kind: u8, payload: &[u8]) -> Result<Vec<u8>, Malformed> {
    if payload.len() > payload_limit(kind) {
        return Err(Malformed);
    }
    let length = payload.len();
    let mut frame = Vec::with_capacity(HEADER + length);
    frame.push(kind);
    frame.extend_from_slice(&(length as u16).to_le_bytes());
    frame.extend_from_slice(&payload[..length]);
    Ok(frame)
}

pub fn interrupt() -> Vec<u8> {
    encode(INTERRUPT, b"").expect("empty interrupt")
}

pub fn end() -> Vec<u8> {
    encode(END, b"").expect("empty end")
}

pub fn reply(status: u8, text: &str) -> Vec<u8> {
    let mut payload = vec![status];
    // Cut on a character boundary so the text stays UTF-8.
    let mut end = text.len().min(MAX_PAYLOAD - 1);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    payload.extend_from_slice(&text.as_bytes()[..end]);
    encode(REPLY, &payload).expect("bounded reply")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Interrupt,
    Reply { status: u8, text: String },
    End,
    Machine(String),
    Passwd,
    Network,
    Clock(String),
    List,
    InputMode(u8, Vec<String>),
    Configuration(Vec<u8>),
    Foreground(Vec<u8>),
    ForegroundEvent(Vec<u8>),
    NetRelease(u8),
    Service(Vec<u8>),
    PathQuery(Vec<u8>),
    PathAnswer(Vec<u8>),
    PromptText(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// Reassembles frames from a byte stream (a pipe delivers them in pieces)
/// and accepts only the kinds one direction may carry.
pub struct Decoder {
    allowed: &'static [u8],
    buffer: Vec<u8>,
}

impl Decoder {
    pub fn new(allowed: &'static [u8]) -> Self {
        Decoder {
            allowed,
            buffer: Vec::new(),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// The next whole frame, `Ok(None)` until one has arrived.
    pub fn next(&mut self) -> Result<Option<Frame>, Malformed> {
        if self.buffer.len() < HEADER {
            return Ok(None);
        }
        let kind = self.buffer[0];
        let length = u16::from_le_bytes([self.buffer[1], self.buffer[2]]) as usize;
        if !self.allowed.contains(&kind) || length > payload_limit(kind) {
            return Err(Malformed);
        }
        if self.buffer.len() < HEADER + length {
            return Ok(None);
        }
        let payload: Vec<u8> = self.buffer.drain(..HEADER + length).skip(HEADER).collect();
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).map_err(|_| Malformed);
        match kind {
            INTERRUPT if payload.is_empty() => Ok(Some(Frame::Interrupt)),
            END if payload.is_empty() => Ok(Some(Frame::End)),
            REPLY => {
                let (&status, rest) = payload.split_first().ok_or(Malformed)?;
                Ok(Some(Frame::Reply {
                    status,
                    text: text(rest)?,
                }))
            }
            PATH_QUERY => Ok(Some(Frame::PathQuery(payload))),
            PATH_ANSWER => Ok(Some(Frame::PathAnswer(payload))),
            PROMPT_TEXT if payload.len() <= 1024 => {
                let prompt = text(&payload)?;
                if prompt.chars().any(char::is_control) { return Err(Malformed); }
                Ok(Some(Frame::PromptText(prompt)))
            }
            MACHINE => Ok(Some(Frame::Machine(text(&payload)?))),
            CLOCK => Ok(Some(Frame::Clock(text(&payload)?))),
            FOREGROUND if !payload.is_empty() => Ok(Some(Frame::Foreground(payload))),
            FOREGROUND_EVENT if !payload.is_empty() => Ok(Some(Frame::ForegroundEvent(payload))),
            CONFIG if !payload.is_empty() => Ok(Some(Frame::Configuration(payload))),
            PASSWD if payload.is_empty() => Ok(Some(Frame::Passwd)),
            NETWORK if payload.is_empty() => Ok(Some(Frame::Network)),
            LIST if payload.is_empty() => Ok(Some(Frame::List)),
            NET_RELEASE if payload.len() == 1 && payload[0] <= 1 => Ok(Some(Frame::NetRelease(payload[0]))),
            SERVICE if payload.len() == SERVICE_PAYLOAD => Ok(Some(Frame::Service(payload))),
            INPUT_MODE if !payload.is_empty() && payload[0] <= INPUT_RESUME => {
                let candidates = if payload.len() == 1 {
                    Vec::new()
                } else {
                    if payload[0] != 1 || payload[1] != 0 { return Err(Malformed); }
                    payload[2..]
                        .split(|b| *b == b'\n')
                        .map(|name| {
                            if name.is_empty() || name.iter().any(|b| *b < 0x20 || *b == 0x7f) {
                                return Err(Malformed);
                            }
                            std::str::from_utf8(name).map(str::to_string).map_err(|_| Malformed)
                        })
                        .collect::<Result<Vec<_>, _>>()?
                };
                Ok(Some(Frame::InputMode(payload[0], candidates)))
            }
            _ => Err(Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_frame_must_not_publish_a_valid_prefix() {
        let mut payload = vec![5];
        payload.extend_from_slice(&2u64.to_le_bytes());
        for (component, length) in [(0u8, 4096u16), (1, 4081), (2, 1)] {
            payload.push(component);
            payload.extend_from_slice(&length.to_le_bytes());
            payload.extend(std::iter::repeat_n(b'x', usize::from(length)));
        }
        assert_eq!(payload.len(), 8196);
        let frame = encode(CONFIG, &payload).unwrap();
        let mut decoder = Decoder::new(REQUESTS);
        for chunk in frame.chunks(256) {
            decoder.push(chunk);
        }
        assert_eq!(
            decoder.next(),
            Ok(Some(Frame::Configuration(payload))),
            "CONFIG was clipped after a complete replacement tuple"
        );
    }

    #[test]
    fn net_release_is_one_bounded_byte_from_the_shell_only() {
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&encode(NET_RELEASE, &[0]).unwrap());
        decoder.push(&encode(NET_RELEASE, &[1]).unwrap());
        assert_eq!(decoder.next(), Ok(Some(Frame::NetRelease(0))));
        assert_eq!(decoder.next(), Ok(Some(Frame::NetRelease(1))));
        assert!(encode(NET_RELEASE, &[0, 0]).is_err());
        for payload in [&[2u8][..], &[][..], &[0, 0][..]] {
            let mut decoder = Decoder::new(REQUESTS);
            decoder.push(&[NET_RELEASE, payload.len() as u8, 0]);
            decoder.push(payload);
            assert_eq!(decoder.next(), Err(Malformed), "{payload:?}");
        }
        // sshd never sends it; the shell refuses it as an event.
        let mut decoder = Decoder::new(EVENTS);
        decoder.push(&encode(NET_RELEASE, &[0]).unwrap());
        assert_eq!(decoder.next(), Err(Malformed));
        // A frame split across transfers is reassembled, not misread.
        let frame = encode(MACHINE, b"shutdown").unwrap();
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&frame[..2]);
        assert_eq!(decoder.next(), Ok(None));
        decoder.push(&frame[2..]);
        assert_eq!(decoder.next(), Ok(Some(Frame::Machine("shutdown".into()))));
    }

    #[test]
    fn frames_round_trip_in_pieces() {
        let mut stream = interrupt();
        stream.extend(reply(0, "session 1\n"));
        stream.extend(interrupt());
        stream.extend(end());
        let mut decoder = Decoder::new(EVENTS);
        let mut seen = Vec::new();
        for byte in stream {
            decoder.push(&[byte]);
            while let Some(frame) = decoder.next().unwrap() {
                seen.push(frame);
            }
        }
        assert_eq!(
            seen,
            [
                Frame::Interrupt,
                Frame::Reply {
                    status: 0,
                    text: "session 1\n".into()
                },
                Frame::Interrupt,
                Frame::End,
            ]
        );
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&encode(MACHINE, b"shutdown -r now").unwrap());
        decoder.push(&encode(LIST, b"").unwrap());
        assert_eq!(
            decoder.next(),
            Ok(Some(Frame::Machine("shutdown -r now".into())))
        );
        assert_eq!(decoder.next(), Ok(Some(Frame::List)));
        assert_eq!(decoder.next(), Ok(None));
    }

    #[test]
    fn each_direction_refuses_the_other_and_garbage() {
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&interrupt());
        assert_eq!(decoder.next(), Err(Malformed));
        let mut decoder = Decoder::new(EVENTS);
        decoder.push(&encode(LIST, b"").unwrap());
        assert_eq!(decoder.next(), Err(Malformed));
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&end());
        assert_eq!(decoder.next(), Err(Malformed));
        for bad in [
            encode(INTERRUPT, b"x").unwrap(),
            encode(END, b"x").unwrap(),
            encode(REPLY, b"").unwrap(),
            encode(REPLY, b"\x00\xff").unwrap(),
            vec![REPLY, 0xff, 0xff],
        ] {
            let mut decoder = Decoder::new(EVENTS);
            decoder.push(&bad);
            assert_eq!(decoder.next(), Err(Malformed), "{bad:?}");
        }
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&encode(LIST, b"x").unwrap());
        assert_eq!(decoder.next(), Err(Malformed));
    }

    #[test]
    fn long_replies_are_cut_on_a_character() {
        let text = "\u{e9}".repeat(MAX_PAYLOAD);
        let mut decoder = Decoder::new(EVENTS);
        decoder.push(&reply(3, &text));
        match decoder.next() {
            Ok(Some(Frame::Reply { status: 3, text })) => assert!(text.len() < MAX_PAYLOAD),
            other => panic!("{other:?}"),
        }
    }
}

#[cfg(test)]
mod input_mode_tests {
    use super::*;
    #[test]
    fn read_fence_round_trip_is_distinct_from_application() {
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&encode(INPUT_MODE, &[3]).unwrap());
        assert_eq!(decoder.next(), Ok(Some(Frame::InputMode(3, Vec::new()))));
    }
    #[test]
    fn prompt_mode_round_trip_and_strict_payload() {
        for prompt in [0, 1, 2, 3, 4, INPUT_RESUME] {
            let mut decoder = Decoder::new(REQUESTS);
            for byte in encode(INPUT_MODE, &[prompt]).unwrap() {
                decoder.push(&[byte]);
            }
            assert_eq!(decoder.next(), Ok(Some(Frame::InputMode(prompt, Vec::new()))));
        }
        for payload in [b"".as_slice(), &[6], &[1, 0], &[INPUT_RESUME, 0]] {
            let mut decoder = Decoder::new(REQUESTS);
            decoder.push(&encode(INPUT_MODE, payload).unwrap());
            assert_eq!(decoder.next(), Err(Malformed));
        }
    }

    #[test]
    fn primary_prompt_candidates_are_bounded_utf8_names_only() {
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&encode(INPUT_MODE, b"\x01\0diff\ndirname\ndmesg\nifconfig").unwrap());
        assert_eq!(
            decoder.next(),
            Ok(Some(Frame::InputMode(1, ["diff", "dirname", "dmesg", "ifconfig"].map(str::to_string).to_vec())))
        );
        for payload in [
            b"\x01\0".as_slice(),
            b"\x01\0diff\n",
            b"\x01\0diff\x01name",
            b"\x01\0\xff",
            b"\x00\0ifconfig",
            b"\x02\0ifconfig",
        ] {
            let mut decoder = Decoder::new(REQUESTS);
            decoder.push(&encode(INPUT_MODE, payload).unwrap());
            assert_eq!(decoder.next(), Err(Malformed), "{payload:?}");
        }
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    #[test]
    fn clock_requests_are_directional_and_reassemble() {
        let bytes = encode(CLOCK, b"set 123").unwrap();
        let mut d = Decoder::new(REQUESTS);
        for &b in &bytes[..bytes.len() - 1] {
            d.push(&[b]);
            assert_eq!(d.next(), Ok(None));
        }
        d.push(&bytes[bytes.len() - 1..]);
        assert_eq!(d.next(), Ok(Some(Frame::Clock("set 123".into()))));
        let mut events = Decoder::new(EVENTS);
        events.push(&bytes);
        assert_eq!(events.next(), Err(Malformed));
    }

    #[test]
    fn configuration_limits_and_fragmentation_preserve_whole_frames() {
        // One through five maximal components; 16405 was the bound with four.
        for length in [4108usize, 8207, 12306, 16405, 20504] {
            let bytes = vec![0xa5; length];
            let frame = encode(CONFIG, &bytes).unwrap();
            assert_eq!(frame.len(), length + 3);
            for chunk_size in [1, 256, 1024] {
                let mut d = Decoder::new(REQUESTS);
                let mut sent = 0;
                for chunk in frame.chunks(chunk_size) {
                    d.push(chunk);
                    sent += chunk.len();
                    if sent < frame.len() {
                        assert_eq!(d.next(), Ok(None));
                    }
                }
                assert_eq!(d.next(), Ok(Some(Frame::Configuration(bytes.clone()))));
                assert_eq!(d.next(), Ok(None));
            }
        }
        assert_eq!(MAX_APPLY_REQUEST, 20504);
        assert_eq!(encode(CONFIG, &vec![1; 20505]), Err(Malformed));
        assert_eq!(encode(MACHINE, &vec![b'x'; 8193]), Err(Malformed));
        assert_eq!(encode(MACHINE, &vec![b'x'; 8192]).unwrap().len(), 8195);
        let mut d = Decoder::new(REQUESTS);
        d.push(&[CONFIG, 0x19, 0x50]);
        assert_eq!(
            d.next(),
            Err(Malformed),
            "advertised 20505 must fail before payload accumulation"
        );
    }
}

#[cfg(test)]
mod foreground_tests {
    use super::*;
    #[test]
    fn foreground_is_bounded_and_directional() {
        let bytes = vec![7; 60];
        let encoded = encode(21, &bytes).unwrap();
        let mut requests = Decoder::new(REQUESTS);
        requests.push(&encoded);
        assert_eq!(requests.next(), Ok(Some(Frame::Foreground(bytes.clone()))));
        let mut events = Decoder::new(EVENTS);
        events.push(&encoded);
        assert_eq!(events.next(), Err(Malformed));
        assert_eq!(encode(21, &[0;61]), Err(Malformed));
        let mut requests = Decoder::new(REQUESTS);
        requests.push(&[21,61,0]);
        assert_eq!(requests.next(), Err(Malformed));
        let mut events = Decoder::new(EVENTS);
        events.push(&encode(4,&bytes).unwrap());
        assert_eq!(events.next(), Ok(Some(Frame::ForegroundEvent(bytes))));
    }

    #[test]
    fn a_service_request_is_one_whole_frame_from_the_shell_only() {
        let frame = [7u8; SERVICE_PAYLOAD];
        let mut decoder = Decoder::new(REQUESTS);
        decoder.push(&encode(SERVICE, &frame).unwrap());
        assert_eq!(decoder.next(), Ok(Some(Frame::Service(frame.to_vec()))));
        assert!(encode(SERVICE, &[0; SERVICE_PAYLOAD + 1]).is_err());
        for length in [0, 1, SERVICE_PAYLOAD - 1] {
            let mut decoder = Decoder::new(REQUESTS);
            decoder.push(&[SERVICE, length as u8, 0]);
            decoder.push(&vec![0; length]);
            assert_eq!(decoder.next(), Err(Malformed), "{length}");
        }
        let mut events = Decoder::new(EVENTS);
        events.push(&encode(SERVICE, &frame).unwrap());
        assert_eq!(events.next(), Err(Malformed));
    }
}
