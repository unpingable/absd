//! One child-pipe read, with readiness supplied by the ABSD backend.
use crate::control::{Decoder, Frame};
use std::io;
use std::time::{Duration, Instant};

pub(crate) fn read<P>(
    pipe: &mut Option<P>,
    bytes: &mut [u8],
    info: impl FnOnce(&P) -> Result<[u64; 4], i64>,
    transfer: impl FnOnce(&P, &mut [u8]) -> Result<usize, i64>,
) -> io::Result<Option<usize>> {
    let Some(p) = pipe.as_ref() else {
        return Ok(Some(0));
    };
    // Querying readiness does not consume bytes. Only skip an empty pipe
    // that still has a writer; buffered data and EOF retain the timed read.
    // Query failures also use the existing read/error path.
    if !worth_reading(info(p)) {
        return Ok(None);
    }
    match transfer(p, bytes) {
        Ok(0) => {
            *pipe = None;
            Ok(Some(0))
        }
        Ok(n) => Ok(Some(n)),
        Err(-110) => Ok(None),
        Err(code) => {
            *pipe = None;
            Err(io::Error::other(format!("pipe read {code}")))
        }
    }
}

/// Whether a bounded read can do anything but wait out its tick: buffered
/// bytes, end of stream (no writer), or a pipe that could not be inspected.
/// An empty pipe with a live writer has nothing for this pass.
pub(crate) fn worth_reading(info: Result<[u64; 4], i64>) -> bool {
    !matches!(info, Ok([0, _, _, writers]) if writers > 0)
}

/// The next whole frame from a session control requests pipe. What the
/// decoder already holds comes first. Otherwise the pipe is looked at once
/// every `interval`, and read only when the look finds bytes, the pipe's end
/// or a pipe it cannot inspect: the bounded read of an empty pipe finds
/// nothing and waits out its ticks, and this runs in every pass over every
/// session (#263).
pub(crate) fn control_frame(
    decoder: &mut Decoder,
    next_look: &mut Instant,
    now: Instant,
    interval: Duration,
    info: impl FnOnce() -> Result<[u64; 4], i64>,
    transfer: impl FnOnce(&mut [u8]) -> Result<usize, i64>,
) -> Result<Option<Frame>, String> {
    match decoder.next() {
        Ok(Some(frame)) => return Ok(Some(frame)),
        Ok(None) if now < *next_look => return Ok(None),
        Ok(None) => {}
        Err(_) => return Err("malformed request".to_string()),
    }
    *next_look = now + interval;
    if !worth_reading(info()) {
        return Ok(None);
    }
    let mut buf = [0u8; 256];
    match transfer(&mut buf) {
        Ok(0) => Err("the shell closed it".to_string()),
        Ok(n) => {
            decoder.push(&buf[..n]);
            decoder.next().map_err(|_| "malformed request".to_string())
        }
        Err(-110) => Ok(None),
        Err(code) => Err(format!("requests pipe: {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{control_frame, read, worth_reading};
    use crate::control::{self, Decoder, Frame};
    use std::time::{Duration, Instant};
    const LOOK: Duration = Duration::from_millis(10);
    /// The requests pipe as `control_frame` sees it. A read of an empty pipe
    /// with a live writer is the timed read: nothing, after its ticks.
    struct Requests {
        bytes: Vec<u8>,
        writers: u64,
        hidden: bool,
        reads: Vec<Result<usize, i64>>,
        decoder: Decoder,
        next_look: Instant,
    }
    impl Requests {
        fn new(start: Instant) -> Self {
            Self { bytes: Vec::new(), writers: 1, hidden: false, reads: Vec::new(), decoder: Decoder::new(control::REQUESTS), next_look: start }
        }
        fn frame(&mut self, now: Instant) -> Result<Option<Frame>, String> {
            let Self { bytes, writers, hidden, reads, decoder, next_look } = self;
            let info = if *hidden { Err(-9) } else { Ok([bytes.len() as u64, 4096, 1, *writers]) };
            control_frame(decoder, next_look, now, LOOK, || info, |out| {
                let got = if bytes.is_empty() && *writers > 0 {
                    Err(-110)
                } else {
                    let n = out.len().min(bytes.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    bytes.drain(..n);
                    Ok(n)
                };
                reads.push(got);
                got
            })
        }
    }
    #[test]
    fn an_idle_control_channel_costs_no_timed_read() {
        let start = Instant::now();
        let mut pipe = Requests::new(start);
        for ms in 0..100 {
            assert_eq!(pipe.frame(start + Duration::from_millis(ms)), Ok(None));
        }
        assert_eq!(pipe.reads, [], "an empty pipe with a live writer costs each read its ticks");
    }
    #[test]
    fn a_request_is_read_at_the_first_look_after_it_arrives() {
        let start = Instant::now();
        let mut pipe = Requests::new(start);
        assert_eq!(pipe.frame(start), Ok(None));
        pipe.bytes = control::encode(control::LIST, &[]).unwrap();
        let before = start + LOOK - Duration::from_millis(1);
        assert_eq!(pipe.frame(before), Ok(None), "looks keep their interval");
        assert!(matches!(pipe.frame(start + LOOK), Ok(Some(Frame::List))));
        assert_eq!(pipe.reads, [Ok(3)]);
    }
    #[test]
    fn requests_that_arrived_together_need_no_further_look() {
        let start = Instant::now();
        let mut pipe = Requests::new(start);
        pipe.bytes = [control::encode(control::LIST, &[]).unwrap(), control::encode(control::MACHINE, b"halt").unwrap()].concat();
        assert!(matches!(pipe.frame(start), Ok(Some(Frame::List))));
        assert!(matches!(pipe.frame(start), Ok(Some(Frame::Machine(text))) if text == "halt"));
        assert_eq!(pipe.reads.len(), 1);
    }
    #[test]
    fn a_closed_control_channel_is_still_found() {
        let start = Instant::now();
        let mut pipe = Requests::new(start);
        pipe.writers = 0;
        assert_eq!(pipe.frame(start), Err("the shell closed it".to_string()));
        assert_eq!(pipe.reads, [Ok(0)]);
    }
    #[test]
    fn a_control_channel_that_cannot_be_inspected_keeps_the_timed_read() {
        let start = Instant::now();
        let mut pipe = Requests::new(start);
        pipe.hidden = true;
        assert_eq!(pipe.frame(start), Ok(None));
        assert_eq!(pipe.reads, [Err(-110)]);
        assert_eq!(pipe.frame(start + Duration::from_millis(9)), Ok(None));
        assert_eq!(pipe.reads.len(), 1, "one read per look");
        pipe.bytes = control::encode(control::LIST, &[]).unwrap();
        assert!(matches!(pipe.frame(start + LOOK), Ok(Some(Frame::List))));
    }
    #[test]
    fn a_malformed_request_and_a_pipe_error_end_the_channel() {
        let start = Instant::now();
        let mut pipe = Requests::new(start);
        pipe.bytes = vec![0xff, 0, 0];
        assert_eq!(pipe.frame(start), Err("malformed request".to_string()));
        let mut decoder = Decoder::new(control::REQUESTS);
        let mut next = start;
        let got = control_frame(&mut decoder, &mut next, start, LOOK, || Ok([1, 0, 1, 1]), |_| Err(-9));
        assert_eq!(got, Err("requests pipe: -9".to_string()));
    }
    #[test]
    fn only_an_empty_pipe_with_a_live_writer_is_skipped() {
        assert!(!worth_reading(Ok([0, 256, 1, 1])));
        assert!(!worth_reading(Ok([0, 256, 1, 2])));
        assert!(worth_reading(Ok([1, 255, 1, 1])), "buffered bytes");
        assert!(worth_reading(Ok([0, 256, 1, 0])), "end of stream");
        assert!(worth_reading(Ok([3, 253, 1, 0])), "bytes left by a writer that closed");
        assert!(worth_reading(Err(-9)), "an unknown pipe keeps the existing read");
    }
    use std::{cell::Cell, rc::Rc};
    struct Pipe(Rc<Cell<usize>>);
    impl Drop for Pipe {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    fn pipe() -> (Option<Pipe>, Rc<Cell<usize>>) {
        let dropped = Rc::new(Cell::new(0));
        (Some(Pipe(dropped.clone())), dropped)
    }
    #[test]
    fn empty_live_pipe_does_not_wait_or_drop() {
        let (mut p, dropped) = pipe();
        let got = read(
            &mut p,
            &mut [0; 8],
            |_| Ok([0, 256, 1, 1]),
            |_, _| panic!("empty live pipe must not issue timed read"),
        );
        assert_eq!(got.unwrap(), None);
        assert!(p.is_some());
        assert_eq!(dropped.get(), 0);
    }
    #[test]
    fn buffered_bytes_are_delivered_even_after_last_writer_closes() {
        let (mut p, dropped) = pipe();
        let mut bytes = [0; 8];
        let got = read(
            &mut p,
            &mut bytes,
            |_| Ok([3, 253, 1, 0]),
            |_, out| {
                out[..3].copy_from_slice(b"abc");
                Ok(3)
            },
        );
        assert_eq!(got.unwrap(), Some(3));
        assert_eq!(&bytes[..3], b"abc");
        assert!(p.is_some());
        assert_eq!(
            read(&mut p, &mut bytes, |_| Ok([0, 256, 1, 0]), |_, _| Ok(0)).unwrap(),
            Some(0)
        );
        assert!(p.is_none());
        assert_eq!(dropped.get(), 1);
    }
    #[test]
    fn readiness_to_read_timeout_keeps_pipe_open() {
        let (mut p, dropped) = pipe();
        assert_eq!(
            read(
                &mut p,
                &mut [0; 8],
                |_| Ok([1, 255, 1, 1]),
                |_, _| Err(-110)
            )
            .unwrap(),
            None
        );
        assert!(p.is_some());
        assert_eq!(dropped.get(), 0);
    }
    #[test]
    fn query_failure_falls_back_to_existing_read_success() {
        let (mut p, _) = pipe();
        assert_eq!(
            read(&mut p, &mut [0; 8], |_| Err(-9), |_, _| Ok(2)).unwrap(),
            Some(2)
        );
        assert!(p.is_some());
    }
    #[test]
    fn query_failure_preserves_read_error_and_drop() {
        let (mut p, dropped) = pipe();
        let error = read(&mut p, &mut [0; 8], |_| Err(-14), |_, _| Err(-9)).unwrap_err();
        assert_eq!(error.to_string(), "pipe read -9");
        assert!(p.is_none());
        assert_eq!(dropped.get(), 1);
    }
    #[test]
    fn absent_pipe_is_eof_without_query_or_transfer() {
        let mut p: Option<Pipe> = None;
        assert_eq!(
            read(
                &mut p,
                &mut [0; 8],
                |_| panic!("absent query"),
                |_, _| panic!("absent read")
            )
            .unwrap(),
            Some(0)
        );
    }
    #[test]
    fn both_ready_streams_progress_and_empty_stderr_does_not_wait() {
        let (mut out, _) = pipe();
        let (mut err, _) = pipe();
        let mut calls = 0;
        for p in [&mut out, &mut err] {
            assert_eq!(
                read(
                    p,
                    &mut [0; 8],
                    |_| Ok([2, 254, 1, 1]),
                    |_, _| {
                        calls += 1;
                        Ok(2)
                    }
                )
                .unwrap(),
                Some(2)
            );
        }
        assert_eq!(calls, 2);
        assert_eq!(
            read(
                &mut err,
                &mut [0; 8],
                |_| Ok([0, 256, 1, 1]),
                |_, _| panic!("empty stderr wait")
            )
            .unwrap(),
            None
        );
    }
}
