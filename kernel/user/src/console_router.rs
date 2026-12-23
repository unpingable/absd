//! Exclusive physical-input router: the maintenance prefix never reaches shells.
const PREFIX_TIMEOUT_TICKS: u64 = 1000;

#[derive(Default)]
pub struct Router {
    pub maintenance: bool,
    escape_since: Option<u64>,
}
#[derive(Debug, Eq, PartialEq)]
pub enum Action {
    None,
    Forward([u8; 2], usize),
    Kernel,
    Resume,
    Help,
    #[cfg(all(absd_transport, feature = "fault-qualification"))]
    TransportFault,
}
impl Router {
    pub fn input(&mut self, byte: u8, now: u64) -> Action {
        self.input_on_seat(byte, now, false)
    }

    /// With USB in raw graphical mode, UART carries only operator controls.
    pub fn input_on_seat(&mut self, byte: u8, now: u64, graphical: bool) -> Action {
        if matches!(self.escape_since, Some(since) if now.saturating_sub(since) >= PREFIX_TIMEOUT_TICKS)
        {
            self.escape_since = None;
        }
        if self.escape_since.is_some() {
            self.escape_since = None;
            return match byte {
                b'k' => {
                    self.maintenance = true;
                    Action::Kernel
                }
                b'r' => {
                    self.maintenance = false;
                    Action::Resume
                }
                b'?' => Action::Help,
                _ if self.maintenance => Action::None,
                #[cfg(all(absd_transport, feature = "fault-qualification"))]
                b'X' if !graphical => Action::TransportFault,
                3 if graphical => Action::Forward([3, 0], 1),
                b'1' | b'2' => Action::Forward([0x1d, byte], 2),
                _ if graphical => Action::None,
                _ => Action::Forward([0x1d, byte], 2),
            };
        }
        if byte == 0x1d {
            self.escape_since = Some(now);
            Action::None
        } else if self.maintenance || (graphical && byte != 3) {
            Action::None
        } else {
            Action::Forward([byte, 0], 1)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maintenance_never_delivers_input_to_a_retained_shell() {
        let mut r = Router::default();
        assert_eq!(r.input(b'?', 0), Action::Forward([b'?', 0], 1));
        assert_eq!(r.input(0x1d, 0), Action::None);
        assert_eq!(r.input(b'?', 0), Action::Help);
        assert_eq!(r.input(0x1d, 0), Action::None);
        assert_eq!(r.input(b'k', 0), Action::Kernel);
        for &b in b"password\n\x03\x04" {
            assert_eq!(r.input(b, 0), Action::None);
        }
        assert_eq!(r.input(0x1d, 0), Action::None);
        assert_eq!(r.input(b'r', 0), Action::Resume);
        assert_eq!(r.input(b'a', 0), Action::Forward([b'a', 0], 1));
    }
    #[test]
    fn session_switch_prefix_is_whole_across_batches() {
        let mut r = Router::default();
        assert_eq!(r.input(0x1d, 0), Action::None);
        assert_eq!(r.input(b'2', 999), Action::Forward([0x1d, b'2'], 2));
        assert_eq!(r.input(b'x', 999), Action::Forward([b'x', 0], 1));
    }
    #[test]
    fn graphical_uart_keeps_console_selectors_and_interrupt_only() {
        let mut r = Router::default();
        assert_eq!(r.input_on_seat(b'x', 0, true), Action::None);
        assert_eq!(r.input_on_seat(0x1d, 0, true), Action::None);
        assert_eq!(
            r.input_on_seat(b'2', 999, true),
            Action::Forward([0x1d, b'2'], 2)
        );
        assert_eq!(r.input_on_seat(0x1d, 1000, true), Action::None);
        assert_eq!(r.input_on_seat(b'x', 1000, true), Action::None);
        assert_eq!(r.input_on_seat(0x1d, 1000, true), Action::None);
        assert_eq!(r.input_on_seat(3, 1000, true), Action::Forward([3, 0], 1));
        assert_eq!(r.input_on_seat(0x1d, 1000, true), Action::None);
        assert_eq!(r.input_on_seat(b'k', 1000, true), Action::Kernel);
        assert_eq!(r.input_on_seat(0x1d, 1000, true), Action::None);
        assert_eq!(r.input_on_seat(b'r', 1000, true), Action::Resume);
    }
    #[test]
    fn transport_fault_escape_respects_the_build_and_seat() {
        let mut r = Router::default();
        assert_eq!(r.input(b'X', 0), Action::Forward([b'X', 0], 1));
        assert_eq!(r.input(0x1d, 1), Action::None);
        #[cfg(all(absd_transport, feature = "fault-qualification"))]
        assert_eq!(r.input(b'X', 2), Action::TransportFault);
        #[cfg(not(all(absd_transport, feature = "fault-qualification")))]
        assert_eq!(r.input(b'X', 2), Action::Forward([0x1d, b'X'], 2));

        assert_eq!(r.input(0x1d, 3), Action::None);
        assert_eq!(r.input_on_seat(b'X', 4, true), Action::None);
        assert_eq!(r.input(0x1d, 5), Action::None);
        assert_eq!(r.input(b'k', 6), Action::Kernel);
        assert_eq!(r.input(0x1d, 7), Action::None);
        assert_eq!(r.input(b'X', 8), Action::None);
    }

    #[test]
    fn abandoned_prefix_expires_without_forwarding_stale_bytes() {
        let mut r = Router::default();
        assert_eq!(r.input(0x1d, 1000), Action::None);
        assert_eq!(r.input(0x1d, 2000), Action::None);
        assert_eq!(r.input(b'r', 2000), Action::Resume);
        assert_eq!(r.input(0x1d, 3000), Action::None);
        assert_eq!(r.input(b'x', 4000), Action::Forward([b'x', 0], 1));
    }
}

/// Bounded physical-input relay; overflow cancels rather than splicing a command.
pub struct Relay {
    /// Matches the upstream Console FIFO and worker input queue headroom.
    pub pending: [u8; 8192],
    pub count: usize,
    pub dropped: u64,
    pub discard_line: bool,
    poisoned: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishError {
    Timeout,
    Failed,
}
impl Relay {
    pub const fn new() -> Self {
        Self {
            pending: [0; 8192],
            count: 0,
            dropped: 0,
            discard_line: false,
            poisoned: false,
        }
    }
    /// Publish complete routed units against fresh pipe metadata. The caller
    /// owns the sole writer; `max_write` is its actual transfer wrapper limit.
    pub fn publish(
        &mut self,
        readers: u64,
        writers: u64,
        space: usize,
        max_write: usize,
        write: impl FnOnce(&[u8]) -> Result<usize, PublishError>,
    ) {
        if self.poisoned || self.count == 0 {
            return;
        }
        // Fresh pipe_info must establish init as the only writer. Readers can
        // only free space before the write; they never split our publication.
        if writers != 1 {
            self.poison();
            return;
        }
        if readers == 0 {
            return;
        }
        let limit = self.count.min(space).min(max_write);
        let mut length = 0;
        while length < limit {
            // Router emits every prefix together with its selector, including
            // literal doubled prefixes. Never publish just the first byte.
            let unit = if self.pending[length] == 0x1d { 2 } else { 1 };
            if length + unit > limit {
                break;
            }
            length += unit;
        }
        if length == 0 {
            return;
        }
        match write(&self.pending[..length]) {
            Ok(n) if n == length => {
                self.pending.copy_within(length..self.count, 0);
                self.count -= length;
                self.pending[self.count..].fill(0);
            }
            // The actual transfer timeout completes only a zero-effect wait.
            Err(PublishError::Timeout) => {}
            // An unexpected partial effect cannot be repaired by appending a
            // new prefix: the consumer might already hold the previous one.
            Ok(_) | Err(PublishError::Failed) => self.poison(),
        }
    }
    pub fn poisoned(&self) -> bool {
        self.poisoned
    }
    pub fn poison(&mut self) {
        self.poisoned = true;
        self.pending.fill(0);
        self.count = 0;
    }
    pub fn enter_maintenance(&mut self) {
        if self.poisoned {
            return;
        }
        self.pending.fill(0);
        self.count = 0;
        self.discard_line = false;
        // Trusted routing notification, never application input.
        self.enqueue(&[0x1d, b'k']);
    }
    /// Caller supplies complete Router::Forward or maintenance/resume units.
    pub fn enqueue(&mut self, bytes: &[u8]) {
        if self.poisoned {
            return;
        }
        if self.discard_line {
            self.dropped = self.dropped.saturating_add(bytes.len() as u64);
            if bytes.iter().any(|b| *b == b'\r' || *b == b'\n') {
                self.discard_line = false;
            }
            return;
        }
        if self.count + bytes.len() <= self.pending.len() {
            self.pending[self.count..self.count + bytes.len()].copy_from_slice(bytes);
            self.count += bytes.len();
        } else {
            // Fail closed on relay overflow: never splice a dropped suffix into
            // a command. Cancel the edited line and discard until its newline.
            self.dropped = self
                .dropped
                .saturating_add((self.count + bytes.len()) as u64);
            self.pending.fill(0);
            self.pending[0] = 3;
            self.count = 1;
            self.discard_line = !bytes.iter().any(|b| *b == b'\r' || *b == b'\n');
        }
    }
}

#[cfg(test)]
mod relay_tests {
    use super::{PublishError, Relay};
    use std::vec::Vec;
    // Only the primitive pipe write is substituted. Its real contract appends
    // min(request, MAX_WRITE=256, free space); Relay chooses the request.
    fn publish_to(relay: &mut Relay, fifo: &mut Vec<u8>, capacity: usize) {
        let space = capacity - fifo.len();
        relay.publish(1, 1, space, 256, |bytes| {
            let n = bytes.len().min(256).min(space);
            fifo.extend_from_slice(&bytes[..n]);
            Ok(n)
        });
    }
    #[test]
    fn one_free_byte_never_publishes_a_selector_prefix_before_maintenance() {
        let mut relay = Relay::new();
        relay.enqueue(b"\x1d2");
        let mut fifo = Vec::new();
        publish_to(&mut relay, &mut fifo, 1);
        assert!(fifo.is_empty(), "an unpaired prefix may not enter the pipe");
        relay.enter_maintenance();
        publish_to(&mut relay, &mut fifo, 1);
        assert!(fifo.is_empty(), "maintenance is also a complete unit");
        publish_to(&mut relay, &mut fifo, 2);
        assert_eq!(fifo, b"\x1dk");
    }
    #[test]
    fn complete_units_fit_space_and_transfer_limit_over_256_pending_bytes() {
        // Prefix at offset 255 must wait; at 254 its second byte fits at 255.
        for ordinary in [254, 255, 256] {
            let mut relay = Relay::new();
            relay.enqueue(&vec![b'x'; ordinary]);
            relay.enqueue(b"\x1d2tail");
            let mut fifo = Vec::new();
            publish_to(&mut relay, &mut fifo, 8192);
            let first = if ordinary == 255 { 255 } else { 256 };
            assert_eq!(fifo.len(), first);
            assert_eq!(relay.count, ordinary + 6 - first);
            if ordinary == 255 {
                publish_to(&mut relay, &mut fifo, 256); // Only one byte free.
                assert_eq!(fifo.len(), 255);
                publish_to(&mut relay, &mut fifo, 257); // The pair now fits.
                assert_eq!(&fifo[255..], b"\x1d2");
            }
            publish_to(&mut relay, &mut fifo, 8192);
            assert_eq!(&fifo[..ordinary], &vec![b'x'; ordinary]);
            assert_eq!(&fifo[ordinary..], b"\x1d2tail");
            assert_eq!(relay.count, 0);
        }
        let mut relay = Relay::new();
        relay.enqueue(b"a\x1d2");
        let mut fifo = Vec::new();
        publish_to(&mut relay, &mut fifo, 2);
        assert_eq!(fifo, b"a");
        assert_eq!(&relay.pending[..relay.count], b"\x1d2");
    }
    #[test]
    fn consumer_split_read_leaves_selector_suffix_in_fifo_ahead_of_maintenance() {
        let mut relay = Relay::new();
        relay.enqueue(b"\x1d2");
        let mut fifo = Vec::new();
        publish_to(&mut relay, &mut fifo, 4);
        assert_eq!(fifo.remove(0), 0x1d); // Consumer may read just the prefix.
        relay.enter_maintenance();
        publish_to(&mut relay, &mut fifo, 4);
        assert_eq!(fifo, b"2\x1dk");
        // Repeated entry cannot discard the previous notification's suffix.
        assert_eq!(fifo.remove(0), b'2');
        assert_eq!(fifo.remove(0), 0x1d);
        relay.enter_maintenance();
        publish_to(&mut relay, &mut fifo, 4);
        assert_eq!(fifo, b"k\x1dk");
        fifo.clear();
        relay.enqueue(b"\x1dr");
        publish_to(&mut relay, &mut fifo, 4);
        assert_eq!(fifo, b"\x1dr");
    }
    #[test]
    fn literal_double_prefix_is_one_unit() {
        let mut relay = Relay::new();
        relay.enqueue(b"\x1d\x1dx");
        let mut fifo = Vec::new();
        publish_to(&mut relay, &mut fifo, 1);
        assert!(fifo.is_empty());
        publish_to(&mut relay, &mut fifo, 2);
        assert_eq!(fifo, b"\x1d\x1d");
        assert_eq!(&relay.pending[..relay.count], b"x");
    }
    #[test]
    fn non_unique_writer_poison_without_publication() {
        for writers in [0, 2] {
            let mut relay = Relay::new();
            relay.enqueue(b"\x1d2");
            let mut called = false;
            relay.publish(1, writers, 8192, 256, |bytes| {
                called = true;
                Ok(bytes.len())
            });
            assert!(!called);
            assert!(relay.poisoned());
        }
    }
    #[test]
    fn missing_reader_waits_without_publication_or_poison() {
        let mut relay = Relay::new();
        relay.enter_maintenance();
        let mut called = false;
        relay.publish(0, 1, 8192, 256, |bytes| {
            called = true;
            Ok(bytes.len())
        });
        assert!(!called);
        assert!(!relay.poisoned());
        let mut fifo = Vec::new();
        publish_to(&mut relay, &mut fifo, 2);
        assert_eq!(fifo, b"\x1dk");
    }
    #[test]
    fn zero_space_waits_without_calling_writer_or_poisoning() {
        let mut relay = Relay::new();
        relay.enter_maintenance();
        let mut called = false;
        relay.publish(1, 1, 0, 256, |_| {
            called = true;
            Ok(0)
        });
        assert!(!called);
        assert!(!relay.poisoned());
        assert_eq!(&relay.pending[..relay.count], b"\x1dk");
    }
    #[test]
    fn unexpected_partial_write_poison_survives_maintenance_resume_and_overflow() {
        for n in [0, 1, 3] {
            let mut relay = Relay::new();
            relay.enqueue(b"\x1d2");
            relay.publish(1, 1, 8192, 256, |_| Ok(n));
            assert!(relay.poisoned());
            relay.enter_maintenance();
            relay.enqueue(b"\x1dr");
            relay.enqueue(&[b'x'; 8192]);
            let mut called = false;
            relay.publish(1, 1, 8192, 256, |bytes| {
                called = true;
                Ok(bytes.len())
            });
            assert!(!called, "poison cannot append a resynchronization prefix");
            assert!(relay.poisoned());
            assert_eq!(relay.count, 0);
        }
    }
    #[test]
    fn timeout_preserves_whole_unit_for_retry_but_other_failure_poison() {
        let mut relay = Relay::new();
        relay.enter_maintenance();
        relay.publish(1, 1, 8192, 256, |_| Err(PublishError::Timeout));
        assert!(!relay.poisoned());
        assert_eq!(&relay.pending[..relay.count], b"\x1dk");
        let mut fifo = Vec::new();
        publish_to(&mut relay, &mut fifo, 2);
        assert_eq!(fifo, b"\x1dk");
        relay.enqueue(b"\x1dr");
        relay.publish(1, 1, 8192, 256, |_| Err(PublishError::Failed));
        assert!(relay.poisoned());
    }
    #[test]
    fn maintenance_replaces_ordinary_queue_with_private_notification() {
        let mut relay = Relay::new();
        relay.enqueue(b"unfinished ordinary command");
        relay.enter_maintenance();
        assert_eq!(&relay.pending[..relay.count], b"\x1dk");
        assert!(relay.pending[relay.count..].iter().all(|b| *b == 0));
    }
    #[test]
    fn maintenance_resets_overflow_quarantine_before_resume() {
        let mut relay = Relay::new();
        relay.enqueue(&[b'x'; 8192]);
        relay.enqueue(b"overflow");
        assert!(relay.discard_line);
        relay.enter_maintenance();
        assert!(!relay.discard_line);
        relay.enqueue(b"\x1dr");
        assert_eq!(&relay.pending[..relay.count], b"\x1dk\x1dr");
    }
    #[test]
    fn repeated_maintenance_replaces_pending_resume() {
        let mut relay = Relay::new();
        relay.enter_maintenance();
        relay.enqueue(b"\x1dr");
        relay.enter_maintenance();
        assert_eq!(&relay.pending[..relay.count], b"\x1dk");
        relay.enqueue(b"\x1drnext\n");
        assert_eq!(&relay.pending[..relay.count], b"\x1dk\x1drnext\n");
    }
    #[test]
    fn overflow_cancels_partial_input_and_drops_suffix_until_newline() {
        let mut relay = Relay::new();
        relay.enqueue(&[b'x'; 8192]);
        relay.enqueue(b"dangerous suffix");
        assert_eq!(&relay.pending[..relay.count], &[3]);
        assert!(relay.discard_line);
        relay.enqueue(b"command\n");
        assert!(!relay.discard_line);
        assert_eq!(&relay.pending[..relay.count], &[3]);
        relay.enqueue(b"safe\n");
        assert_eq!(&relay.pending[..relay.count], b"\x03safe\n");
        assert!(relay.dropped > 8192);
    }
}

/// Terminal output init moves in one supervision pass. Bounded so a flood
/// cannot hold off physical input (Ctrl-C) or init's other duties. One
/// full pipe per turn lets init service the SSH relay before draining
/// another pipeful, even when the writer refills it during rendering.
pub const OUTPUT_PASS: usize = 1024;

/// One pass of terminal output: read, render, repeat, in order, until a read
/// returns nothing or `OUTPUT_PASS` bytes have moved. `read`'s flag is true
/// only for the pass's first read, the one allowed to wait; later reads take
/// only bytes already queued. Bytes not read stay in the pipe, so the
/// producer waits rather than loses them. Returns the bytes moved.
pub fn drain_output(
    mut read: impl FnMut(&mut [u8], bool) -> usize,
    mut render: impl FnMut(&[u8]),
) -> usize {
    let mut buffer = [0u8; 256];
    let mut moved = 0;
    while moved < OUTPUT_PASS {
        let room = buffer.len().min(OUTPUT_PASS - moved);
        let n = read(&mut buffer[..room], moved == 0).min(room);
        if n == 0 {
            break;
        }
        render(&buffer[..n]);
        moved += n;
    }
    moved
}

#[cfg(test)]
mod output_tests {
    use super::*;
    use std::collections::VecDeque;
    use std::vec::Vec;

    /// The kernel pipe init reads (PIPE_CAPACITY) and its producer.
    struct Pipe {
        bytes: VecDeque<u8>,
        source: Vec<u8>,
        offered: usize,
        waits: usize,
    }
    impl Pipe {
        fn new(len: usize) -> Self {
            let source = (0..len)
                .map(|i| b"0123456789abcdef\n"[i % 17] ^ (i / 17 % 7) as u8)
                .collect();
            Self {
                bytes: VecDeque::new(),
                source,
                offered: 0,
                waits: 0,
            }
        }
        /// The producer fills the pipe to its 1 KiB capacity between passes.
        fn refill(&mut self) {
            let n = (1024 - self.bytes.len()).min(self.source.len() - self.offered);
            self.bytes
                .extend(&self.source[self.offered..self.offered + n]);
            self.offered += n;
        }
        /// read_timeout(.., 1) when `may_wait`, otherwise only queued bytes.
        fn read(&mut self, buffer: &mut [u8], may_wait: bool) -> usize {
            if self.bytes.is_empty() {
                self.waits += usize::from(may_wait);
                return 0;
            }
            let n = buffer.len().min(256).min(self.bytes.len());
            for (slot, byte) in buffer.iter_mut().zip(self.bytes.drain(..n)) {
                *slot = byte;
            }
            n
        }
    }

    #[test]
    fn a_pass_empties_a_full_pipe_in_order_and_waits_at_most_once() {
        let mut pipe = Pipe::new(64 * 1024);
        let mut shown = Vec::new();
        let mut passes = 0;
        while shown.len() < pipe.source.len() {
            pipe.refill();
            let mut firsts = 0;
            let moved = drain_output(
                |buffer, first| {
                    firsts += usize::from(first);
                    pipe.read(buffer, first)
                },
                |bytes| shown.extend_from_slice(bytes),
            );
            assert!(firsts <= 1, "only the first read of a pass may wait");
            assert_eq!(moved, 1024, "a full pipe empties in one pass");
            assert!(pipe.bytes.is_empty());
            passes += 1;
        }
        assert_eq!(passes, 64);
        assert_eq!(shown, pipe.source);
    }

    #[test]
    fn a_replenished_pipe_returns_to_supervision_after_one_pipe_even_on_short_reads() {
        let mut pipe = Pipe::new(3 * 1024);
        let mut shown = Vec::new();
        for turn in 1..=3 {
            let n = drain_output(
                |buffer, first| {
                    pipe.refill();
                    // The first write ends mid-chunk. Full reads after it
                    // must not take bytes reserved for the next turn.
                    let len = if first { 17 } else { buffer.len() };
                    pipe.read(&mut buffer[..len], first)
                },
                |bytes| shown.extend_from_slice(bytes),
            );
            assert_eq!(n, 1024);
            assert_eq!(shown, pipe.source[..turn * 1024]);
        }
        assert_eq!(pipe.waits, 0);
    }

    #[test]
    fn a_pass_is_bounded_even_when_the_producer_keeps_up() {
        // A producer on another CPU can refill while init reads.
        let source: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
        let mut offset = 0;
        let mut shown = Vec::new();
        let moved = drain_output(
            |buffer, _| {
                let n = buffer.len().min(source.len() - offset);
                buffer[..n].copy_from_slice(&source[offset..offset + n]);
                offset += n;
                n
            },
            |bytes| shown.extend_from_slice(bytes),
        );
        assert_eq!(moved, OUTPUT_PASS);
        assert_eq!(shown, &source[..OUTPUT_PASS]);
        assert_eq!(offset, OUTPUT_PASS, "nothing read beyond what was rendered");
    }

    #[test]
    fn an_empty_pipe_costs_one_wait_and_renders_nothing() {
        let mut pipe = Pipe::new(0);
        let moved = drain_output(
            |b, first| pipe.read(b, first),
            |_| panic!("rendered nothing"),
        );
        assert_eq!((moved, pipe.waits), (0, 1));
    }
}
