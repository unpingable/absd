//! The bounded byte FIFO shared by physical Console input sources.
//! The runtime owner serializes access on the BSP with interrupts disabled.

/// Two maximum 4095-byte canonical lines plus their terminators. IRQ work
/// remains bounded separately; headroom covers bursts between Console reads.
pub const CAPACITY: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Serial,
    Keyboard,
    Usb(u8),
    Ps2,
}

pub const USB_INTERFACES: usize = 16;
const _: () = assert!(crate::xhci_ring::INSTALLER_CONTROLLERS * USB_INTERFACES <= 64);

impl Source {
    fn counter(self) -> usize {
        usize::from(self != Self::Serial)
    }

    pub fn usb(set: usize, channel: usize) -> Self {
        assert!(set < crate::xhci_ring::INSTALLER_CONTROLLERS && channel < USB_INTERFACES);
        Self::Usb((set * USB_INTERFACES + channel) as u8)
    }

    pub fn controller_bits(set: usize) -> u64 {
        ((1u64 << USB_INTERFACES) - 1) << (set * USB_INTERFACES)
    }

    pub fn installer_mask(self) -> u8 {
        match self {
            Self::Usb(i) => 1 << (usize::from(i) / USB_INTERFACES),
            _ => 0,
        }
    }

    pub fn usb_bit(self) -> u64 {
        match self {
            Self::Usb(i) => 1 << i,
            _ => 0,
        }
    }
}

/// All USB interfaces may edit one line. UART and PS/2 remain separate.
/// Remember every contributor so losing even a later one cancels that line.
#[derive(Default)]
pub struct LineSources {
    first: Option<Source>,
    usb: u64,
}

impl LineSources {
    pub fn include(&mut self, source: Source) -> bool {
        let first = *self.first.get_or_insert(source);
        self.usb |= source.usb_bit();
        first == source || first.usb_bit() != 0 && source.usb_bit() != 0
    }

    pub fn affected(&self, lost: u64) -> bool {
        self.usb & lost != 0
    }
}

#[derive(Clone, Copy)]
struct HeldText {
    source: Source,
    key: (u8, u8),
    due: u64,
}

pub struct Input {
    held: Option<HeldText>,
    line: Option<Source>,
    separate: bool,
    bytes: [u8; CAPACITY],
    sources: [Source; CAPACITY],
    #[cfg(test)]
    purge_work: (usize, usize),
    head: usize,
    len: usize,
    accepted: [u64; 2],
    dropped: [u64; 2],
    reported: [u64; 2],
    loss_report_tick: Option<u64>,
}

impl Default for Input {
    fn default() -> Self {
        Self::new()
    }
}

impl Input {
    pub const fn new() -> Self {
        Self {
            held: None,
            bytes: [0; CAPACITY],
            line: None,
            separate: false,
            sources: [Source::Serial; CAPACITY],
            #[cfg(test)]
            purge_work: (0, 0),
            head: 0,
            len: 0,
            accepted: [0; 2],
            dropped: [0; 2],
            reported: [0; 2],
            loss_report_tick: None,
        }
    }

    /// Opt in only for the interactive local console. Keep the line owner
    /// across partial reads. USB interfaces form one local text source.
    /// UART and PS/2 cannot splice a command into it or vice versa.
    pub fn separate_commands(&mut self) {
        self.separate = true;
    }

    /// Drop the new byte when full; existing data is never displaced.
    pub fn push(&mut self, source: Source, byte: u8) -> bool {
        self.push_channel(source, 0, byte)
    }

    pub fn push_channel(&mut self, source: Source, _channel: u8, byte: u8) -> bool {
        self.held = None;
        let index = (source != Source::Serial) as usize;
        if self.separate
            && self.line.is_some_and(|owner| {
                owner != source && (owner.usb_bit() == 0 || source.usb_bit() == 0)
            })
        {
            self.dropped[index] = self.dropped[index].saturating_add(1);
            return false;
        }
        if self.len == CAPACITY {
            self.dropped[index] = self.dropped[index].saturating_add(1);
            return false;
        }
        let slot = (self.head + self.len) % CAPACITY;
        self.bytes[slot] = byte;
        if self.separate {
            self.line = (!matches!(byte, b'\n' | b'\r')).then_some(source);
        }
        self.sources[slot] = if source == Source::Ps2 {
            Source::Keyboard
        } else {
            source
        };
        self.len += 1;
        self.accepted[index] = self.accepted[index].saturating_add(1);
        true
    }

    /// Admit a physical report all at once so overflow cannot leave the
    /// prefix of a function-key sequence in the input stream.
    pub fn push_keyboard_report(&mut self, bytes: &[u8]) -> usize {
        self.push_report(Source::Keyboard, bytes)
    }

    pub fn push_report(&mut self, source: Source, bytes: &[u8]) -> usize {
        if bytes.len() > CAPACITY - self.len {
            let dropped = &mut self.dropped[source.counter()];
            *dropped = dropped.saturating_add(bytes.len() as u64);
            return 0;
        }
        let before = self.len;
        for &byte in bytes {
            self.push(source, byte);
        }
        self.len - before
    }

    /// A report can maintain an existing hold. Only accepted fresh text
    /// starts one. Unrelated keyboards sending idle reports have no effect.
    pub fn observe_hold(&mut self, source: Source, key: Option<(u8, u8)>, fresh: bool, now: u64) {
        if fresh && let Some(key) = key {
            self.held = Some(HeldText {
                source,
                key,
                due: now.saturating_add(500),
            });
        } else if self
            .held
            .is_some_and(|h| h.source == source && Some(h.key) != key)
        {
            self.held = None;
        }
    }

    /// At most one byte per poll. Skip missed intervals and busy readers.
    pub fn repeat_due(&mut self, now: u64, ready: u64) -> bool {
        let Some(mut h) = self.held.take() else {
            return false;
        };
        if h.source.usb_bit() & ready == 0 {
            return false;
        }
        let mut sent = false;
        if now >= h.due {
            h.due = now.saturating_add(40);
            if self.len == 0 {
                if !self.push(h.source, h.key.1) {
                    return false;
                }
                sent = true;
            }
        }
        self.held = Some(h);
        sent
    }

    /// Remove only pending bytes of this source, preserving the others in
    /// arrival order. The BSP owner holds the BKL with IF clear. One stable
    /// pass over the original len (<=8192) uses O(1) scratch, no allocation,
    /// logging or MMIO. Intentional removal is not overflow loss.
    pub fn purge_source(&mut self, source: Source) -> usize {
        self.purge(|s| s == source)
    }

    pub fn purge_usb(&mut self, lost: u64) -> usize {
        self.purge(|s| s.usb_bit() & lost != 0)
    }

    fn purge(&mut self, remove: impl Fn(Source) -> bool) -> usize {
        if self.held.is_some_and(|h| remove(h.source)) {
            self.held = None;
        }
        let original = self.len;
        let owner = self.line;
        let mut kept = 0;
        #[cfg(test)]
        {
            self.purge_work = (0, 0);
        }
        for offset in 0..original {
            let read = (self.head + offset) % CAPACITY;
            #[cfg(test)]
            {
                self.purge_work.0 += 1;
            }
            if !remove(self.sources[read]) {
                let write = (self.head + kept) % CAPACITY;
                // kept <= offset, so no unread logical slot is overwritten,
                // including when the ring wraps or occupies every slot.
                self.bytes[write] = self.bytes[read];
                self.sources[write] = self.sources[read];
                kept += 1;
                #[cfg(test)]
                {
                    self.purge_work.1 += 1;
                }
            }
        }
        self.len = kept;
        self.line = if !self.separate {
            None
        } else if self.len != 0 {
            let last = (self.head + self.len - 1) % CAPACITY;
            (!matches!(self.bytes[last], b'\n' | b'\r')).then_some(self.sources[last])
        } else {
            owner.filter(|source| !remove(*source))
        };
        original - kept
    }

    /// Shared native/test seam for a focus cut and its atomic level publication.
    pub fn purge_keyboard_and_publish(&mut self, ready: &core::sync::atomic::AtomicBool) -> usize {
        let count = self.purge(|source| source != Source::Serial);
        ready.store(self.available() != 0, core::sync::atomic::Ordering::Release);
        count
    }

    pub fn take_one(&mut self) -> Option<(Source, u8)> {
        if self.len == 0 {
            return None;
        }
        let at = self.head;
        self.head = (self.head + 1) % CAPACITY;
        self.len -= 1;
        Some((self.sources[at], self.bytes[at]))
    }

    pub fn take(&mut self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.len);
        for byte in &mut out[..count] {
            *byte = self.take_one().unwrap().1;
        }
        count
    }

    pub fn available(&self) -> usize {
        self.len
    }

    pub fn accepted(&self, source: Source) -> u64 {
        self.accepted[source.counter()]
    }

    pub fn dropped(&self, source: Source) -> u64 {
        self.dropped[source.counter()]
    }

    /// Observe new loss at a Console read boundary, never in an input ISR.
    /// The retained logger never displays input bytes or blocks. Coalesce
    /// changed counters to one attempt per 1000 ticks, retaining a failed
    /// publication for a later read rather than silently marking it reported.
    pub fn report_loss(&mut self, now: u64, log: &crate::kernel_log::Log) -> bool {
        if self.dropped == self.reported
            || self
                .loss_report_tick
                .is_some_and(|last| now.saturating_sub(last) < 1000)
        {
            return false;
        }
        self.loss_report_tick = Some(now);
        struct Message {
            bytes: [u8; 128],
            len: usize,
        }
        impl core::fmt::Write for Message {
            fn write_str(&mut self, text: &str) -> core::fmt::Result {
                if text.len() > self.bytes.len() - self.len {
                    return Err(core::fmt::Error);
                }
                self.bytes[self.len..self.len + text.len()].copy_from_slice(text.as_bytes());
                self.len += text.len();
                Ok(())
            }
        }
        use core::fmt::Write;
        let mut message = Message {
            bytes: [0; 128],
            len: 0,
        };
        // Even two saturated u64 counters fit in this fixed message buffer.
        let _ = write!(
            message,
            "physical Console input loss serial={} keyboard={} capacity={}",
            self.dropped[0], self.dropped[1], CAPACITY
        );
        if log.emit(
            b"console-input",
            4,
            Some(now),
            &message.bytes[..message.len],
            0,
        ) {
            self.reported = self.dropped;
            true
        } else {
            false
        }
    }

    pub fn total_dropped(&self) -> u64 {
        self.dropped[0].saturating_add(self.dropped[1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn controller_mask_covers_exactly_its_interfaces() {
        for set in 0..crate::xhci_ring::INSTALLER_CONTROLLERS {
            let bits = (0..USB_INTERFACES).fold(0, |mask, i| mask | Source::usb(set, i).usb_bit());
            assert_eq!(Source::controller_bits(set), bits);
        }
    }

    #[test]
    fn installer_source_loss_keeps_the_other_controller_and_uart() {
        let mut input = Input::new();
        let detached = Source::usb(1, 0);
        let attached = Source::usb(0, 0);
        assert!(input.push(detached, b'i'));
        assert_eq!(input.take_one(), Some((detached, b'i')));
        assert!(input.push(detached, b'n'));
        assert!(input.push(attached, b'h'));
        assert!(input.push(Source::Serial, b'e'));
        assert!(input.push(detached, b's'));
        assert!(input.push(attached, b'l'));
        assert_eq!(input.purge_source(detached), 2);
        assert_eq!(input.take_one(), Some((attached, b'h')));
        assert_eq!(input.take_one(), Some((Source::Serial, b'e')));
        assert_eq!(input.take_one(), Some((attached, b'l')));
        assert_eq!(input.take_one(), None);
        assert_eq!(attached.installer_mask() & detached.installer_mask(), 0);
    }

    #[test]
    fn sources_share_enqueue_order_across_wrap() {
        let mut input = Input::new();
        for n in 0..250 {
            assert!(input.push(Source::Serial, n as u8));
        }
        let mut out = [0; 240];
        assert_eq!(input.take(&mut out), 240);
        for (n, &byte) in out.iter().enumerate() {
            assert_eq!(byte, n as u8);
        }
        for &byte in b"keyboard" {
            assert!(input.push(Source::Keyboard, byte));
        }
        for &byte in b"serial" {
            assert!(input.push(Source::Serial, byte));
        }
        let mut out = [0; 256];
        assert_eq!(input.take(&mut out), 24);
        assert_eq!(
            &out[..10],
            &[240, 241, 242, 243, 244, 245, 246, 247, 248, 249]
        );
        assert_eq!(&out[10..24], b"keyboardserial");
        assert_eq!(input.accepted(Source::Serial), 256);
        assert_eq!(input.accepted(Source::Keyboard), 8);
        assert_eq!(input.available(), 0);
    }

    #[test]
    fn overflow_preserves_old_bytes_and_counts_each_source() {
        let mut input = Input::new();
        for n in 0..CAPACITY {
            assert!(input.push(Source::Serial, n as u8));
        }
        assert!(!input.push(Source::Keyboard, b'x'));
        assert!(!input.push(Source::Serial, b'y'));
        assert!(!input.push(Source::Keyboard, b'z'));
        assert_eq!(input.dropped(Source::Keyboard), 2);
        assert_eq!(input.dropped(Source::Serial), 1);
        assert_eq!(input.total_dropped(), 3);
        assert_eq!(input.accepted(Source::Keyboard), 0);
        assert_eq!(input.take(&mut []), 0);
        let mut out = [0; CAPACITY + 1];
        assert_eq!(input.take(&mut out), CAPACITY);
        for (n, &byte) in out[..CAPACITY].iter().enumerate() {
            assert_eq!(byte, n as u8);
        }
        assert!(input.push(Source::Keyboard, b'a'));
        assert_eq!(input.take(&mut out), 1);
        assert_eq!(out[0], b'a');
    }

    #[test]
    fn diagnostics_saturate_without_changing_fifo_behavior() {
        let mut input = Input::new();
        input.accepted = [u64::MAX; 2];
        assert!(input.push(Source::Keyboard, b'a'));
        assert_eq!(input.accepted(Source::Keyboard), u64::MAX);
        for _ in 1..CAPACITY {
            input.push(Source::Serial, b'b');
        }
        input.dropped = [u64::MAX; 2];
        assert!(!input.push(Source::Keyboard, b'c'));
        assert_eq!(input.total_dropped(), u64::MAX);
        assert_eq!(input.available(), CAPACITY);
    }
    // Regression: losing the suffix of a burst below the worker's canonical
    // line limit loses its terminator, leaving an ordinary command unfinished.
    fn through_input_fifo(bytes: &[u8]) {
        let mut input = Input::new();
        let mut drained = Vec::new();
        let mut relay = crate::local_console_router::Relay::new();
        for &byte in bytes {
            assert!(
                input.push(Source::Serial, byte),
                "lost a supported burst byte"
            );
        }
        let mut part = [0; 128];
        while input.available() != 0 {
            let n = input.take(&mut part);
            drained.extend_from_slice(&part[..n]);
            relay.enqueue(&part[..n]);
        }
        assert_eq!(drained, bytes);
        assert_eq!(&relay.pending[..relay.count], bytes);
        assert_eq!(relay.dropped, 0);
        assert_eq!(input.total_dropped(), 0);
    }

    #[test]
    fn live149_exact_393_byte_command_reaches_the_fifo_reader() {
        let bytes = include_bytes!("../user/tests/vectors/console-burst149.input");
        assert_eq!(bytes.len(), 393);
        assert_eq!(bytes.last(), Some(&b'\r'));
        through_input_fifo(bytes);
    }

    #[test]
    fn full_canonical_line_keeps_its_terminator() {
        let mut bytes = vec![b'x'; 4095];
        bytes.push(b'\n');
        through_input_fifo(&bytes);
    }

    #[test]
    fn two_coalesced_maximum_command_lines_keep_every_byte() {
        let mut bytes = Vec::new();
        for value in *b"ab" {
            bytes.extend_from_slice(b"echo ");
            bytes.extend(std::iter::repeat_n(value, 4090));
            bytes.push(b'\r');
        }
        assert_eq!(bytes.len(), 8192);
        through_input_fifo(&bytes);
    }

    #[test]
    fn burst_after_partial_read_wraps_without_reordering_sources() {
        let mut input = Input::new();
        for _ in 0..8000 {
            assert!(input.push(Source::Serial, b's'));
        }
        let mut prefix = [0; 7900];
        assert_eq!(input.take(&mut prefix), 7900);
        assert_eq!(prefix, [b's'; 7900]);
        for _ in 0..2000 {
            assert!(input.push(Source::Keyboard, b'k'));
        }
        let mut remaining = [0; 2100];
        assert_eq!(input.take(&mut remaining), 2100);
        assert_eq!(&remaining[..100], &[b's'; 100]);
        assert_eq!(&remaining[100..], &[b'k'; 2000]);
        assert_eq!(input.total_dropped(), 0);
    }

    #[test]
    fn new_loss_is_retained_without_entered_bytes_and_coalesced() {
        let log = crate::kernel_log::Log::new();
        let mut input = Input::new();
        assert!(!input.report_loss(0, &log));
        for _ in 0..8192 {
            input.push(Source::Serial, b'P');
        }
        assert!(!input.push(Source::Serial, b's'));
        assert!(input.report_loss(0, &log));
        let first = log.read(0).unwrap();
        let record = first.record.unwrap();
        assert_eq!(record.source(), b"console-input");
        assert_eq!(record.severity, 4);
        assert_eq!(record.ticks, Some(0));
        assert!(
            record
                .text()
                .windows(19)
                .any(|w| w == b"serial=1 keyboard=0")
        );
        assert!(!record.text().contains(&b'P'));
        assert!(!input.report_loss(200, &log)); // No new drops, no warning.
        assert!(!input.push(Source::Keyboard, b'k'));
        assert!(!input.push(Source::Keyboard, b'k'));
        assert!(!input.report_loss(999, &log));
        assert!(input.report_loss(1000, &log));
        let second = log.read(first.next).unwrap();
        assert!(
            second
                .record
                .unwrap()
                .text()
                .windows(19)
                .any(|w| w == b"serial=1 keyboard=2")
        );
        assert!(!input.report_loss(2000, &log));
        assert!(log.read(second.next).unwrap().record.is_none());
    }

    #[test]
    fn busy_retention_defers_loss_warning_with_a_bounded_retry() {
        let log = crate::kernel_log::Log::new();
        let mut input = Input::new();
        for _ in 0..8192 {
            input.push(Source::Serial, b'x');
        }
        input.push(Source::Serial, b'y');
        log.test_while_locked(|| assert!(!input.report_loss(5, &log)));
        assert!(!input.report_loss(6, &log));
        assert!(input.report_loss(1005, &log));
        assert_eq!(log.read(0).unwrap().producer_dropped, 1);
        assert!(!input.report_loss(2005, &log));
    }
    #[test]
    fn purge_source_preserves_serial_wrap_at_capacity() {
        for head in [0, 1, 17, CAPACITY - 1] {
            for mode in 0..3 {
                let mut ring = Input::new();
                for _ in 0..head {
                    assert!(ring.push(Source::Serial, 0));
                }
                assert_eq!(ring.take(&mut std::vec![0; head]), head);
                let mut expected = Vec::new();
                for n in 0..CAPACITY {
                    let source = if mode == 0 || (mode == 2 && n % 3 == 0) {
                        Source::Serial
                    } else {
                        Source::Keyboard
                    };
                    let byte = (n % 251) as u8;
                    assert!(ring.push(source, byte));
                    if source == Source::Serial {
                        expected.push(byte);
                    }
                }
                assert!(!ring.push(Source::Keyboard, 1));
                assert!(!ring.push(Source::Serial, 2));
                ring.reported = [1, 1];
                ring.loss_report_tick = Some(42);
                let counters = (
                    ring.accepted,
                    ring.dropped,
                    ring.reported,
                    ring.loss_report_tick,
                );
                assert_eq!(
                    ring.purge_source(Source::Keyboard),
                    CAPACITY - expected.len()
                );
                assert_eq!(ring.available(), expected.len());
                assert_eq!(ring.head, head);
                assert_eq!(ring.purge_work.0, CAPACITY);
                assert_eq!(ring.purge_work.1, expected.len());
                assert_eq!(
                    (
                        ring.accepted,
                        ring.dropped,
                        ring.reported,
                        ring.loss_report_tick
                    ),
                    counters
                );
                let mut actual = std::vec![0; CAPACITY];
                assert_eq!(ring.take(&mut actual), expected.len());
                assert_eq!(&actual[..expected.len()], expected.as_slice());
                assert_eq!(ring.purge_source(Source::Keyboard), 0);
                assert_eq!(ring.purge_work, (0, 0));
                // Tags and wrap position remain correct for later enqueue and either purge.
                assert!(ring.push(Source::Keyboard, b'k'));
                assert!(ring.push(Source::Serial, b's'));
                assert_eq!(ring.purge_source(Source::Serial), 1);
                assert_eq!(ring.take(&mut actual), 1);
                assert_eq!(actual[0], b'k');
            }
        }
    }
    #[test]
    fn bounded_source_states_match_stable_filter_and_preserve_tags() {
        // Bounded model: all 0..8 queued-source bitsets, both purges, and
        // three physical heads including wrap. Exercise the production pass.
        for len in 0..=8 {
            for mask in 0..(1 << len) {
                for head in [0, CAPACITY - 3, CAPACITY - 1] {
                    for source in [Source::Serial, Source::Keyboard] {
                        let mut ring = Input::new();
                        ring.head = head;
                        let mut expected = Vec::new();
                        for offset in 0..len {
                            let tag = if mask & (1 << offset) == 0 {
                                Source::Serial
                            } else {
                                Source::Keyboard
                            };
                            assert!(ring.push(tag, offset as u8));
                            if tag != source {
                                expected.push((offset as u8, tag));
                            }
                        }
                        assert_eq!(ring.purge_source(source), len - expected.len());
                        assert_eq!(ring.purge_work, (len, expected.len()));
                        for (offset, &(byte, tag)) in expected.iter().enumerate() {
                            let slot = (head + offset) % CAPACITY;
                            assert_eq!((ring.bytes[slot], ring.sources[slot]), (byte, tag));
                        }
                        let other = if source == Source::Serial {
                            Source::Keyboard
                        } else {
                            Source::Serial
                        };
                        assert_eq!(ring.purge_source(other), expected.len());
                        assert_eq!(ring.available(), 0);
                    }
                }
            }
        }
    }
}

#[test]
fn ordinary_console_rejects_cross_source_completion_until_line_end() {
    let mut queue = Input::new();
    queue.separate_commands();
    assert!(queue.push(Source::Keyboard, b'x'));
    let mut out = [0; 8];
    assert_eq!(queue.take(&mut out), 1);
    assert!(!queue.push(Source::Serial, b'\n'));
    assert!(!queue.push(Source::Ps2, b'\r'));
    assert!(queue.push(Source::Keyboard, b'\r'));
    assert!(queue.push(Source::Ps2, b'y'));
    assert!(!queue.push(Source::Keyboard, b'z'));
    assert!(queue.push(Source::Ps2, b'\n'));
    assert!(queue.push(Source::Serial, b'z'));
    assert_eq!(queue.take(&mut out), 4);
    assert_eq!(&out[..4], b"\ry\nz");
}

#[test]
fn console_interleaves_usb_interfaces_without_admitting_uart_or_ps2() {
    let mut ring = Input::new();
    ring.separate_commands();
    for (i, &byte) in b"hello-b\n".iter().enumerate() {
        assert!(ring.push_channel(Source::usb(i % 2, 0), (i % 3) as u8, byte));
        if byte != b'\n' {
            assert!(!ring.push(Source::Serial, b'\n'));
            assert!(!ring.push(Source::Ps2, b'\n'));
        }
    }
    let mut out = [0; 8];
    assert_eq!(ring.take(&mut out), 8);
    assert_eq!(&out, b"hello-b\n");
}

#[test]
fn a_keyboard_purge_in_mid_line_frees_the_other_inputs() {
    for other in [Source::Serial, Source::Ps2] {
        let mut ring = Input::new();
        ring.separate_commands();
        assert!(ring.push(Source::Keyboard, b'l'));
        ring.purge_keyboard_and_publish(&core::sync::atomic::AtomicBool::new(true));
        assert!(ring.push(other, b'x'), "{other:?}");
    }
}

#[test]
fn another_usb_controller_finishes_a_line_and_uart_and_ps2_cannot() {
    let (first, second) = (Source::usb(0, 0), Source::usb(1, 0));
    for lost in [false, true] {
        let mut ring = Input::new();
        ring.separate_commands();
        assert!(ring.push(first, b'l'));
        if lost {
            assert_eq!(ring.purge_usb(first.usb_bit()), 1);
        } else {
            assert!(!ring.push(Source::Serial, b'\n'));
            assert!(!ring.push(Source::Ps2, b'\n'));
        }
        assert!(ring.push(second, b's'));
        assert!(!ring.push(Source::Serial, b'\n'));
        assert!(!ring.push(Source::Ps2, b'\n'));
        assert!(ring.push(second, b'\n'));
        assert!(ring.push(Source::Serial, b'x'));
        assert!(!ring.push(first, b'y'));
    }
}

#[test]
fn focus_purge_drops_unfinished_usb_bytes_before_serial_input() {
    let usb = Source::usb(0, 0);
    let mut ring = Input::new();
    ring.separate_commands();
    assert!(ring.push(usb, b'l'));
    ring.purge_keyboard_and_publish(&core::sync::atomic::AtomicBool::new(true));
    assert!(ring.push(Source::Serial, b'\n'));
    assert_eq!(ring.take_one(), Some((Source::Serial, b'\n')));
}

#[test]
fn losing_one_usb_interface_preserves_the_shared_usb_line_owner() {
    let (first, second) = (Source::usb(0, 0), Source::usb(1, 0));
    let mut ring = Input::new();
    ring.separate_commands();
    assert!(ring.push(second, b's'));
    assert!(ring.push(first, b'l'));
    assert_eq!(ring.purge_usb(first.usb_bit()), 1);
    assert!(!ring.push(Source::Serial, b'\n'));
    assert!(ring.push(second, b'\n'));
    let mut out = [0; 2];
    assert_eq!(ring.take(&mut out), 2);
    assert_eq!(&out, b"s\n");
}

#[test]
fn losing_the_keyboard_in_mid_line_frees_the_other_inputs() {
    let usb = Source::usb(1, 0);
    for other in [Source::Serial, Source::Ps2] {
        let mut ring = Input::new();
        ring.separate_commands();
        assert!(ring.push(usb, b'l'));
        // The reader already holds the first byte of the unfinished line.
        assert_eq!(ring.take_one(), Some((usb, b'l')));
        ring.purge_usb(Source::controller_bits(0));
        assert!(!ring.push(other, b'x'), "another controller was lost");
        ring.purge_usb(Source::controller_bits(1));
        assert!(ring.push(other, b'x'), "{other:?}");
    }
}

#[test]
fn losing_a_keyboard_leaves_a_serial_line_whole() {
    let mut ring = Input::new();
    ring.separate_commands();
    assert!(ring.push(Source::Serial, b'l'));
    ring.purge_usb(u64::MAX);
    ring.purge_keyboard_and_publish(&core::sync::atomic::AtomicBool::new(true));
    assert!(!ring.push(Source::Keyboard, b'x'));
    assert!(!ring.push(Source::usb(0, 0), b'x'));
    assert!(ring.push(Source::Serial, b's'));
}

/// Outside an installed terminal only repeat USB Backspace. The installer
/// edits secrets and accepts destructive confirmations through the same FIFO.
pub fn repeat_key(installed: bool, key: Option<(u8, u8)>) -> Option<(u8, u8)> {
    key.filter(|&pair| installed || pair == (42, 127))
}

#[cfg(test)]
mod repeat_tests {
    use super::*;
    #[test]
    fn installer_repeats_only_backspace_and_stops_on_release() {
        let mut q = Input::new();
        let source = Source::usb(0, 0);
        for pair in [(4, b'a'), (40, 13), (76, 127), (42, 127)] {
            let key = Some(pair);
            assert_eq!(repeat_key(true, key), key);
            q.observe_hold(source, repeat_key(false, key), true, 0);
            assert_eq!(q.repeat_due(500, 1), pair == (42, 127));
            q.observe_hold(source, None, false, 501);
            assert!(!q.repeat_due(550, 1));
        }
        assert_eq!(q.take_one(), Some((source, 127)));
    }

    #[test]
    fn repeat_is_paced_does_not_queue_or_cross_a_focus_cut() {
        let mut q = Input::new();
        let s = Source::usb(0, 0);
        let key = Some((42, 127));
        q.push_report(s, &[127]);
        q.observe_hold(s, key, true, 100);
        assert!(!q.repeat_due(600, 1));
        assert_eq!(q.take_one(), Some((s, 127)));
        assert!(!q.repeat_due(601, 1));
        q.observe_hold(s, key, false, 620);
        assert!(q.repeat_due(640, 1));
        assert_eq!(q.take_one(), Some((s, 127)));
        assert!(q.repeat_due(8000, 1));
        assert!(!q.repeat_due(8001, 1));
        q.purge_keyboard_and_publish(&core::sync::atomic::AtomicBool::new(true));
        assert!(!q.repeat_due(9000, 1));
        assert_eq!(q.take_one(), None);
    }

    #[test]
    fn release_loss_reuse_or_another_input_stops_repeat() {
        let s = Source::usb(0, 0);
        for case in 0..6 {
            let mut q = Input::new();
            q.observe_hold(s, Some((4, b'a')), true, 0);
            assert!(!q.repeat_due(499, 1));
            match case {
                0 => q.observe_hold(s, None, false, 500),
                1 => {
                    q.purge_usb(1);
                }
                2 => {
                    assert!(!q.repeat_due(500, 0));
                }
                3 => {
                    q.push(Source::Serial, b'x');
                    q.take_one();
                }
                4 => q.observe_hold(s, Some((4, b'A')), false, 500),
                _ => q.observe_hold(s, Some((5, b'b')), false, 500),
            }
            q.observe_hold(s, Some((4, b'a')), false, 550);
            assert!(!q.repeat_due(600, 1));
        }
    }
}
