//! Bounded USB2 boot-keyboard selection and report translation.
//! Pure rules used by the native controller and exercised on the host.

use crate::xhci_ring::{
    COMPLETION_SHORT_PACKET, COMPLETION_SUCCESS, Event, SPEED_FULL, SPEED_HIGH, SPEED_LOW,
};

pub const CONFIG_BYTES: usize = 1024;
pub const REPORT_BYTES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Configuration,
    Truncated,
    DescriptorLength,
    Interface,
    Endpoint,
    Hid,
    Ambiguous,
    Speed,
    Interval,
    ReportLength,
    ReportReserved,
    ReportError,
    ReportUsage(u8),
    CompletionIdentity,
    CompletionCode(u8),
    CompletionResidual(u32),
    RetirementUncertain,
    ResetTimeout,
}

/// Match the one outstanding normal-IN TD. IRQ counts do not identify it.
pub fn completion(event: Event, trb: u64, slot: u8, endpoint: u8) -> Result<(), Error> {
    if trb == 0
        || !trb.is_multiple_of(16)
        || slot == 0
        || !(3..=31).contains(&endpoint)
        || endpoint & 1 == 0
    {
        return Err(Error::CompletionIdentity);
    }
    let Event::Transfer {
        trb: actual,
        code,
        residual,
        slot: actual_slot,
        endpoint: actual_endpoint,
        event_data: false,
    } = event
    else {
        return Err(Error::CompletionIdentity);
    };
    if actual != trb || actual_slot != slot || actual_endpoint != endpoint {
        return Err(Error::CompletionIdentity);
    }
    if residual > REPORT_BYTES as u32 {
        return Err(Error::CompletionResidual(residual));
    }
    if code != COMPLETION_SUCCESS {
        return Err(Error::CompletionCode(code));
    }
    if residual != 0 {
        return Err(Error::CompletionResidual(residual));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub address: u8,
    pub packet: u16,
    /// xHCI exponent in microframes, not USB's bInterval.
    pub interval: u8,
}

impl Endpoint {
    pub fn parse(bytes: &[u8], speed: u8) -> Result<Self, Error> {
        Self::parse_with_minimum(bytes, speed, REPORT_BYTES as u16)
    }

    fn parse_with_minimum(bytes: &[u8], speed: u8, minimum: u16) -> Result<Self, Error> {
        if bytes.len() < 7 || usize::from(bytes[0]) != bytes.len() || bytes[1] != 5 {
            return Err(Error::DescriptorLength);
        }
        let address = bytes[2];
        let packet = u16::from_le_bytes([bytes[4], bytes[5]]);
        if address & 0xf0 != 0x80 || address & 15 == 0 || bytes[3] != 3 {
            return Err(Error::Endpoint);
        }
        let max = match speed {
            SPEED_LOW => 8,
            SPEED_FULL => 64,
            SPEED_HIGH => 1024,
            _ => return Err(Error::Speed),
        };
        if !(minimum..=max).contains(&packet) {
            return Err(Error::Endpoint);
        }
        let interval = match (speed, bytes[6]) {
            (_, 0) => return Err(Error::Interval),
            (SPEED_LOW, 1..=9) => return Err(Error::Interval),
            (SPEED_HIGH, 1..=16) => bytes[6] - 1,
            (SPEED_HIGH, _) => return Err(Error::Interval),
            (_, period) => (15 - (u16::from(period) * 8).leading_zeros()) as u8,
        };
        Ok(Self {
            address,
            packet,
            interval,
        })
    }

    pub fn dci(self) -> u8 {
        2 * (self.address & 15) + 1
    }

    /// First five DWORDs of a zeroed xHCI interrupt-IN endpoint context.
    pub fn context(self, ring: u64) -> [u32; 5] {
        self.context_for(ring, REPORT_BYTES as u16)
    }

    pub fn context_for(self, ring: u64, bytes: u16) -> [u32; 5] {
        assert!(ring.is_multiple_of(16));
        [
            u32::from(self.interval) << 16,
            (u32::from(self.packet) << 16) | (7 << 3) | (3 << 1),
            ring as u32 | 1,
            (ring >> 32) as u32,
            (u32::from(self.packet) << 16) | u32::from(bytes),
        ]
    }
}

pub const fn setup(kind: u8, request: u8, value: u16, interface: u16, length: u16) -> u64 {
    (kind as u64)
        | ((request as u64) << 8)
        | ((value as u64) << 16)
        | ((interface as u64) << 32)
        | ((length as u64) << 48)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootHid {
    pub configuration: u8,
    pub interface: u8,
    pub endpoint: Endpoint,
}

pub type Keyboard = BootHid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Input {
    Keyboard,
    BootMouse,
    QemuTablet,
}

impl Input {
    pub fn pointer_option(value: &[u8]) -> Option<Self> {
        match value {
            b"mouse" => Some(Self::BootMouse),
            b"tablet" => Some(Self::QemuTablet),
            _ => None,
        }
    }

    pub fn accepts_device(self, descriptor: crate::xhci_ring::DeviceDescriptor) -> bool {
        self != Self::QemuTablet || (descriptor.vendor, descriptor.product) == (0x0627, 1)
    }

    fn interface(self) -> [u8; 3] {
        match self {
            Self::Keyboard => [3, 1, 1],
            Self::BootMouse => [3, 1, 2],
            Self::QemuTablet => [3, 0, 0],
        }
    }

    fn min_packet(self) -> u16 {
        match self {
            Self::Keyboard => REPORT_BYTES as u16,
            Self::BootMouse => 3,
            Self::QemuTablet => 6,
        }
    }

    pub fn transfer_bytes(self, endpoint: Endpoint) -> u16 {
        match self {
            Self::BootMouse => endpoint.packet.min(4),
            _ => self.min_packet(),
        }
    }
}

struct Interface {
    number: u8,
    keyboard: bool,
    expected_endpoints: u8,
    endpoints: u8,
    addresses: u32,
    input: Option<Endpoint>,
    hid: bool,
}

impl Interface {
    fn finish(&self, configuration: u8, selected: &mut Option<Keyboard>) -> Result<(), Error> {
        if self.endpoints != self.expected_endpoints {
            return Err(Error::Interface);
        }
        if self.keyboard {
            if !self.hid {
                return Err(Error::Hid);
            }
            let endpoint = self.input.ok_or(Error::Endpoint)?;
            if selected.is_some() {
                return Err(Error::Ambiguous);
            }
            *selected = Some(Keyboard {
                configuration,
                interface: self.number,
                endpoint,
            });
        }
        Ok(())
    }
}

/// Device-local selection policy. Unsupported or malformed descriptors do not
/// stop a controller scan. Transport and ownership failures are handled by the
/// caller before this pure selector runs.
pub fn supported_configuration(bytes: &[u8], speed: u8) -> Option<Keyboard> {
    select(bytes, speed).ok().flatten()
}

/// Validate the complete configuration, including tails after a match.
pub fn select(bytes: &[u8], speed: u8) -> Result<Option<Keyboard>, Error> {
    select_input(bytes, speed, Input::Keyboard)
}

/// Select one complete boot mouse interface with an interrupt-IN endpoint.
pub fn mouse_configuration(bytes: &[u8], speed: u8) -> Option<BootHid> {
    select_input(bytes, speed, Input::BootMouse).ok().flatten()
}

/// Match the interrupt-IN TD before examining DMA or accepting its length.
/// A Stop Endpoint event is terminal only while the consumer is fenced.
pub fn mouse_completion(
    event: Event,
    expected: u64,
    slot: u8,
    endpoint: u8,
    requested: u8,
    retiring: bool,
) -> Result<Option<usize>, Error> {
    let Event::Transfer {
        trb,
        code,
        residual,
        slot: actual_slot,
        endpoint: actual_endpoint,
        event_data: false,
    } = event
    else {
        return Err(Error::CompletionIdentity);
    };
    if trb != expected
        || actual_endpoint != endpoint
        || (actual_slot != slot && !cfg!(absd_mutant_xhci_mouse_ignore_slot))
    {
        return Err(Error::CompletionIdentity);
    }
    match code {
        26..=28 if retiring => return Ok(None),
        COMPLETION_SUCCESS if residual == 0 => {}
        COMPLETION_SHORT_PACKET if residual > 0 && residual <= u32::from(requested) => {}
        COMPLETION_SUCCESS | COMPLETION_SHORT_PACKET => {
            return Err(Error::CompletionResidual(residual));
        }
        _ => return Err(Error::CompletionCode(code)),
    }
    let length = usize::from(requested) - residual as usize;
    Ok(
        (length >= 3 && (!retiring || cfg!(absd_mutant_xhci_mouse_deliver_retiring)))
            .then_some(length),
    )
}

/// Device-reported errors that halt the endpoint (xHCI 1.2 4.8.3, 4.10.2):
/// Babble Detected, USB Transaction Error and Stall Error.
/// Only the known halt codes and a short report on the outstanding
/// keyboard TD permit the existing fenced controller restart.
pub fn keyboard_restart(code: u8) -> bool {
    COMPLETION_HALTING.contains(&code) || code == COMPLETION_SHORT_PACKET
}

const COMPLETION_HALTING: [u8; 3] = [3, 4, 6];

/// The pump's classification of one Transfer Event already routed to the
/// mouse's live slot and interrupt DCI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MouseOutcome {
    /// The outstanding TD retired, with the report length to deliver.
    Completed(Option<usize>),
    /// The device halted the endpoint on the exact outstanding TD. Only
    /// this is confined to the mouse slot, whose retirement resets the
    /// halted endpoint instead of stopping it.
    Halted(u8),
    /// No outstanding TD, a wrong TD, event data, a malformed residual or
    /// any other code. The caller quarantines the positively routed slot;
    /// an unrouted or stale-generation event remains controller-wide.
    Controller(Error),
}

pub fn mouse_outcome(
    event: Event,
    outstanding: Option<u64>,
    slot: u8,
    endpoint: u8,
    requested: u8,
    retiring: bool,
) -> MouseOutcome {
    let Some(expected) = outstanding else {
        return MouseOutcome::Controller(Error::CompletionIdentity);
    };
    match mouse_completion(event, expected, slot, endpoint, requested, retiring) {
        Ok(length) => MouseOutcome::Completed(length),
        Err(Error::CompletionCode(code)) if COMPLETION_HALTING.contains(&code) => {
            MouseOutcome::Halted(code)
        }
        Err(error) => MouseOutcome::Controller(error),
    }
}

pub fn select_input(bytes: &[u8], speed: u8, input: Input) -> Result<Option<Keyboard>, Error> {
    select_interface(bytes, speed, input.interface(), input.min_packet(), None)
}

/// Try the default HID report protocol only after a valid configuration
/// has yielded no boot keyboard. Multiple eligible interfaces are ambiguous.
pub fn report_candidate(bytes: &[u8], speed: u8) -> Option<(Keyboard, u16)> {
    let candidate =
        select_interface(bytes, speed, [3, 0, 0], Input::Keyboard.min_packet(), None).ok()??;
    report_length(bytes, candidate)
}

/// Isolate unsupported sibling interfaces while still validating the complete
/// configuration and uniqueness of endpoints in the active settings.
pub fn candidate(bytes: &[u8], speed: u8, number: u8) -> Option<(Keyboard, u16, bool)> {
    let k = select_interface(
        bytes,
        speed,
        [3, 0, 0],
        Input::Keyboard.min_packet(),
        Some(number),
    )
    .ok()??;
    let (_, len) = report_length(bytes, k)?;
    let mut tail = bytes;
    while !tail.is_empty() {
        let (d, next) = tail.split_at(usize::from(tail[0]));
        if d[1] == 4 && d[2] == number && d[3] == 0 {
            return Some((k, len, d[6..8] == [1, 1]));
        }
        tail = next;
    }
    None
}

fn report_length(bytes: &[u8], candidate: Keyboard) -> Option<(Keyboard, u16)> {
    // select_interface already validated descriptor lengths, settings and
    // the uniqueness of the report descriptor on this interface.
    let mut selected = false;
    let mut tail = bytes;
    while !tail.is_empty() {
        let (d, next) = tail.split_at(usize::from(tail[0]));
        if d[1] == 4 {
            selected = d[2] == candidate.interface && d[3] == 0;
        }
        if selected && d[1] == 0x21 {
            let report = d[6..]
                .as_chunks::<3>()
                .0
                .iter()
                .take(usize::from(d[5]))
                .find(|e| e[0] == 0x22)?;
            let length = u16::from_le_bytes([report[1], report[2]]);
            return (length <= CONFIG_BYTES as u16).then_some((candidate, length));
        }
        tail = next;
    }
    None
}

fn select_interface(
    bytes: &[u8],
    speed: u8,
    class: [u8; 3],
    minimum: u16,
    number_filter: Option<u8>,
) -> Result<Option<Keyboard>, Error> {
    if bytes.len() < 9 || bytes.len() > CONFIG_BYTES || bytes[0] != 9 || bytes[1] != 2 {
        return Err(Error::Configuration);
    }
    let total = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    if total != bytes.len() || bytes[4] == 0 || bytes[5] == 0 || bytes[7] & 0x80 == 0 {
        return Err(Error::Configuration);
    }
    let mut at = 9;
    let mut active = false;
    let mut addresses = 0u32;
    let mut current: Option<Interface> = None;
    let mut selected = None;
    // At most (1024 - 9) / 9 interface descriptors fit. Storing their
    // identities also bounds duplicate-setting checks without allocation.
    let mut settings = [0u16; (CONFIG_BYTES - 9) / 9];
    let mut setting_count = 0;
    let mut interfaces = [0u64; 4];
    let mut default_interfaces = [0u64; 4];
    while at < bytes.len() {
        if bytes.len() - at < 2 {
            return Err(Error::Truncated);
        }
        let length = usize::from(bytes[at]);
        if length < 2 {
            return Err(Error::DescriptorLength);
        }
        let next = at
            .checked_add(length)
            .filter(|&n| n <= total)
            .ok_or(Error::Truncated)?;
        let descriptor = &bytes[at..next];
        match descriptor[1] {
            2 => return Err(Error::Configuration),
            4 => {
                if length < 9 {
                    return Err(Error::DescriptorLength);
                }
                if let Some(previous) = current.take() {
                    previous.finish(bytes[5], &mut selected)?;
                }
                let number = descriptor[2];
                let alternate = descriptor[3];
                if number >= bytes[4] {
                    return Err(Error::Interface);
                }
                let identity = (u16::from(number) << 8) | u16::from(alternate);
                if settings[..setting_count].contains(&identity) || setting_count == settings.len()
                {
                    return Err(Error::Interface);
                }
                settings[setting_count] = identity;
                setting_count += 1;
                interfaces[usize::from(number / 64)] |= 1 << (number % 64);
                if alternate == 0 {
                    default_interfaces[usize::from(number / 64)] |= 1 << (number % 64);
                }
                active = alternate == 0;
                current = Some(Interface {
                    number,
                    keyboard: active
                        && number_filter.map_or(descriptor[5..8] == class, |n| {
                            n == number && descriptor[5] == 3
                        }),
                    expected_endpoints: descriptor[4],
                    endpoints: 0,
                    addresses: 0,
                    input: None,
                    hid: false,
                });
            }
            5 => {
                if length < 7 {
                    return Err(Error::DescriptorLength);
                }
                let interface = current.as_mut().ok_or(Error::Interface)?;
                let address = descriptor[2];
                if address & 0x70 != 0 || address & 15 == 0 {
                    return Err(Error::Endpoint);
                }
                let bit = 1 << ((address & 15) + if address & 0x80 != 0 { 16 } else { 0 });
                if interface.addresses & bit != 0 {
                    return Err(Error::Endpoint);
                }
                if active && number_filter.is_some() {
                    if addresses & bit != 0 {
                        return Err(Error::Endpoint);
                    }
                    addresses |= bit;
                }
                interface.addresses |= bit;
                interface.endpoints = interface.endpoints.checked_add(1).ok_or(Error::Endpoint)?;
                if interface.keyboard && address & 0x80 != 0 {
                    if interface.input.is_some() {
                        return Err(Error::Endpoint);
                    }
                    interface.input =
                        Some(Endpoint::parse_with_minimum(descriptor, speed, minimum)?);
                }
            }
            0x21 if current.as_ref().is_some_and(|i| i.keyboard) => {
                let interface = current.as_mut().unwrap();
                if length < 9
                    || interface.hid
                    || descriptor[5] == 0
                    || 6 + usize::from(descriptor[5]) * 3 > length
                {
                    return Err(Error::Hid);
                }
                let mut report = false;
                for entry in descriptor[6..6 + usize::from(descriptor[5]) * 3]
                    .as_chunks::<3>()
                    .0
                {
                    if entry[0] == 0x22 {
                        if report || u16::from_le_bytes([entry[1], entry[2]]) == 0 {
                            return Err(Error::Hid);
                        }
                        report = true;
                    }
                }
                if !report {
                    return Err(Error::Hid);
                }
                interface.hid = true;
            }
            _ => {}
        }
        at = next;
    }
    if let Some(previous) = current {
        previous.finish(bytes[5], &mut selected)?;
    }
    if interfaces != default_interfaces
        || interfaces.iter().map(|word| word.count_ones()).sum::<u32>() != u32::from(bytes[4])
    {
        return Err(Error::Interface);
    }
    Ok(selected)
}

pub const MAX_TEXT_BYTES: usize = 6 * 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Presses {
    bytes: [u8; MAX_TEXT_BYTES],
    len: usize,
}

impl Presses {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Last observed physical boot-keyboard set, independent of text policy.
/// Only keys[..key_count] are nonzero, sorted and deduplicated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysicalState {
    pub modifiers: u8,
    pub keys: [u8; 6],
    pub key_count: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyTransition {
    pub usage: u16,
    pub pressed: bool,
}

/// Six releases, six presses, and eight changed modifier bits at most.
/// This is an in-memory observation batch, not the keyboard wire ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transitions {
    entries: [KeyTransition; 20],
    len: usize,
}

impl Transitions {
    fn new() -> Self {
        Self {
            entries: [KeyTransition {
                usage: 0,
                pressed: false,
            }; 20],
            len: 0,
        }
    }

    fn push(&mut self, usage: u16, pressed: bool) {
        self.entries[self.len] = KeyTransition { usage, pressed };
        self.len += 1;
    }

    pub fn as_slice(&self) -> &[KeyTransition] {
        &self.entries[..self.len]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservedReport {
    /// None means the initial, fenced or lost baseline: do not infer edges.
    pub before: Option<PhysicalState>,
    pub after: PhysicalState,
    pub transitions: Transitions,
    pub text: Presses,
}

#[derive(Default)]
pub struct Reports {
    held: [u8; 6],
    physical: Option<PhysicalState>,
    caps: bool,
    application_cursor: bool,
    application_keypad: bool,
    pub invalid: u64,
    pub unmapped: u64,
}

impl Reports {
    pub const fn new() -> Self {
        Self {
            held: [0; 6],
            physical: None,
            caps: false,
            application_cursor: false,
            application_keypad: false,
            invalid: 0,
            unmapped: 0,
        }
    }

    /// The console renderer controls the physical text encoding. The
    /// independently leased HID event route remains in usage space.
    pub fn set_terminal_modes(&mut self, cursor: bool, keypad: bool) {
        self.application_cursor = cursor;
        self.application_keypad = keypad;
    }

    /// Mark a gap in observations without fabricating key releases or
    /// clearing the last valid text/Caps state. The next valid report is SYNC
    /// material rather than an inferred edge history across that gap.
    pub fn invalidate_baseline(&mut self) {
        self.physical = None;
    }

    /// Clear private key state at a terminal source fence, without input.
    pub fn fence(&mut self) {
        self.held = [0; 6];
        self.caps = false;
        self.invalidate_baseline();
    }

    /// Validate the whole boot report before updating either state. Padding
    /// is 0, ordinary usages are 0x04..=0xa4, and modifiers occur only in the
    /// first-byte bitmap. Invalid observations retain held keys and Caps but
    /// break physical continuity. They never mean an all-keys-up report.
    pub fn observe(&mut self, report: &[u8]) -> Result<ObservedReport, Error> {
        self.decode(report, true)
    }

    fn decode(&mut self, report: &[u8], strict: bool) -> Result<ObservedReport, Error> {
        let error = if report.len() != REPORT_BYTES {
            Some(Error::ReportLength)
        } else if strict && report[1] != 0 {
            Some(Error::ReportReserved)
        } else if report[2..].iter().any(|key| (1..=3).contains(key)) {
            Some(Error::ReportError)
        } else if let Some(&usage) = report[2..].iter().find(|key| strict && **key > 0xa4) {
            Some(Error::ReportUsage(usage))
        } else {
            None
        };
        if let Some(error) = error {
            self.invalid = self.invalid.saturating_add(1);
            self.invalidate_baseline();
            return Err(error);
        }
        // Preserve report order for the existing Console text translator.
        let mut keys = [0; 6];
        let mut count = 0;
        for &key in &report[2..] {
            if key != 0 && !keys[..count].contains(&key) {
                keys[count] = key;
                count += 1;
            }
        }
        let mut canonical = keys;
        canonical[..count].sort_unstable();
        let after = PhysicalState {
            modifiers: report[0],
            keys: canonical,
            key_count: count as u8,
        };
        let before = self.physical;
        let mut transitions = Transitions::new();
        if let Some(previous) = before {
            // Deterministic encoding: sorted releases, sorted presses, then
            // ascending modifier usages. This does not assert physical order.
            for &key in &previous.keys[..usize::from(previous.key_count)] {
                if !after.keys.contains(&key) {
                    transitions.push(u16::from(key), false);
                }
            }
            for &key in &after.keys[..count] {
                if !previous.keys.contains(&key) {
                    transitions.push(u16::from(key), true);
                }
            }
            for bit in 0..8 {
                let mask = 1 << bit;
                if (previous.modifiers ^ after.modifiers) & mask != 0 {
                    transitions.push(0xe0 + bit, after.modifiers & mask != 0);
                }
            }
        }
        if keys.contains(&0x39) && !self.held.contains(&0x39) {
            self.caps = !self.caps;
        }
        let mut text = Presses {
            bytes: [0; MAX_TEXT_BYTES],
            len: 0,
        };
        for &key in &keys[..count] {
            if self.held.contains(&key) || key == 0x39 {
                continue;
            }
            if let Some(byte) = ascii(key, report[0], self.caps) {
                text.bytes[text.len] = byte;
                text.len += 1;
            } else if report[0] == 0
                && let Some(sequence) =
                    terminal_key(key, self.application_cursor, self.application_keypad)
            {
                text.bytes[text.len..text.len + sequence.len()].copy_from_slice(sequence);
                text.len += sequence.len();
            } else {
                self.unmapped = self.unmapped.saturating_add(1);
            }
        }
        self.held = keys;
        self.physical = Some(after);
        Ok(ObservedReport {
            before,
            after,
            transitions,
            text,
        })
    }

    /// Stock Console translation keeps reserved/OEM-byte tolerance. Length and
    /// rollover/error key state remain checked. These bytes cannot establish
    /// event continuity or become an event record.
    pub fn translate(&mut self, report: &[u8]) -> Result<Presses, Error> {
        let result = self
            .decode(report, false)
            .map(|observation| observation.text);
        if report.len() == REPORT_BYTES
            && (report[1] != 0 || report[2..].iter().any(|key| *key > 0xa4))
        {
            self.invalidate_baseline();
        }
        result
    }
}

fn terminal_key(key: u8, cursor: bool, keypad: bool) -> Option<&'static [u8]> {
    const CURSOR: [&[u8]; 4] = [b"\x1b[C", b"\x1b[D", b"\x1b[B", b"\x1b[A"];
    const APPLICATION: [&[u8]; 4] = [b"\x1bOC", b"\x1bOD", b"\x1bOB", b"\x1bOA"];
    const FUNCTION: [&[u8]; 12] = [
        b"\x1bOP",
        b"\x1bOQ",
        b"\x1bOR",
        b"\x1bOS",
        b"\x1b[15~",
        b"\x1b[17~",
        b"\x1b[18~",
        b"\x1b[19~",
        b"\x1b[20~",
        b"\x1b[21~",
        b"\x1b[23~",
        b"\x1b[24~",
    ];
    const KEYPAD: [&[u8]; 15] = [
        b"\x1bOo", b"\x1bOj", b"\x1bOm", b"\x1bOk", b"\x1bOM", b"\x1bOq", b"\x1bOr", b"\x1bOs",
        b"\x1bOt", b"\x1bOu", b"\x1bOv", b"\x1bOw", b"\x1bOx", b"\x1bOy", b"\x1bOp",
    ];
    const NUMERIC: [&[u8]; 15] = [
        b"/", b"*", b"-", b"+", b"\r", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9", b"0",
    ];
    Some(match key {
        0x3a..=0x45 => FUNCTION[usize::from(key - 0x3a)],
        0x49 => b"\x1b[2~",
        0x4a if cursor => b"\x1bOH",
        0x4a => b"\x1b[H",
        0x4b => b"\x1b[5~",
        0x4c => b"\x1b[3~",
        0x4d if cursor => b"\x1bOF",
        0x4d => b"\x1b[F",
        0x4e => b"\x1b[6~",
        0x4f..=0x52 => (if cursor { APPLICATION } else { CURSOR })[usize::from(key - 0x4f)],
        0x54..=0x62 => (if keypad { KEYPAD } else { NUMERIC })[usize::from(key - 0x54)],
        0x63 if keypad => b"\x1bOn",
        0x63 => b".",
        _ => return None,
    })
}

fn ascii(key: u8, modifiers: u8, caps: bool) -> Option<u8> {
    if modifiers & 0xcc != 0 {
        return None;
    }
    let shift = modifiers & 0x22 != 0;
    if modifiers & 0x11 != 0 {
        return match key {
            4..=29 => Some(key - 3),
            47 => Some(0x1b), // Ctrl-[
            48 => Some(0x1d), // Ctrl-], the local console prefix
            49 => Some(0x1c), // Ctrl-\
            _ => None,
        };
    }
    if (4..=29).contains(&key) {
        return Some(if shift ^ caps { b'A' } else { b'a' } + key - 4);
    }
    if (30..=39).contains(&key) {
        return Some(if shift { b"!@#$%^&*()" } else { b"1234567890" }[usize::from(key - 30)]);
    }
    Some(match key {
        40 => b'\n',
        41 => 0x1b,
        0x2a | 0x4c => 0x7f, // Backspace and Delete in the append-only text stream
        43 => b'\t',
        44 => b' ',
        45 => {
            if shift {
                b'_'
            } else {
                b'-'
            }
        }
        46 => {
            if shift {
                b'+'
            } else {
                b'='
            }
        }
        47 => {
            if shift {
                b'{'
            } else {
                b'['
            }
        }
        48 => {
            if shift {
                b'}'
            } else {
                b']'
            }
        }
        49 => {
            if shift {
                b'|'
            } else {
                b'\\'
            }
        }
        51 => {
            if shift {
                b':'
            } else {
                b';'
            }
        }
        52 => {
            if shift {
                b'"'
            } else {
                b'\''
            }
        }
        53 => {
            if shift {
                b'~'
            } else {
                b'`'
            }
        }
        54 => {
            if shift {
                b'<'
            } else {
                b','
            }
        }
        55 => {
            if shift {
                b'>'
            } else {
                b'.'
            }
        }
        56 => {
            if shift {
                b'?'
            } else {
                b'/'
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    const CONFIG: [u8; 34] = [
        9, 2, 34, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22,
        63, 0, 7, 5, 0x81, 3, 8, 0, 10,
    ];

    fn total(bytes: &mut [u8]) {
        let length = (bytes.len() as u16).to_le_bytes();
        bytes[2..4].copy_from_slice(&length);
    }

    fn report(modifiers: u8, keys: &[u8]) -> [u8; 8] {
        let mut out = [0; 8];
        out[0] = modifiers;
        out[2..2 + keys.len()].copy_from_slice(keys);
        out
    }

    #[test]
    fn no_boot_report_candidate_is_bounded_and_unambiguous() {
        assert!(report_candidate(&CONFIG, SPEED_FULL).is_none());
        let mut c = CONFIG;
        c[16] = 0;
        c[15] = 0;
        assert_eq!(select(&c, SPEED_FULL), Ok(None));
        assert_eq!(report_candidate(&c, SPEED_FULL).unwrap().1, 63);
        c[26] = 5;
        assert!(report_candidate(&c, SPEED_FULL).is_none());
        c[18] = 0;
        assert!(report_candidate(&c, SPEED_FULL).is_none());
    }
    #[test]
    fn selects_boot_interface_and_builds_speed_specific_interval() {
        let selected = select(&CONFIG, SPEED_FULL).unwrap().unwrap();
        assert_eq!(selected.configuration, 1);
        assert_eq!(selected.interface, 0);
        assert_eq!(selected.endpoint.address, 0x81);
        assert_eq!(selected.endpoint.packet, 8);
        assert_eq!(selected.endpoint.dci(), 3);
        assert_eq!(selected.endpoint.interval, 6); // floor(log2(10 * 8))
        assert_eq!(
            select(&CONFIG, SPEED_LOW)
                .unwrap()
                .unwrap()
                .endpoint
                .interval,
            6
        );
        assert_eq!(
            select(&CONFIG, SPEED_HIGH)
                .unwrap()
                .unwrap()
                .endpoint
                .interval,
            9
        );
        assert_eq!(select(&CONFIG, 4), Err(Error::Speed));
    }

    #[test]
    fn rejected_lower_port_configurations_do_not_hide_a_keyboard() {
        let mut oversized = std::vec![0; CONFIG_BYTES + 1];
        oversized[..CONFIG.len()].copy_from_slice(&CONFIG);
        total(&mut oversized);
        let mut attributes = CONFIG.to_vec();
        attributes[7] = 0;
        let mut endpoint = CONFIG.to_vec();
        endpoint[29] = 0x80;
        let mut ambiguous = CONFIG.to_vec();
        ambiguous.extend_from_slice(&CONFIG[9..]);
        ambiguous[4] = 2;
        ambiguous[36] = 1;
        total(&mut ambiguous);
        for rejected in [&oversized, &attributes, &endpoint, &ambiguous] {
            assert!(select(rejected, SPEED_FULL).is_err());
            assert_eq!(supported_configuration(rejected, SPEED_FULL), None);
            let selected = [rejected.as_slice(), CONFIG.as_slice()]
                .into_iter()
                .enumerate()
                .find_map(|(port, bytes)| {
                    supported_configuration(bytes, SPEED_FULL).map(|keyboard| (port, keyboard))
                });
            assert_eq!(
                selected,
                Some((1, select(&CONFIG, SPEED_FULL).unwrap().unwrap()))
            );
        }
    }

    #[test]
    fn endpoint_context_and_control_setup_have_explicit_wire_fields() {
        let endpoint = select(&CONFIG, SPEED_FULL).unwrap().unwrap().endpoint;
        assert_eq!(
            endpoint.context(0x1_2345_6000),
            [6 << 16, (8 << 16) | 62, 0x2345_6001, 1, (8 << 16) | 8]
        );
        assert_eq!(
            setup(0x21, 0x0b, 0, 3, 0).to_le_bytes(),
            [0x21, 0x0b, 0, 0, 3, 0, 0, 0]
        );
        assert_eq!(
            setup(0xa1, 3, 0, 3, 1).to_le_bytes(),
            [0xa1, 3, 0, 0, 3, 0, 1, 0]
        );
        assert_eq!(setup(0, 9, 2, 0, 0).to_le_bytes(), [0, 9, 2, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn completion_identity_is_independent_of_interrupt_credit() {
        let event = Event::Transfer {
            trb: 0x4000,
            code: 1,
            residual: 0,
            slot: 1,
            endpoint: 3,
            event_data: false,
        };
        assert_eq!(completion(event, 0x4000, 1, 3), Ok(()));
        for (pointer, slot, endpoint) in [
            (0x4010, 1, 3),
            (0x4000, 2, 3),
            (0x4000, 1, 5),
            (0, 1, 3),
            (0x4001, 1, 3),
            (0x4000, 0, 3),
            (0x4000, 1, 2),
        ] {
            assert_eq!(
                completion(event, pointer, slot, endpoint),
                Err(Error::CompletionIdentity)
            );
        }
        for wrong in [
            Event::Transfer {
                event_data: true,
                trb: 0x4000,
                code: 1,
                residual: 0,
                slot: 1,
                endpoint: 3,
            },
            Event::CommandCompletion {
                command: 0x4000,
                code: 1,
                slot: 1,
            },
            Event::PortStatusChange { port: 1 },
        ] {
            assert_eq!(
                completion(wrong, 0x4000, 1, 3),
                Err(Error::CompletionIdentity)
            );
        }
    }

    #[test]
    fn stall_babble_and_short_reports_fail_the_actual_completion_rule() {
        for code in 0..=255 {
            assert_eq!(keyboard_restart(code), matches!(code, 3 | 4 | 6 | 13));
            let event = Event::Transfer {
                trb: 0x4000,
                code,
                residual: 0,
                slot: 1,
                endpoint: 3,
                event_data: false,
            };
            assert_eq!(
                completion(event, 0x4000, 1, 3),
                if code == 1 {
                    Ok(())
                } else {
                    Err(Error::CompletionCode(code))
                }
            );
        }
        for residual in [1, 7, 8, 9, 0xff_ffff] {
            let event = Event::Transfer {
                trb: 0x4000,
                code: 1,
                residual,
                slot: 1,
                endpoint: 3,
                event_data: false,
            };
            assert_eq!(
                completion(event, 0x4000, 1, 3),
                Err(Error::CompletionResidual(residual))
            );
        }
    }

    #[test]
    fn every_truncation_and_descriptor_length_is_bounded() {
        for length in 0..CONFIG.len() {
            assert!(select(&CONFIG[..length], SPEED_FULL).is_err());
            if length >= 9 {
                let mut short = CONFIG[..length].to_vec();
                total(&mut short);
                assert!(select(&short, SPEED_FULL).is_err());
            }
        }
        for (at, valid) in [(9, 9), (18, 9), (27, 7)] {
            for length in 0..=255u8 {
                let mut bytes = CONFIG;
                bytes[at] = length;
                let result = select(&bytes, SPEED_FULL);
                assert_eq!(result.is_ok(), length == valid, "at={at} len={length}");
            }
        }
    }

    #[test]
    fn validates_entire_tail_even_after_keyboard() {
        let mut bytes = CONFIG.to_vec();
        bytes.extend_from_slice(&[2, 0xee]);
        total(&mut bytes);
        assert!(select(&bytes, SPEED_FULL).unwrap().is_some());
        bytes.extend_from_slice(&[0, 0xee]);
        total(&mut bytes);
        assert_eq!(select(&bytes, SPEED_FULL), Err(Error::DescriptorLength));
        let mut full = CONFIG.to_vec();
        while full.len() < CONFIG_BYTES {
            full.extend_from_slice(&[2, 0xee]);
        }
        total(&mut full);
        assert!(select(&full, SPEED_FULL).unwrap().is_some());
        full.push(0);
        total(&mut full);
        assert_eq!(select(&full, SPEED_FULL), Err(Error::Configuration));
    }

    #[test]
    fn endpoint_duplicates_are_scoped_to_interface_setting() {
        let mut alternate = CONFIG.to_vec();
        let mut extra = CONFIG[9..].to_vec();
        extra[3] = 1;
        alternate.extend_from_slice(&extra);
        total(&mut alternate);
        assert!(select(&alternate, SPEED_FULL).unwrap().is_some());
        alternate[34 + 3] = 0;
        assert_eq!(select(&alternate, SPEED_FULL), Err(Error::Interface));

        let mut duplicate = CONFIG.to_vec();
        duplicate[13] = 2;
        duplicate.extend_from_slice(&CONFIG[27..]);
        total(&mut duplicate);
        assert_eq!(select(&duplicate, SPEED_FULL), Err(Error::Endpoint));
    }

    #[test]
    fn refuses_ambiguous_interfaces_and_bad_counts() {
        let mut bytes = CONFIG.to_vec();
        bytes[4] = 2;
        let mut extra = CONFIG[9..].to_vec();
        extra[2] = 1;
        bytes.extend_from_slice(&extra);
        total(&mut bytes);
        assert_eq!(select(&bytes, SPEED_FULL), Err(Error::Ambiguous));
        for (offset, value) in [(4, 2), (5, 0), (7, 0), (11, 1), (13, 0), (13, 2)] {
            let mut bytes = CONFIG;
            bytes[offset] = value;
            assert!(
                select(&bytes, SPEED_FULL).is_err(),
                "offset={offset} value={value}"
            );
        }
        let mut mouse = CONFIG;
        mouse[16] = 2;
        assert_eq!(select(&mouse, SPEED_FULL), Ok(None));
    }

    #[test]
    fn requires_a_valid_hid_report_descriptor_reference() {
        for (offset, value) in [(19, 0xee), (23, 0), (23, 2), (24, 0x23), (25, 0)] {
            let mut bytes = CONFIG;
            bytes[offset] = value;
            assert_eq!(select(&bytes, SPEED_FULL), Err(Error::Hid));
        }
    }

    #[test]
    fn endpoint_packet_address_and_interval_boundaries() {
        for speed in [SPEED_LOW, SPEED_FULL, SPEED_HIGH] {
            let max = match speed {
                SPEED_LOW => 8,
                SPEED_FULL => 64,
                _ => 1024,
            };
            for packet in [0, 1, 7, 8, 9, 64, 65, 1024, 1025, 0x0808, u16::MAX] {
                let mut endpoint = CONFIG[27..].to_vec();
                endpoint[4..6].copy_from_slice(&packet.to_le_bytes());
                assert_eq!(
                    Endpoint::parse(&endpoint, speed).is_ok(),
                    (8..=max).contains(&packet)
                );
            }
            for period in 0..=255u8 {
                let mut endpoint = CONFIG[27..].to_vec();
                endpoint[6] = period;
                let parsed = Endpoint::parse(&endpoint, speed);
                assert_eq!(
                    parsed.is_ok(),
                    period != 0
                        && (speed != SPEED_HIGH || period <= 16)
                        && (speed != SPEED_LOW || period >= 10)
                );
                if let Ok(endpoint) = parsed {
                    let microframes = 1u32 << endpoint.interval;
                    let usb_period = if speed == SPEED_HIGH {
                        1 << (period - 1)
                    } else {
                        u32::from(period) * 8
                    };
                    assert!(microframes <= usb_period && microframes * 2 > usb_period);
                }
            }
        }
        for address in 0..=255u8 {
            let mut endpoint = CONFIG[27..].to_vec();
            endpoint[2] = address;
            assert_eq!(
                Endpoint::parse(&endpoint, SPEED_FULL).is_ok(),
                address & 0xf0 == 0x80 && address & 15 != 0
            );
        }
        let mut endpoint = CONFIG[27..].to_vec();
        endpoint[0] = 255;
        assert_eq!(
            Endpoint::parse(&endpoint, SPEED_FULL),
            Err(Error::DescriptorLength)
        );
    }

    #[test]
    fn new_press_set_has_no_repeat_for_hold_reorder_duplicate_or_release() {
        let mut state = Reports::new();
        assert_eq!(state.translate(&report(0, &[4, 5])).unwrap().bytes(), b"ab");
        assert_eq!(
            state.translate(&report(0, &[5, 4, 4])).unwrap().bytes(),
            b""
        );
        assert_eq!(
            state.translate(&report(0x22, &[4, 5])).unwrap().bytes(),
            b""
        );
        assert_eq!(state.translate(&report(0, &[5])).unwrap().bytes(), b"");
        assert_eq!(state.translate(&report(0, &[5, 4])).unwrap().bytes(), b"a");
        assert_eq!(state.translate(&report(0, &[])).unwrap().bytes(), b"");
        assert_eq!(
            state
                .translate(&report(0, &[4, 4, 4, 4, 4, 4]))
                .unwrap()
                .bytes(),
            b"a"
        );
    }

    #[test]
    fn local_console_prefix_is_available_on_physical_usb_keyboards() {
        let mut state = Reports::new();
        assert_eq!(state.translate(&report(1, &[48])).unwrap().bytes(), &[0x1d]);
    }

    #[test]
    fn modifiers_caps_and_control_have_local_byte_semantics() {
        let mut state = Reports::new();
        assert_eq!(
            state.translate(&report(2, &[4, 30, 45])).unwrap().bytes(),
            b"A!_"
        );
        state.translate(&report(0, &[])).unwrap();
        assert_eq!(
            state.translate(&report(0, &[4, 0x39])).unwrap().bytes(),
            b"A"
        );
        state.translate(&report(0, &[])).unwrap();
        assert_eq!(state.translate(&report(2, &[4])).unwrap().bytes(), b"a");
        state.translate(&report(0, &[])).unwrap();
        assert_eq!(
            state.translate(&report(1, &[4, 6])).unwrap().bytes(),
            &[1, 3]
        );
        for modifier in [4, 8, 0x40, 0x80] {
            state.translate(&report(0, &[])).unwrap();
            assert_eq!(
                state.translate(&report(modifier, &[4])).unwrap().bytes(),
                b""
            );
            assert_eq!(state.translate(&report(0, &[4])).unwrap().bytes(), b"");
        }
        state.fence();
        assert_eq!(state.translate(&report(0, &[4])).unwrap().bytes(), b"a");
    }

    #[test]
    fn stock_text_tolerates_reserved_oem_byte() {
        let mut state = Reports::new();
        let mut bytes = report(0, &[4]);
        bytes[1] = 0x99;
        assert_eq!(state.translate(&bytes).unwrap().bytes(), b"a");
        assert_eq!(state.invalid, 0);
        bytes[2] = 1;
        assert_eq!(state.translate(&bytes), Err(Error::ReportError));
    }

    #[test]
    fn stock_text_counts_oem_usages_as_unmapped_without_losing_text() {
        let mut state = Reports::new();
        for usage in 0xa5..=0xff {
            assert_eq!(
                state.translate(&report(0, &[4, usage])).unwrap().bytes(),
                b"a"
            );
            state.translate(&report(0, &[])).unwrap();
        }
        assert_eq!(state.unmapped, 0xff - 0xa5 + 1);
        assert_eq!(state.invalid, 0);
    }

    #[test]
    fn rollover_and_invalid_length_preserve_last_valid_state() {
        let mut state = Reports::new();
        state.translate(&report(0, &[4])).unwrap();
        for error in 1..=3 {
            assert_eq!(
                state.translate(&report(0, &[error; 6])),
                Err(Error::ReportError)
            );
            assert_eq!(state.translate(&report(0, &[4])).unwrap().bytes(), b"");
        }
        for length in 0..=9 {
            if length != 8 {
                assert_eq!(state.translate(&[0; 9][..length]), Err(Error::ReportLength));
            }
        }
        let mut reserved = report(0, &[4]);
        reserved[1] = 0xff;
        assert_eq!(state.translate(&reserved).unwrap().bytes(), b"");
        state.translate(&report(0, &[])).unwrap();
        assert_eq!(state.translate(&report(0, &[4])).unwrap().bytes(), b"a");
        assert_eq!(state.invalid, 12);
    }

    #[test]
    fn fixed_mapping_and_diagnostics_cover_unimplemented_usages() {
        let mut state = Reports::new();
        assert_eq!(
            state
                .translate(&report(0, &[40, 41, 42, 43, 44, 0x70]))
                .unwrap()
                .bytes(),
            &[10, 27, 127, 9, 32]
        );
        assert_eq!(state.unmapped, 1);
        state.invalid = u64::MAX;
        state.unmapped = u64::MAX;
        assert_eq!(state.translate(&[1]), Err(Error::ReportLength));
        state.translate(&report(0, &[])).unwrap();
        assert_eq!(state.translate(&report(0, &[0x70])).unwrap().bytes(), b"");
        assert_eq!(state.invalid, u64::MAX);
        assert_eq!(state.unmapped, u64::MAX);
    }
    #[test]
    fn physical_observation_has_unknown_initial_baseline_and_canonical_set() {
        let mut reports = Reports::new();
        let first = reports.observe(&report(0, &[5, 4, 5])).unwrap();
        assert_eq!(first.before, None);
        assert_eq!(
            first.after,
            PhysicalState {
                modifiers: 0,
                keys: [4, 5, 0, 0, 0, 0],
                key_count: 2
            }
        );
        assert!(first.transitions.as_slice().is_empty());
        // Canonical physical ordering must not reorder existing text output.
        assert_eq!(first.text.bytes(), b"ba");
        let held = reports.observe(&report(0, &[4, 5, 4])).unwrap();
        assert_eq!(held.before, Some(first.after));
        assert_eq!(held.after, first.after);
        assert!(held.transitions.as_slice().is_empty());
        assert!(held.text.bytes().is_empty());
        let changed = reports.observe(&report(0x81, &[6, 5])).unwrap();
        assert_eq!(
            changed.transitions.as_slice(),
            &[
                KeyTransition {
                    usage: 4,
                    pressed: false
                },
                KeyTransition {
                    usage: 6,
                    pressed: true
                },
                KeyTransition {
                    usage: 0xe0,
                    pressed: true
                },
                KeyTransition {
                    usage: 0xe7,
                    pressed: true
                },
            ]
        );
        let modifiers = reports.observe(&report(0, &[5, 6])).unwrap();
        assert_eq!(
            modifiers.transitions.as_slice(),
            &[
                KeyTransition {
                    usage: 0xe0,
                    pressed: false
                },
                KeyTransition {
                    usage: 0xe7,
                    pressed: false
                },
            ]
        );
    }

    #[test]
    fn full_transition_batch_includes_six_releases_six_presses_eight_modifiers() {
        let mut reports = Reports::new();
        reports.observe(&report(0, &[4, 5, 6, 7, 8, 9])).unwrap();
        let change = reports
            .observe(&report(0xff, &[15, 14, 13, 12, 11, 10]))
            .unwrap();
        let transitions = change.transitions.as_slice();
        assert_eq!(transitions.len(), 20);
        for (index, transition) in transitions.iter().enumerate() {
            let expected = if index < 6 {
                (4 + index as u16, false)
            } else if index < 12 {
                (10 + (index - 6) as u16, true)
            } else {
                (0xe0 + (index - 12) as u16, true)
            };
            assert_eq!((transition.usage, transition.pressed), expected);
        }
    }

    #[test]
    fn every_modifier_bit_produces_press_and_release_without_text() {
        let mut reports = Reports::new();
        reports.observe(&report(0, &[])).unwrap();
        for bit in 0..8 {
            let down = reports.observe(&report(1 << bit, &[])).unwrap();
            assert_eq!(
                down.transitions.as_slice(),
                &[KeyTransition {
                    usage: 0xe0 + bit,
                    pressed: true
                }]
            );
            assert!(down.text.bytes().is_empty());
            let up = reports.observe(&report(0, &[])).unwrap();
            assert_eq!(
                up.transitions.as_slice(),
                &[KeyTransition {
                    usage: 0xe0 + bit,
                    pressed: false
                }]
            );
        }
    }

    #[test]
    fn validates_entire_report_and_never_infers_releases_across_invalid_samples() {
        let mut reports = Reports::new();
        reports.observe(&report(2, &[4, 0x39])).unwrap();
        for usage in 1..=255 {
            if (4..=0xa4).contains(&usage) {
                continue;
            }
            // Caps and changed modifiers in the rejected sample cannot alter state.
            assert_eq!(
                reports.observe(&report(0xff, &[0x39, usage])),
                Err(if usage <= 3 {
                    Error::ReportError
                } else {
                    Error::ReportUsage(usage)
                })
            );
            let resumed = reports.observe(&report(2, &[4, 0x39])).unwrap();
            assert_eq!(resumed.before, None);
            assert!(resumed.transitions.as_slice().is_empty());
            assert!(resumed.text.bytes().is_empty());
        }
        for reserved in 1..=255 {
            let mut bad = report(0, &[5]);
            bad[1] = reserved;
            assert_eq!(reports.observe(&bad), Err(Error::ReportReserved));
        }
        for length in 0..=9 {
            if length != 8 {
                assert_eq!(reports.observe(&[0; 9][..length]), Err(Error::ReportLength));
            }
        }
        let valid = reports.observe(&report(0, &[5])).unwrap();
        assert_eq!(valid.before, None);
        assert_eq!(valid.text.bytes(), b"B"); // Caps survives rejected samples.
        assert!(valid.transitions.as_slice().is_empty());
    }

    #[test]
    fn terminal_keys_change_encoding_at_the_renderer_mode_cut() {
        let mut keys = Reports::new();
        assert_eq!(
            keys.translate(&report(0, &[0x52])).unwrap().bytes(),
            b"\x1b[A"
        );
        keys.translate(&report(0, &[])).unwrap();
        keys.set_terminal_modes(true, true);
        assert_eq!(
            keys.translate(&report(0, &[0x52, 0x3a, 0x45, 0x4a, 0x4e, 0x59]))
                .unwrap()
                .bytes(),
            b"\x1bOA\x1bOP\x1b[24~\x1bOH\x1b[6~\x1bOq"
        );
    }

    #[test]
    fn accepted_boot_usage_range_includes_arrows_and_unmapped_keys() {
        let mut reports = Reports::new();
        for usage in 4..=0xa4 {
            reports.observe(&report(0, &[])).unwrap();
            let down = reports.observe(&report(0, &[usage])).unwrap();
            assert_eq!(down.after.keys[0], usage);
            assert_eq!(
                down.transitions.as_slice(),
                &[KeyTransition {
                    usage: u16::from(usage),
                    pressed: true
                }]
            );
        }
        assert_eq!(reports.invalid, 0);
    }

    #[test]
    fn held_caps_updates_even_when_caller_suppresses_text_and_baseline() {
        let mut reports = Reports::new();
        reports.observe(&report(0, &[0x39])).unwrap(); // Caller suppresses all text.
        reports.invalidate_baseline();
        let held = reports.observe(&report(0, &[0x39, 4])).unwrap();
        assert_eq!(held.before, None);
        assert_eq!(held.text.bytes(), b"A");
        reports.observe(&report(0, &[])).unwrap();
        assert_eq!(
            reports.observe(&report(0, &[5])).unwrap().text.bytes(),
            b"B"
        );
        reports.fence();
        let fresh = reports.observe(&report(0, &[4])).unwrap();
        assert_eq!(fresh.before, None);
        assert_eq!(fresh.text.bytes(), b"a");
    }
}

#[cfg(test)]
mod mouse_tests {
    use super::*;

    fn event(code: u8, residual: u32, slot: u8, endpoint: u8) -> Event {
        Event::Transfer {
            trb: 0x1010,
            code,
            residual,
            slot,
            endpoint,
            event_data: false,
        }
    }

    #[test]
    fn mouse_short_packet_must_name_the_owning_slot_endpoint_and_td() {
        let short = event(COMPLETION_SHORT_PACKET, 1, 2, 3);
        assert_eq!(mouse_completion(short, 0x1010, 2, 3, 4, false), Ok(Some(3)));
        assert_eq!(
            mouse_completion(short, 0x1020, 2, 3, 4, false),
            Err(Error::CompletionIdentity)
        );
        assert_eq!(
            mouse_completion(short, 0x1010, 1, 3, 4, false),
            Err(Error::CompletionIdentity)
        );
        assert_eq!(
            mouse_completion(short, 0x1010, 2, 5, 4, false),
            Err(Error::CompletionIdentity)
        );
        assert_eq!(
            mouse_completion(
                event(COMPLETION_SHORT_PACKET, 2, 2, 3),
                0x1010,
                2,
                3,
                4,
                false
            ),
            Ok(None)
        );
    }

    #[test]
    fn retiring_mouse_consumes_matching_terminal_td_without_delivering() {
        let success = event(COMPLETION_SUCCESS, 0, 2, 3);
        assert_eq!(
            mouse_completion(success, 0x1010, 2, 3, 4, false),
            Ok(Some(4))
        );
        assert_eq!(mouse_completion(success, 0x1010, 2, 3, 4, true), Ok(None));
        assert_eq!(
            mouse_completion(event(26, 0, 2, 3), 0x1010, 2, 3, 4, true),
            Ok(None)
        );
        assert_eq!(
            mouse_completion(event(26, 0, 2, 3), 0x1010, 2, 3, 4, false),
            Err(Error::CompletionCode(26))
        );
    }

    #[test]
    fn only_a_halting_device_error_on_the_outstanding_td_is_slot_local() {
        let td = Some(0x1010);
        for retiring in [false, true] {
            for code in [3, 4, 6] {
                assert_eq!(
                    mouse_outcome(event(code, 0, 2, 3), td, 2, 3, 4, retiring),
                    MouseOutcome::Halted(code)
                );
            }
        }
        assert_eq!(
            mouse_outcome(event(COMPLETION_SHORT_PACKET, 1, 2, 3), td, 2, 3, 4, false),
            MouseOutcome::Completed(Some(3))
        );
        assert_eq!(
            mouse_outcome(event(26, 0, 2, 3), td, 2, 3, 4, true),
            MouseOutcome::Completed(None)
        );
    }

    #[test]
    fn malformed_duplicate_or_unmatched_mouse_events_stay_controller_wide() {
        let td = Some(0x1010);
        let stall = event(6, 0, 2, 3);
        for retiring in [false, true] {
            // A duplicate or late event: no TD is outstanding.
            assert_eq!(
                mouse_outcome(stall, None, 2, 3, 4, retiring),
                MouseOutcome::Controller(Error::CompletionIdentity)
            );
            // A halting code that names another TD.
            assert_eq!(
                mouse_outcome(stall, Some(0x1020), 2, 3, 4, retiring),
                MouseOutcome::Controller(Error::CompletionIdentity)
            );
            let Event::Transfer {
                trb,
                code,
                residual,
                slot,
                endpoint,
                ..
            } = stall
            else {
                unreachable!()
            };
            let data = Event::Transfer {
                trb,
                code,
                residual,
                slot,
                endpoint,
                event_data: true,
            };
            assert_eq!(
                mouse_outcome(data, td, 2, 3, 4, retiring),
                MouseOutcome::Controller(Error::CompletionIdentity)
            );
            assert_eq!(
                mouse_outcome(event(COMPLETION_SUCCESS, 9, 2, 3), td, 2, 3, 4, retiring),
                MouseOutcome::Controller(Error::CompletionResidual(9))
            );
            // Host-side or undiagnosed codes: TRB Error, Data Buffer Error.
            for code in [2, 5] {
                assert_eq!(
                    mouse_outcome(event(code, 0, 2, 3), td, 2, 3, 4, retiring),
                    MouseOutcome::Controller(Error::CompletionCode(code))
                );
            }
        }
        // Stopped without our Stop Endpoint.
        assert_eq!(
            mouse_outcome(event(26, 0, 2, 3), td, 2, 3, 4, false),
            MouseOutcome::Controller(Error::CompletionCode(26))
        );
    }
}

/// Accept only a complete unnumbered keyboard application with exactly the
/// eight input bytes understood by Reports. LED output fields may be mixed
/// in, but a second application, ID, long item, push/pop or extra input
/// refuses this interface instead of guessing offsets for console commands.
pub fn standard_keyboard_report(mut bytes: &[u8]) -> bool {
    let (mut page, mut size, mut count, mut min, mut max) = (0, 0, 0, 0, 0);
    let (mut usage, mut lo, mut hi) = (None, None, None);
    let mut phase = 0;
    while let Some((&header, rest)) = bytes.split_first() {
        let n = match header & 3 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => return false,
        };
        if rest.len() < n {
            return false;
        }
        let v = match n {
            0 => 0,
            1 => u16::from(rest[0]),
            _ => u16::from_le_bytes([rest[0], rest[1]]),
        };
        bytes = &rest[n..];
        match header & 0xfc {
            0x04 if n != 0 => page = v,
            0x14 if n != 0 => min = v,
            0x24 if n != 0 => max = v,
            0x74 if n != 0 => size = v,
            0x94 if n != 0 => count = v,
            0x08 if n != 0 && usage.is_none() => usage = Some((page, v)),
            0x18 if n != 0 && lo.is_none() => lo = Some((page, v)),
            0x28 if n != 0 && hi.is_none() => hi = Some((page, v)),
            0xa0 if n == 1
                && phase == 0
                && usage == Some((1, 6))
                && v == 1
                && lo.is_none()
                && hi.is_none() =>
            {
                phase = 1
            }
            0x80 if n != 0 && usage.is_none() => match (phase, v, size, count, min, max, lo, hi) {
                (1, 2, 1, 8, 0, 1, Some((7, 224)), Some((7, 231))) => phase = 2,
                (2, 1 | 3, 8, 1, _, _, None, None) => phase = 3,
                (3, 0, 8, 6, 0, 4..=255, Some((7, 0)), Some((7, end))) if end == max => phase = 4,
                _ => return false,
            },
            0x90 if n != 0 && phase != 0 => {}
            0xc0 => {
                return n == 0
                    && phase == 4
                    && bytes.is_empty()
                    && usage.is_none()
                    && lo.is_none()
                    && hi.is_none();
            }
            _ => return false,
        }
        if header & 0x0c == 0 {
            (usage, lo, hi) = (None, None, None);
        }
    }
    false
}

#[cfg(test)]
mod report_tests {
    use super::*;
    #[test]
    fn report_protocol_requires_the_exact_keyboard_input_layout() {
        let mut bytes = [
            5, 1, 9, 6, 0xa1, 1, 5, 7, 0x19, 224, 0x29, 231, 0x15, 0, 0x25, 1, 0x75, 1, 0x95, 8,
            0x81, 2, 0x95, 1, 0x75, 8, 0x81, 1, 0x95, 5, 0x75, 1, 5, 8, 0x19, 1, 0x29, 5, 0x91, 2,
            0x95, 1, 0x75, 3, 0x91, 1, 0x95, 6, 0x75, 8, 0x15, 0, 0x25, 101, 5, 7, 0x19, 0, 0x29,
            101, 0x81, 0, 0xc0,
        ];
        assert!(standard_keyboard_report(&bytes));
        for end in 0..bytes.len() {
            assert!(!standard_keyboard_report(&bytes[..end]));
        }
        for i in [3, 7, 9, 11, 19, 21, 23, 25, 27, 47, 49, 55, 57, 59, 61] {
            bytes[i] ^= 1;
            assert!(!standard_keyboard_report(&bytes));
            bytes[i] ^= 1;
        }
        bytes[28] = 0x85;
        assert!(!standard_keyboard_report(&bytes));
    }
}

#[path = "usb_hid.rs"]
mod report;
pub use report::{Layout, input_length};

#[cfg(test)]
mod installer_tests {
    use super::*;

    const BOOTKB: [u8; 63] = [
        5, 1, 9, 6, 0xa1, 1, 5, 7, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0, 0x25, 1, 0x75, 1, 0x95, 8,
        0x81, 2, 0x95, 1, 0x75, 8, 0x81, 1, 0x95, 5, 0x75, 1, 5, 8, 0x19, 1, 0x29, 5, 0x91, 2,
        0x95, 1, 0x75, 3, 0x91, 1, 0x95, 6, 0x75, 8, 0x15, 0, 0x25, 0x65, 5, 7, 0x19, 0, 0x29,
        0x65, 0x81, 0, 0xc0,
    ];

    #[test]
    fn installer_numbered_bitmap_preserves_more_than_six_keys() {
        let mut descriptor = [
            5, 1, 9, 6, 0xa1, 1, 0x85, 7, 5, 7, 0x19, 4, 0x29, 123, 0x15, 0, 0x25, 1, 0x75, 1,
            0x95, 120, 0x81, 2, 0xc0,
        ];
        let mut layout = Layout::parse(&descriptor).unwrap();
        let mut packet = [0; 16];
        packet[0] = 7;
        packet[1] = 255;
        assert_eq!(layout.decode(&packet).unwrap().text(), b"abcdefgh");
        packet[0] = 2;
        assert!(layout.decode(&packet).is_none());
        packet[0] = 7;
        assert!(layout.decode(&packet[..15]).is_none());
        assert!(layout.decode(&packet).unwrap().text().is_empty());
        for n in 0..descriptor.len() {
            assert!(Layout::parse(&descriptor[..n]).is_none());
        }
        for i in [3, 9, 19, 23] {
            descriptor[i] ^= 1;
            assert!(Layout::parse(&descriptor).is_none());
            descriptor[i] ^= 1;
        }
    }

    #[test]
    fn installer_walks_two_keyboards_and_a_mouse() {
        let mut config = std::vec![9, 2, 84, 0, 3, 1, 0, 128, 50];
        for i in 0..3 {
            config.extend([
                9,
                4,
                i,
                0,
                1,
                3,
                1,
                if i == 0 { 2 } else { 1 },
                0,
                9,
                33,
                17,
                1,
                0,
                1,
                34,
                63,
                0,
                7,
                5,
                129 + i,
                3,
                8,
                0,
                10,
            ]);
        }
        for i in 0..3 {
            let (kb, len, boot) = candidate(&config, SPEED_FULL, i).unwrap();
            assert_eq!((kb.endpoint.dci(), len, boot), (3 + 2 * i, 63, i != 0));
        }
        config[54] = 129;
        assert!(candidate(&config, SPEED_FULL, 1).is_none());
    }

    #[test]
    fn installer_short_in_requires_a_matching_td_and_valid_residue() {
        let event = |residual| Event::Transfer {
            trb: 0x1000,
            slot: 2,
            endpoint: 5,
            code: 13,
            residual,
            event_data: false,
        };
        assert_eq!(input_length(event(47), 0x1000, 2, 5, 64), Ok(17));
        for args in [
            (0x1010, 2, 5, 47),
            (0x1000, 1, 5, 47),
            (0x1000, 2, 3, 47),
            (0x1000, 2, 5, 65),
        ] {
            assert!(input_length(event(args.3), args.0, args.1, args.2, 64).is_err());
        }
    }
    #[test]
    fn console_ignores_pointer_vendor_and_junk_and_delivers_del_and_leds() {
        let mut descriptor = [
            5, 1, 9, 6, 0xa1, 1, 5, 7, 0x19, 0, 0x29, 101, 0x15, 0, 0x25, 101, 0x75, 8, 0x95, 6,
            0x81, 0, 5, 8, 0x19, 1, 0x29, 5, 0x75, 1, 0x95, 5, 0x91, 2, 0xc0,
        ];
        for usage in [2, 4, 5, 0xff] {
            descriptor[3] = usage;
            assert!(Layout::parse(&descriptor).is_none());
        }
        descriptor[3] = 6;
        let mut layout = Layout::parse(&descriptor).unwrap();
        let report = layout.decode(&[57, 4, 42, 0, 0, 0]).unwrap();
        assert_eq!(report.text(), b"A\x7f");
        assert_eq!(report.leds.unwrap().1[0], 2);
        assert!(
            layout
                .decode(&[57, 4, 42, 0, 0, 0])
                .unwrap()
                .text()
                .is_empty()
        );
        layout.use_boot();
        assert_eq!(
            layout.decode(&[0, 0, 42, 0, 0, 0, 0, 0]).unwrap().text(),
            &[127]
        );
    }

    #[test]
    fn resolve_short_usages_at_the_main_item() {
        let mut kb = BOOTKB;
        kb[..4].rotate_left(2);
        kb[6..12].rotate_left(2);
        kb[54..60].rotate_left(2);
        let mut layout = Layout::parse(&kb).unwrap();
        assert_eq!(
            layout.decode(&[0, 0, 4, 0, 0, 0, 0, 0]).unwrap().text(),
            b"a"
        );
        // The final page also overrides an earlier, unrelated page.
        let mut changed = std::vec![5, 9];
        changed.extend_from_slice(&kb);
        assert!(Layout::parse(&changed).is_some());
        changed[4..6].copy_from_slice(&[5, 9]);
        assert!(Layout::parse(&changed).is_none());
        // Extended usages supply their own page.
        let mut extended = std::vec![0x0b, 6, 0, 1, 0, 5, 9];
        extended.extend_from_slice(&kb[4..]);
        assert!(Layout::parse(&extended).is_some());
        extended[3] = 9;
        extended[6] = 1;
        assert!(Layout::parse(&extended).is_none());
    }
}
