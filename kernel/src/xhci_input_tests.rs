//! Exercise the actual polled input driver with RAM pages and scripted controller
//! events. Only one fixture at a time may own its BSP-only static input table.
#![allow(dead_code)]
use crate as absd_kernel;
use crate::console_input::{Input, LineSources, Source};
use crate::usb_hub::Route;
use crate::usb_keyboard::{self as hid, Keyboard};
use crate::xhci_ring::{
    self as rules, EVENT_RING_TRBS, Event, INSTALLER_CONTROLLERS, Producer, TRANSFER_RING_TRBS,
    Wait,
};
use crate::{xhci_irq, xhci_scratch as scratch};
use core::fmt::Write;
use core::sync::atomic::{Ordering, fence};
use std::{collections::VecDeque, sync::Mutex, vec::Vec};
#[path = "xhci_events.rs"]
mod events;
#[path = "xhci_inputs.rs"]
mod inputs;

static OWNER: Mutex<()> = Mutex::new(());
const PUMP_EVENTS: usize = 8;
const EP0: u8 = 1;
const TRANSFER_TICKS: u64 = 100;
const USBSTS_HOST_CONTROLLER_ERROR: u32 = 16;
const USBSTS_HOST_SYSTEM_ERROR: u32 = 4;
const USBSTS_HALTED: u32 = 1;
#[repr(align(4096))]
struct Page([u32; 1024]);
type Bank = [Page; INSTALLER_CONTROLLERS];
static mut KEYBOARD_RING: Bank = [const { Page([0; 1024]) }; INSTALLER_CONTROLLERS];
static mut KEYBOARD_REPORT: Bank = [const { Page([0; 1024]) }; INSTALLER_CONTROLLERS];
static mut OUTPUT: Bank = [const { Page([0; 1024]) }; INSTALLER_CONTROLLERS];
static mut INPUT_CONTEXT: Bank = [const { Page([0; 1024]) }; INSTALLER_CONTROLLERS];
fn controller_page(bank: *mut Bank, set: usize) -> *mut Page {
    assert!(set < INSTALLER_CONTROLLERS);
    bank.cast::<Page>().wrapping_add(set)
}
fn page(p: *mut Page) -> u64 {
    p as u64
}
fn word(p: *mut Page, offset: u64) -> *mut u32 {
    assert!(offset < 4096);
    p.cast::<u32>().wrapping_add(offset as usize / 4)
}
fn zero(p: *mut Page) {
    unsafe { p.write(Page([0; 1024])) }
}
fn link_trb(p: *mut Page, _: bool) -> [u32; 4] {
    [page(p) as u32, 0, 0, 0]
}
fn write_trb(p: *mut Page, i: usize, trb: [u32; 4]) {
    assert!(i < 256);
    unsafe { p.cast::<[u32; 4]>().add(i).write(trb) }
}
fn with_cycle(c: u32, _: bool) -> u32 {
    c
}

#[derive(Debug)]
enum XhciError {
    Unexpected(Event),
    TransferRoute(Event),
    Malformed(rules::Malformed),
    Interrupt(xhci_irq::Error),
    ControllerError(u32),
    Keyboard(hid::Error),
    PortNotEnabled(u32),
    Transfer { code: u8 },
    Command { kind: u32, code: u8 },
    Short {},
    Failed,
    SlotId(u8),
}
#[derive(Debug)]
enum Next {
    Uncredited,
    Event(Event),
    Empty,
}
struct Controller {
    slots: crate::xhci_slots::Table,
    polled_console: bool,
    occupied: u16,
    bank: usize,
    function: usize,
    layout: rules::Layout,
    interrupt: Option<Interrupt>,
    registers: u64,
    command: Producer,
    #[cfg(feature = "test-init")]
    substitute: Option<[u32; 4]>,
    events: events::EventRing,
    event_base: u64,
    portable_ep0: Producer,
    route: Route,
    active_slot: u8,
    failed: bool,
    unplugged: u8,
    scripted: VecDeque<Event>,
    data: Page,
    commands: Vec<[u32; 4]>,
    stop_race: Option<u32>,
    late: Option<Event>,
    led_code: u8,
    led_requests: usize,
    bad_command: Option<u32>,
    addressed: rules::AddressedPorts,
}
struct Runtime {
    controller: Controller,
}
mod display {
    use super::*;
    pub fn reset_devices(_: usize) {}
    pub fn interface(_: usize, _: u8, _: u8, _: [u8; 3]) {}
    pub fn posted(_: usize, _: u8, _: u8, _: u8, _: Keyboard, _: u16) {}
    pub fn led(_: usize, _: u8, _: Keyboard) {}
    pub fn event(_: usize, _: u8, _: Keyboard, _: Option<bool>, _: usize) {}
    pub fn forget(_: usize, _: u8, _: Option<u8>) {}
}
mod serial {
    pub struct Serial;
    impl core::fmt::Write for Serial {
        fn write_str(&mut self, _: &str) -> core::fmt::Result {
            unreachable!()
        }
    }
    pub fn decimal(_: u64) {
        unreachable!()
    }
    use super::*;
    std::thread_local! {
        pub static FIFO: std::cell::RefCell<Input> = const { std::cell::RefCell::new(Input::new()) };
    }
    pub fn keyboard_input_from(s: Source, bytes: &[u8]) -> usize {
        FIFO.with_borrow_mut(|q| bytes.iter().filter(|&&b| q.push(s, b)).count())
    }
    std::thread_local! {
        pub static NOTICES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    pub fn write(line: &str) {
        if line == "USB keyboard LEDs unavailable. Input remains enabled.\n" {
            NOTICES.set(NOTICES.get() + 1);
        }
    }
}
const REPORT: &[u8] = &[
    5, 1, 9, 6, 161, 1, 5, 7, 25, 0, 41, 101, 21, 0, 37, 101, 117, 8, 149, 6, 129, 0, 192,
];
const REPORT_LEN: u8 = REPORT.len() as u8;
const CONFIG: &[u8] = &[
    9, 2, 34, 0, 1, 1, 0, 128, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0, 9, 33, 17, 1, 0, 1, 34, REPORT_LEN,
    0, 7, 5, 129, 3, 8, 0, 10,
];

impl Controller {
    fn input_context(&self) -> *mut Page {
        controller_page(&raw mut INPUT_CONTEXT, self.bank)
    }
    fn input_ring(&self) -> *mut Page {
        controller_page(&raw mut KEYBOARD_RING, self.bank)
    }
    fn input_report(&self) -> *mut Page {
        controller_page(&raw mut KEYBOARD_REPORT, self.bank)
    }
    fn report_input(&self, _: u8, _: u8, _: Keyboard, _: usize, _: usize) {}
    fn status(&self) -> u32 {
        0
    }
    fn stage(&self, _: &str) {}
    fn portsc(&self, port: u8) -> u64 {
        port.into()
    }
    fn read32(&self, p: u64) -> u32 {
        if p == self.unplugged as u64 {
            rules::PORTSC_CSC
        } else {
            3
        }
    }
    fn write32(&self, _: u64, _: u32) {}
    fn ownership_holds(&self) -> Result<(), XhciError> {
        Ok(())
    }
    fn doorbell(&self, _: u8, _: u32) {}
    fn hub_read<const N: usize>(&self, _: u8, _: u64) -> Result<[u8; N], XhciError> {
        Ok(CONFIG[..N].try_into().unwrap())
    }
    fn portable_control_in(&mut self, _: u8, _: u64, n: u16) -> Result<(), XhciError> {
        let bytes = if n as usize == CONFIG.len() {
            CONFIG
        } else {
            REPORT
        };
        assert_eq!(bytes.len(), n as usize);
        unsafe {
            self.control_data()
                .cast::<u8>()
                .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
        }
        Ok(())
    }
    fn control_data(&mut self) -> *mut Page {
        &mut self.data
    }
    fn context(&self, p: *mut Page, i: u64, j: u64) -> *mut u32 {
        word(p, i * 32 + j * 4)
    }
    fn keyboard_control_none(&self, _: u8, _: u64) -> Result<(), XhciError> {
        Ok(())
    }
    fn output_context(&self, slot: u8) -> (*mut Page, u64, u64) {
        assert!((1..=2).contains(&slot));
        (
            controller_page(&raw mut OUTPUT, self.bank),
            u64::from(slot - 1) * 1024,
            1024,
        )
    }
    fn set_state(&self, slot: u8, state: u32) {
        let (out, offset, _) = self.output_context(slot);
        unsafe { word(out, offset + 3 * self.layout.context_bytes).write(state) }
    }
    fn portable_push_ep0(&mut self, _: [u32; 4], _: bool) -> (u64, u32) {
        let pos = self.portable_ep0.claim().index;
        (page(&raw mut self.data) + 128 + pos as u64 * 16, 0)
    }
    fn wait_event(&mut self, wait: Wait, _: u64, what: &str) -> Result<(u8, u8), XhciError> {
        assert_eq!(what, "keyboard LEDs");
        let Wait::Transfer {
            slot,
            endpoint: EP0,
            ..
        } = wait
        else {
            panic!()
        };
        assert_eq!(slot, self.active_slot);
        self.led_requests += 1;
        Ok((self.led_code, slot))
    }
    fn fail<T>(&mut self, e: XhciError) -> Result<T, XhciError> {
        self.failed = true;
        Err(e)
    }
    fn command(&mut self, trb: [u32; 4], _: bool) -> Result<u8, XhciError> {
        self.commands.push(trb);
        let kind = rules::trb_type(trb[3]);
        if kind == rules::TRB_STOP_ENDPOINT
            && let Some(state) = self.stop_race.take()
        {
            self.set_state((trb[3] >> 24) as u8, state);
            return Err(XhciError::Command { kind, code: 19 });
        }
        // A late transfer can be consumed by the Disable Slot wait,
        // after Set TR Dequeue completed and posted moved to retired_td.
        if kind == 10
            && let Some(event) = self.late.take()
        {
            assert!(self.accept_input(event)?);
        }
        if self.bad_command == Some(rules::trb_type(trb[3])) {
            return Err(XhciError::Failed);
        }
        Ok((trb[3] >> 24) as u8)
    }
    fn portable_disable_slot(&mut self, slot: u8) -> Result<(), XhciError> {
        self.command(
            [0, 0, 0, rules::control(10) | (u32::from(slot) << 24)],
            true,
        )?;
        self.occupied &= !(1 << slot);
        Ok(())
    }
    fn next_event(&mut self) -> Result<Next, XhciError> {
        Ok(self.scripted.pop_front().map_or(Next::Empty, Next::Event))
    }
    fn bind(&mut self, slot: u8, port: u8) {
        self.active_slot = slot;
        self.occupied |= 1 << slot;
        self.set_state(slot, 1);
        assert!(
            self.configure_inputs(slot, port, rules::SPEED_HIGH)
                .unwrap()
        );
        self.post_inputs().unwrap();
    }
    fn key(&mut self, index: usize, slot: u8, key: u8) -> Event {
        let ring = controller_page(&raw mut KEYBOARD_RING, self.bank);
        let data = controller_page(&raw mut KEYBOARD_REPORT, self.bank);
        let trb = page(ring) + (index * 128) as u64;
        unsafe { data.cast::<u8>().add(index * 128 + 2).write(key) }
        Event::Transfer {
            slot,
            endpoint: 3,
            trb,
            code: 1,
            residual: 0,
            event_data: false,
        }
    }
}
impl Runtime {
    fn new(set: usize) -> Self {
        let mut controller = Controller {
            slots: crate::xhci_slots::Table::new(8),
            polled_console: true,
            occupied: 0,
            bank: set,
            function: set,
            layout: rules::layout(0x20, 12 << 24 | 8, 0, 0x800, 0x1000, 0x2000).unwrap(),
            interrupt: None,
            registers: 0,
            command: Producer::new(rules::COMMAND_RING_TRBS),
            #[cfg(feature = "test-init")]
            substitute: None,
            events: events::EventRing::new(),
            event_base: 0,
            portable_ep0: Producer::new(8),
            route: Route::default(),
            active_slot: 0,
            failed: false,
            unplugged: 0,
            scripted: VecDeque::new(),
            data: Page([0; 1024]),
            commands: Vec::new(),
            stop_race: None,
            late: None,
            led_code: 1,
            led_requests: 0,
            bad_command: None,
            addressed: rules::AddressedPorts::default(),
        };
        controller.reset_inputs();
        controller.bind(1, 7);
        Self { controller }
    }
}
fn text() -> Vec<u8> {
    serial::FIFO.with_borrow_mut(|q| {
        let mut bytes = vec![0; q.available()];
        q.take(&mut bytes);
        bytes
    })
}

#[test]
fn one_controller_delivers_in_event_order() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Runtime::new(2);
    let c = &mut r.controller;
    c.bind(2, 3);
    let first = c.key(1, 2, 11);
    let second = c.key(0, 1, 8);
    c.scripted.extend([first, second]);
    r.pump_inputs().unwrap();
    let mut line = LineSources::default();
    let a = Source::usb(2, 0);
    let b = Source::usb(2, 1);
    serial::FIFO.with_borrow_mut(|q| {
        assert_eq!(q.take_one(), Some((b, b'h')));
        assert_eq!(q.take_one(), Some((a, b'e')));
        assert!(line.include(b) && line.include(a));
        assert!(line.affected(a.usb_bit()) && line.affected(b.usb_bit()));
        assert!(!line.include(Source::Serial));
        assert!(!line.include(Source::Keyboard));
        q.push(a, b'x');
        q.push(b, b'l');
        q.push(a, b'z');
        q.push(b, b'p');
        assert_eq!(q.purge_usb(a.usb_bit()), 2);
    });
    assert_eq!(text(), b"lp");
}

#[test]
fn command_waits_preserve_interleaved_controller_order() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut a = Runtime::new(3);
    let mut b = Runtime::new(0);
    // A then B during EP0 waits. Dispatch each pass in the opposite
    // order. Both have slot 1 and DCI 3 and independent held-key state.
    let mut line = LineSources::default();
    for (round, pair) in [[11, 8], [15, 19], [4, 4]].into_iter().enumerate() {
        for (r, usage) in [(&mut a, pair[0]), (&mut b, pair[1])] {
            let mut e = r.controller.key(0, 1, usage);
            if let Event::Transfer { trb, .. } = &mut e {
                *trb += round as u64 * 16;
            }
            assert!(r.controller.accept_input(e).unwrap());
        }
        b.pump_inputs().unwrap();
        a.pump_inputs().unwrap();
    }
    serial::FIFO.with_borrow_mut(|q| {
        for (&byte, set) in b"helpaa".iter().zip([3, 0, 3, 0, 3, 0]) {
            let (source, observed) = q.take_one().unwrap();
            assert_eq!((source, observed), (Source::usb(set, 0), byte));
            assert!(line.include(source));
        }
    });
    assert!(line.affected(Source::usb(0, 0).usb_bit()));
    assert!(!line.affected(Source::controller_bits(2)));
    assert!(text().is_empty());
}

#[test]
fn packed_transfers_follow_the_polled_controller_owners() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Runtime::new(1);
    let c = &mut r.controller;
    assert!(c.transfer_routed(1, EP0, false));
    assert!(c.transfer_routed(1, 3, false));
    assert!(!c.transfer_routed(1, 5, false));
    assert!(!c.transfer_routed(1, EP0, true));
    c.polled_console = false;
    assert!(!c.transfer_routed(1, EP0, false));
    c.polled_console = true;

    // During the first descriptor read there is no input channel yet.
    // The packed layout can address slots beyond the IRQ table.
    c.active_slot = 8;
    c.occupied |= 1 << 8;
    assert!(c.transfer_routed(8, EP0, false));
    assert!(!c.transfer_routed(8, 3, false));
    assert!(!c.transfer_routed(1, EP0, false));
    assert!(c.transfer_routed(1, 3, false));
    c.layout.max_slots = 7;
    assert!(!c.transfer_routed(8, EP0, false));
    c.layout.max_slots = 8;
    c.layout.context_bytes = 64;
    assert!(!c.transfer_routed(8, EP0, false));
    c.layout.context_bytes = 32;
    c.portable_disable_slot(8).unwrap();
    for slot in [0, 2, 8, u8::MAX] {
        c.active_slot = slot;
        assert!(!c.transfer_routed(slot, EP0, false));
    }
}

#[test]
fn rebind_before_fifo_purge_skips_the_retired_tag() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Runtime::new(1);
    let old = Source::usb(1, 0);
    let new = Source::usb(1, 1);
    let c = &mut r.controller;
    let key = c.key(0, 1, 4);
    assert!(c.accept_input(key).unwrap());
    c.unplugged = 7;
    r.pump_inputs().unwrap();

    // The scanner can bind another device before ready_mask observes loss.
    let c = &mut r.controller;
    c.bind(2, 3);
    assert_eq!(c.armed_mask(), new.usb_bit());
    let key = c.key(1, 2, 5);
    assert!(c.accept_input(key).unwrap());
    serial::FIFO.with_borrow_mut(|q| {
        assert_eq!(q.purge_usb(old.usb_bit()), 1);
        assert_eq!(q.take_one(), Some((new, b'b')));
        assert_eq!(q.take_one(), None);
    });
    c.unplugged = 0;
    c.bind(1, 7);
    assert_eq!(c.armed_mask(), old.usb_bit() | new.usb_bit());
}

#[test]
fn unplug_retires_only_the_lost_slot() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Runtime::new(1);
    let c = &mut r.controller;
    c.bind(2, 3);
    c.unplugged = 7;
    let event = c.key(1, 2, 4);
    c.scripted.push_back(event);
    r.pump_inputs().unwrap();
    assert_eq!(text(), b"a");
    let c = &mut r.controller;
    assert!(!c.failed);
    assert_eq!(c.input_count(), 1);
    assert_eq!(
        c.commands
            .iter()
            .map(|t| rules::trb_type(t[3]))
            .collect::<Vec<_>>(),
        [12, 12, 15, 16, 10]
    );
    assert!(c.commands[2..].iter().all(|t| t[3] >> 24 == 1));
    assert_eq!(c.armed_mask(), Source::usb(1, 1).usb_bit());
    let dequeue = u64::from(c.commands[3][0]) | (u64::from(c.commands[3][1]) << 32);
    assert_eq!(
        dequeue,
        page(controller_page(&raw mut KEYBOARD_RING, 1)) + 16 + 1
    );
    c.unplugged = 0;
    c.bind(1, 7);
    // Rebind publishes a new dequeue pointer into the endpoint context.
    let context = c.input_context();
    let dequeue = unsafe {
        u64::from(c.context(context, 4, 2).read())
            | (u64::from(c.context(context, 4, 3).read()) << 32)
    };
    let mut event = c.key(0, 1, 4);
    if let Event::Transfer { trb, .. } = &mut event {
        assert_ne!(*trb, dequeue & !15);
        *trb = dequeue & !15;
    }
    c.scripted.push_back(event);
    r.pump_inputs().unwrap();
    assert_eq!(text(), b"a");
}

#[test]
fn uncertain_stop_never_releases_the_slot() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    for kind in [15, 16, 10] {
        let mut r = Runtime::new(1);
        let c = &mut r.controller;
        c.bind(2, 3);
        c.unplugged = 7;
        c.bad_command = Some(kind);
        assert!(r.pump_inputs().is_err());
        assert_eq!(r.controller.input_count(), 2);
        assert_eq!(
            rules::trb_type(r.controller.commands.last().unwrap()[3]),
            kind
        );
    }
}

impl Runtime {
    fn pair() -> Self {
        let mut r = Self::new(1);
        r.controller.bind(2, 3);
        r.controller.commands.clear();
        r
    }
    fn peer_survives(&mut self, commands: &[u32]) {
        let c = &mut self.controller;
        assert!(!c.failed && c.late.is_none());
        assert_eq!(c.input_count(), 1);
        assert_eq!(c.armed_mask(), Source::usb(1, 0).usb_bit());
        assert!(c.commands.iter().all(|t| t[3] >> 24 == 2));
        assert_eq!(
            c.commands
                .iter()
                .map(|t| rules::trb_type(t[3]))
                .collect::<Vec<_>>(),
            commands
        );
        let key = c.key(0, 1, 4);
        c.scripted.push_back(key);
        self.pump_inputs().unwrap();
        assert_eq!(text(), b"a");
    }
}

fn fault(c: &mut Controller, code: u8) -> Event {
    let mut e = c.key(1, 2, 5);
    if let Event::Transfer { code: value, .. } = &mut e {
        *value = code;
    }
    e
}

#[test]
fn babble_and_other_report_halts_retire_only_the_faulting_slot() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    for code in [3, 4, 6] {
        let mut r = Runtime::pair();
        let c = &mut r.controller;
        c.set_state(2, 2);
        let e = fault(c, code);
        c.scripted.push_back(e);
        CANCELS.store(0, core::sync::atomic::Ordering::Relaxed);
        r.pump_inputs().unwrap();
        assert_eq!(
            CANCELS.load(core::sync::atomic::Ordering::Relaxed),
            Source::usb(1, 1).usb_bit()
        );
        r.peer_survives(&[14, 16, 10]);
    }
    let mut r = Runtime::pair();
    let c = &mut r.controller;
    let mut e = fault(c, 3);
    if let Event::Transfer { residual, .. } = &mut e {
        *residual = 9;
    }
    assert!(c.accept_input(e).is_err());
    assert!(c.failed && c.commands.is_empty());
}

#[test]
fn disconnect_reads_halted_context_before_stop() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Runtime::pair();
    r.controller.unplugged = 3;
    r.controller.set_state(2, 2);
    r.pump_inputs().unwrap();
    r.peer_survives(&[14, 16, 10]);
}

#[test]
fn stop_race_rechecks_halt_before_reset() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    for state in [2, 1, 4] {
        let mut r = Runtime::pair();
        r.controller.unplugged = 3;
        r.controller.stop_race = Some(state);
        if state == 2 {
            r.pump_inputs().unwrap();
            r.peer_survives(&[15, 14, 16, 10]);
        } else {
            assert!(r.pump_inputs().is_err());
            assert_eq!(r.controller.input_count(), 2);
            assert_eq!(r.controller.commands.len(), 1);
        }
    }
}

#[test]
fn led_babble_and_late_stopped_completion_keep_peer_live() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    for stopped in 26..=28 {
        let mut r = Runtime::pair();
        let c = &mut r.controller;
        c.led_code = 3;
        // Queue Caps Lock and repost IN before processing the LED request.
        let caps = c.key(1, 2, 57);
        assert!(c.accept_input(caps).unwrap());
        c.post_inputs().unwrap();
        let mut late = fault(c, stopped);
        if let Event::Transfer { trb, .. } = &mut late {
            *trb += 16;
        }
        c.late = Some(late);
        r.pump_inputs().unwrap();
        r.peer_survives(&[15, 16, 10]);
    }
}

#[test]
fn led_stall_is_reported_once_and_caps_lock_still_works() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Runtime::pair();
    r.controller.led_code = 6;
    for (round, key) in [57, 4, 57, 5].into_iter().enumerate() {
        let c = &mut r.controller;
        let mut e = c.key(1, 2, key);
        if let Event::Transfer { trb, .. } = &mut e {
            *trb += round as u64 * 16;
        }
        c.scripted.push_back(e);
        r.pump_inputs().unwrap();
        assert_eq!(r.controller.input_count(), 2);
    }
    assert!(!r.controller.failed && r.controller.commands.is_empty());
    assert_eq!(text(), b"Ab");
    assert_eq!(r.controller.led_requests, 1);
    assert_eq!(serial::NOTICES.get(), 1);
}

#[test]
fn replacement_rejects_the_previous_slots_posted_transfer() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Runtime::new(3);
    let c = &mut r.controller;
    let old = c.key(0, 1, 4);
    c.unplugged = 7;
    r.pump_inputs().unwrap();
    assert_eq!(r.controller.armed_mask(), 0);
    r.controller.unplugged = 0;
    r.controller.bind(1, 7);
    r.controller.scripted.push_back(old);
    assert!(r.pump_inputs().is_err());
    assert!(text().is_empty());
}

#[test]
fn separate_sources_for_four_controllers() {
    assert!(std::hint::black_box(INSTALLER_CONTROLLERS) >= 4);
    for n in 0..INSTALLER_CONTROLLERS {
        assert_eq!(Source::usb(n, 0).installer_mask(), 1 << n);
    }
}

#[test]
fn installer_erase_usages_edit_the_submitted_line_once_per_press() {
    use crate::native_installer::{ConsoleLine, Echo};

    for erase in [0x2a, 0x4c] {
        let mut layout = hid::Layout::default();
        layout.use_boot();
        let mut line = ConsoleLine::default();
        assert_eq!(line.edit(0x08), Echo::None);
        assert_eq!(line.edit(b'z'), Echo::Byte(b'z'));
        assert_eq!(line.edit(0x08), Echo::Erase);
        // h e x, erase (including one identical held report), l p.
        for usage in [11, 8, 27, erase, erase, 15, 19] {
            let packet = [0, 0, usage, 0, 0, 0, 0, 0];
            for &byte in layout.decode(&packet).unwrap().text() {
                line.edit(byte);
            }
        }
        assert_eq!(
            line.command(),
            Some(b"help".as_slice()),
            "erase usage {erase:#x}"
        );
    }
}

// Only the polled event path runs here. Use the real layout and consumer,
// supply the event segment from RAM, and trap any attempt to reach hardware.
const DRIVER_PAGES: usize = 0;
const OP_USBSTS: u64 = 4;
const USBSTS_EINT: u32 = 8;
const IR_IMAN: u64 = 0;
const ERDP_EHB: u64 = 8;
const IRQ_WAIT_TICKS: u64 = 1;
fn ticks() -> u64 {
    unreachable!()
}
pub(super) fn probe_fenced_at(_: usize) -> bool {
    false
}
pub(super) mod device_mmio {
    pub fn write32(_: usize, _: u64, _: u32) {
        unreachable!()
    }
}
mod xhci_interrupt {
    pub static STATE: crate::xhci_irq::State = crate::xhci_irq::State::new();
}
struct Interrupt;
impl Interrupt {
    fn interrupter_rearm(&self) -> u32 {
        unreachable!()
    }
}
#[derive(Clone, Copy)]
struct DmaSet {
    base: u64,
}
enum DmaPage {
    CommandRing,
}
impl Controller {
    fn set(&self) -> DmaSet {
        assert_ne!(self.event_base, 0);
        DmaSet {
            base: self.event_base,
        }
    }
    fn dma_page(&self, _: DmaPage) -> *mut Page {
        unreachable!()
    }
    fn operational(&self, _: u64) -> u64 {
        unreachable!()
    }
    fn interrupter0(&self, offset: u64) -> u64 {
        self.layout.runtime + 0x20 + offset
    }
    fn model_write(&self, _: u64, _: u32) -> bool {
        true
    }
    fn changing(&self, _: &str, _: u64) {
        unreachable!()
    }
    fn quarantine_slots(&mut self) {
        self.failed = true;
    }
}

#[test]
fn handoff_checks_the_whole_stopped_ring_including_late_faults() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    for (count, invalid) in [
        (0, false),
        (PUMP_EVENTS + 1, false),
        (EVENT_RING_TRBS, false),
        (EVENT_RING_TRBS, true),
    ] {
        let mut segment = Page([0; 1024]);
        let ring = &raw mut segment;
        let mut r = Runtime::new(1);
        let c = &mut r.controller;
        c.event_base = page(ring);
        let control = rules::control(rules::EVENT_PORT_STATUS_CHANGE) | rules::TRB_CYCLE;
        for i in 0..count {
            let port = if invalid && i == PUMP_EVENTS {
                u32::from(c.layout.max_ports) + 1
            } else {
                1
            };
            write_trb(ring, i, [port << 24, 0, 1 << 24, control]);
        }
        let result = events::drain_handoff(c);
        if invalid {
            assert!(result.is_err());
        } else {
            assert!(matches!(result, Ok(true)));
        }
    }
}

#[test]
fn event_consumer_routes_packed_transfers_without_irq_slots() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut segment = Page([0; 1024]);
    let ring = &raw mut segment;
    let mut r = Runtime::new(1);
    let c = &mut r.controller;
    c.event_base = page(ring);
    // An EP0 descriptor read before slot 8 has a channel, interleaved
    // with a keyboard report on slot 1, then an unknown endpoint.
    c.active_slot = 8;
    c.occupied |= 1 << 8;
    for (i, (slot, endpoint)) in [(8, EP0), (1, 3), (1, 5)].into_iter().enumerate() {
        assert!(c.slots.route(slot, endpoint).is_none());
        let control = rules::control(rules::EVENT_TRANSFER)
            | rules::TRB_CYCLE
            | (u32::from(slot) << 24)
            | (u32::from(endpoint) << 16);
        write_trb(ring, i, [0x1000, 0, 1 << 24, control]);
    }
    for (slot, endpoint) in [(8, EP0), (1, 3)] {
        let next = events::next(c).unwrap();
        assert!(
            matches!(next, Next::Event(Event::Transfer { slot: s, endpoint: e, .. })
            if (s,e) == (slot, endpoint))
        );
        assert!(!c.failed);
    }
    assert!(matches!(
        events::next(c),
        Err(XhciError::TransferRoute(Event::Transfer {
            slot: 1,
            endpoint: 5,
            ..
        }))
    ));
    assert!(c.failed);
    assert_eq!(c.events.seen(), 3);
}

// These transfer fixtures use the installer FIFO without an OS process seat.
static CANCELS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
fn observe_hold(s: Source, key: Option<(u8, u8)>, _: bool) {
    if key.is_none() {
        CANCELS.fetch_or(s.usb_bit(), core::sync::atomic::Ordering::Relaxed);
    }
}
fn terminal_modes() -> Option<(bool, bool)> {
    Some((false, false))
}

fn route_text(_: Source, _: Option<&mut hid::Reports>, _: &[u8]) -> bool {
    true
}

#[test]
fn controller_forwards_cursor_sequences_to_the_console() {
    let _guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let mut runtime = Runtime::new(2);
    let event = runtime.controller.key(0, 1, 0x52);
    runtime.controller.scripted.push_back(event);
    runtime.pump_inputs().unwrap();
    assert_eq!(text(), b"\x1b[A");
}
