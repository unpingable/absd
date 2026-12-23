//! The opt-in `ps2-keyboard` runtime: real i8042 ports behind
//! `absd_kernel::ps2::Port`, the IRQ1 handler, and the BSP scheduler pump
//! that feeds the same translator, event seat and Console FIFO as the USB
//! keyboard. Nothing here runs, and neither port is touched, unless
//! `initialize` was called for that boot word.

use crate::serial;
use absd_kernel::display::pointer_reports::{AuxIdle, AuxPackets, AuxStep};
use absd_kernel::ps2::{self, Port, Ring, SelfTest, ServiceCounters};
use absd_kernel::ps2_scancode::{self as scancode, Step, Translator};
use absd_kernel::usb_keyboard::Reports;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const DATA: u16 = 0x60;
const STATUS_COMMAND: u16 = 0x64;
const PIC_MASTER_MASK: u16 = 0x21;
const IRQ1: u8 = 1 << 1;

struct Ports;

impl Port for Ports {
    fn status(&mut self) -> u8 {
        unsafe { serial::inb(STATUS_COMMAND) }
    }
    fn data(&mut self) -> u8 {
        unsafe { serial::inb(DATA) }
    }
    fn command(&mut self, value: u8) {
        unsafe { serial::outb(STATUS_COMMAND, value) }
    }
    fn write_data(&mut self, value: u8) {
        unsafe { serial::outb(DATA, value) }
    }
    fn delay_ms(&mut self, ms: u32) -> bool {
        crate::i219_device::delay_ms(ms)
    }
}

struct Runtime {
    ring: Ring,
    counters: ServiceCounters,
    translator: Translator,
    reports: Reports,
    last_tick: Option<u64>,
    aux: Option<AuxPackets>,
    aux_bytes: Ring,
    aux_fault: bool,
    aux_retry: bool,
}

// BSP-only, IF clear: the interrupt handler and the scheduler pump are the
// only users and neither can interrupt the other.
static mut RUNTIME: Option<Runtime> = None;
/// Set once, after a successful bring-up, before IRQ1 is unmasked.
static LIVE: AtomicBool = AtomicBool::new(false);
static AUX_AVAILABLE: AtomicBool = AtomicBool::new(false);
/// The sentinel means the boot never successfully probed an aux pointer.
static AUX_RESYNCS: AtomicU64 = AtomicU64::new(u64::MAX);

pub fn pointer_status() -> bool {
    AUX_AVAILABLE.load(Ordering::Relaxed)
}

pub fn pointer_resyncs() -> Option<i64> {
    i64::try_from(AUX_RESYNCS.load(Ordering::Relaxed)).ok()
}

pub fn pointer_boundary() -> Result<(), i64> {
    if !pointer_status() {
        return Ok(());
    }
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    let runtime = unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }
        .as_mut()
        .unwrap();
    runtime.service();
    runtime.drain_aux(0, crate::sched::now());
    if let Some(aux) = runtime.aux.as_mut() {
        aux.discard_partial();
    }
    // A continuously full controller cannot establish a clean activation cut.
    if Ports.status() & ps2::STATUS_OUTPUT_FULL != 0 {
        return Err(absd_kernel::syscall::ERROR_AGAIN);
    }
    Ok(())
}

/// Called once for the `ps2-keyboard` boot word, interrupts disabled, after
/// the PIT is running. A refusal leaves IRQ1 masked and the boot continues
/// with serial input only.
pub fn initialize(pointer: bool) {
    crate::debug_assert_interrupts_disabled();
    initialize_port(ps2::bring_up(&mut Ports), pointer);
}

pub fn initialize_installer() {
    crate::debug_assert_interrupts_disabled();
    if !live() {
        serial::record_only(|| initialize_port(ps2::bring_up_installer(&mut Ports), false));
    }
}

fn initialize_port(result: Result<ps2::Ready, ps2::Failure>, pointer: bool) {
    match result {
        Ok(ready) => {
            let mut ring = Ring::new();
            let aux = if pointer {
                match ps2::bring_up_aux(&mut Ports, &mut ring) {
                    Ok(wheel) => {
                        AUX_RESYNCS.store(0, Ordering::Relaxed);
                        AUX_AVAILABLE.store(true, Ordering::Relaxed);
                        serial::write(if wheel {
                            "PS2 POINTER READY wheel=1\n"
                        } else {
                            "PS2 POINTER READY wheel=0\n"
                        });
                        Some(AuxPackets::new(wheel))
                    }
                    Err(reason) => {
                        let _ = core::fmt::Write::write_fmt(
                            &mut serial::Serial,
                            format_args!("PS2 POINTER REFUSED reason={}\n", reason.name()),
                        );
                        None
                    }
                }
            } else {
                None
            };
            unsafe {
                *core::ptr::addr_of_mut!(RUNTIME) = Some(Runtime {
                    ring,
                    counters: ServiceCounters::default(),
                    translator: Translator::new(),
                    reports: Reports::new(),
                    last_tick: None,
                    aux,
                    aux_bytes: Ring::new(),
                    aux_fault: false,
                    aux_retry: false,
                });
            }
            LIVE.store(true, Ordering::Release);
            // On the screen as well as serial: `translation=unverified` is
            // what tells a user with wrong keystrokes why.
            serial::write("PS2 KEYBOARD READY translation=");
            serial::write(ready.translation.name());
            serial::write(" firmware=");
            serial::hex(u64::from(ready.firmware_config));
            write_readback(ready.readback);
            write_self_test(ready.self_test);
            serial::write(" discarded=");
            serial::decimal(u64::from(ready.discarded));
            serial::write("\n");
            unsafe {
                let mask = serial::inb(PIC_MASTER_MASK);
                serial::outb(PIC_MASTER_MASK, mask & !IRQ1);
            }
        }
        Err(failure) => {
            // One line, for a screen photograph: the step, the status
            // register now, and the configuration bytes if they were read.
            serial::write("PS2 KEYBOARD UNAVAILABLE reason=");
            serial::write(failure.refusal.name());
            serial::write(" status=");
            serial::hex(u64::from(Ports.status()));
            if let Some(value) = failure.firmware_config {
                serial::write(" firmware=");
                serial::hex(u64::from(value));
            }
            if let Some(readback) = failure.readback {
                write_readback(readback);
            }
            if let Some(self_test) = failure.self_test {
                write_self_test(self_test);
            }
            serial::write("\n");
        }
    }
}

/// ` readback=0x...75,0x...75`, `none` for a read nothing answered.
fn write_readback(readback: [Option<u8>; 2]) {
    serial::write(" readback=");
    for (n, value) in readback.into_iter().enumerate() {
        if n > 0 {
            serial::write(",");
        }
        match value {
            Some(byte) => serial::hex(u64::from(byte)),
            None => serial::write("none"),
        }
    }
}

/// ` selftest=0x...55` (serial::hex width), or ` selftest=none` when
/// nothing answered.
fn write_self_test(self_test: SelfTest) {
    serial::write(" selftest=");
    match self_test {
        SelfTest::Answer(byte) => serial::hex(u64::from(byte)),
        SelfTest::Silent => serial::write("none"),
    }
}

/// IRQ1. The stub acknowledges the PIC after this returns, whatever it did.
#[unsafe(no_mangle)]
pub extern "C" fn ps2_keyboard_interrupt() {
    if !LIVE.load(Ordering::Acquire) {
        return;
    }
    if let Some(runtime) = unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }.as_mut() {
        runtime.service();
    }
}

impl Runtime {
    fn service(&mut self) {
        ps2::service_with_aux(&mut Ports, &mut self.ring, &mut self.counters, |byte| {
            if self.aux.is_some() && !byte.is_some_and(|byte| self.aux_bytes.push(byte)) {
                // Keep only the clean suffix following the latest known gap.
                self.aux_bytes = Ring::new();
                self.aux_fault = true;
            }
        });
    }

    fn drain_aux(&mut self, generation: u64, tick: u64) {
        while let Some(aux) = self.aux.as_mut() {
            let byte = if core::mem::take(&mut self.aux_fault) {
                None
            } else if let Some(byte) = self.aux_bytes.pop() {
                Some(byte)
            } else {
                break;
            };
            match aux.feed(byte, tick) {
                AuxStep::Pending => {}
                AuxStep::Lost => crate::syscalls::display::pointer_lost(),
                AuxStep::Retry => self.aux_retry = true,
                AuxStep::Fenced => {
                    self.fence_aux();
                    serial::write("PS2 POINTER LOST framing\n");
                    break;
                }
                AuxStep::Packet(event) => {
                    crate::syscalls::display::pointer_report(generation, event)
                }
                AuxStep::Unconfirmed(event) => {
                    crate::syscalls::display::pointer_motion(generation, event);
                }
                AuxStep::Resynced(event) => {
                    self.aux_retry = false;
                    let count = AUX_RESYNCS.load(Ordering::Relaxed);
                    AUX_RESYNCS.store((count + 1).min(i64::MAX as u64), Ordering::Relaxed);
                    if let Some(event) = event {
                        crate::syscalls::display::pointer_motion(generation, event);
                    }
                }
            }
        }
    }

    fn fence_aux(&mut self) {
        self.aux = None;
        self.aux_retry = false;
        self.aux_bytes = Ring::new();
        AUX_AVAILABLE.store(false, Ordering::Relaxed);
        crate::syscalls::display::pointer_lost();
    }

    fn retry_aux(&mut self, tick: u64) {
        let Some(aux) = self.aux.as_mut() else {
            return;
        };
        if (!self.aux_retry && aux.at_boundary()) || Ports.status() & ps2::STATUS_OUTPUT_FULL != 0 {
            return;
        }
        let idle = aux.idle(tick);
        let reset = idle == AuxIdle::Reset;
        match idle {
            AuxIdle::Pending => {}
            AuxIdle::Lost | AuxIdle::Reset => crate::syscalls::display::pointer_lost(),
            AuxIdle::Fenced => {
                self.fence_aux();
                serial::write("PS2 POINTER LOST framing\n");
                return;
            }
        }
        if !(reset || self.aux_retry && aux.at_boundary()) {
            return;
        }
        self.aux_retry = false;
        // The command's PIT delay temporarily enables interrupts. Mask IRQ1
        // to keep it from taking the reply or re-entering this runtime.
        // Aux interrupts were masked at bring-up. Ring ownership stays here.
        let mask = unsafe { serial::inb(PIC_MASTER_MASK) };
        unsafe { serial::outb(PIC_MASTER_MASK, mask | IRQ1) };
        let result = if reset {
            ps2::bring_up_aux(&mut Ports, &mut self.ring).map(Some)
        } else {
            let _ = ps2::reenable_aux(&mut Ports, &mut self.ring);
            Ok(None)
        };
        unsafe { serial::outb(PIC_MASTER_MASK, mask) };
        match result {
            Ok(Some(wheel)) => {
                aux.reset_format(wheel);
                serial::write(if wheel {
                    "PS2 POINTER RESET wheel=1\n"
                } else {
                    "PS2 POINTER RESET wheel=0\n"
                });
            }
            Ok(None) => aux.restart_hunt(),
            Err(_) => {
                self.fence_aux();
                serial::write("PS2 POINTER LOST reset\n");
            }
        }
    }

    fn publish(&mut self, step: Step, tick: u64) {
        let (cursor, keypad) = crate::framebuffer::key_modes();
        self.reports.set_terminal_modes(cursor, keypad);
        scancode::publish(
            step,
            &mut self.reports,
            |observation| {
                if crate::xhci::installed_console() {
                    crate::syscalls::keyboard::installed_report(
                        absd_kernel::console_input::Source::Ps2,
                        observation,
                        tick,
                    )
                } else if crate::xhci::keyboard_installed() && !crate::xhci::pointer_runtime() {
                    // Never merge two physical key states into the event Seat.
                    crate::syscalls::keyboard::alternate_text() && observation.is_ok()
                } else {
                    crate::syscalls::keyboard::observe(observation, tick)
                }
            },
            |bytes| {
                serial::keyboard_from(absd_kernel::console_input::Source::Ps2, bytes);
            },
        );
    }
}

/// Whether a PS/2 keyboard was brought up this boot.
pub fn live() -> bool {
    LIVE.load(Ordering::Acquire)
}

/// Whether the main and keypad Enter keys are down as far as the decoder
/// has seen; read the rest via [`take_stopped_byte`]. Both are down when no
/// keyboard is live, on rollover, or on an overflow not yet pumped. A loss
/// already decoded (00, FF, BAT AA, pumped overflow) reads as released; a
/// still-repeating Enter re-sends 1C before the offer (HANDBACK-R25E.md).
pub fn enter_held() -> [bool; 2] {
    let Some(runtime) = unsafe { &*core::ptr::addr_of!(RUNTIME) }.as_ref() else {
        return [true; 2];
    };
    let report = runtime.translator.report();
    if !live() || runtime.ring.overflowed() || report == scancode::LOSS {
        return [true; 2];
    }
    let held =
        |prefixed| scancode::usage(0x1c, prefixed).is_none_or(|usage| report[2..].contains(&usage));
    [held(false), held(true)]
}

/// One byte polled straight from the controller once the kernel has
/// stopped (interrupts off, nothing else reading it): None when no
/// keyboard is live or nothing waits; a mouse or flagged byte reads as
/// 0xff, which no key uses.
pub fn take_stopped_byte() -> Option<u8> {
    if !live() {
        return None;
    }
    // Bytes the interrupt queued but the pump never decoded come first, so
    // a caller sees every byte after the decoder's state (`enter_held`).
    if let Some(runtime) = unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }.as_mut()
        && let Some(byte) = runtime.ring.pop()
    {
        return Some(byte);
    }
    let status = Ports.status();
    if status == ps2::STATUS_ABSENT || status & ps2::STATUS_OUTPUT_FULL == 0 {
        return None;
    }
    let byte = Ports.data();
    Some(if status & ps2::STATUS_NOT_AN_ANSWER != 0 {
        0xff
    } else {
        byte
    })
}

/// BSP scheduler pump. True when this driver is the keyboard source for the
/// boot, so the caller does not also run the USB keyboard's pump (which
/// would report its absent source to the seat).
pub fn progress() -> bool {
    if !LIVE.load(Ordering::Acquire) {
        return false;
    }
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    let Some(runtime) = unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }.as_mut() else {
        return false;
    };
    let now = crate::sched::now();
    // Once per tick, take what an unseen IRQ1 edge would have left in the
    // controller: a full output buffer otherwise blocks the keyboard for good.
    if runtime.last_tick != Some(now) {
        runtime.last_tick = Some(now);
        runtime.service();
    }
    if pointer_status() {
        let generation = crate::syscalls::display::pointer_generation();
        runtime.drain_aux(generation, now);
        runtime.retry_aux(now);
    }
    // Bounded by the ring: IF is clear, so the interrupt cannot refill it.
    while let Some(byte) = runtime.ring.pop() {
        let step = runtime.translator.feed(byte);
        runtime.publish(step, now);
    }
    if runtime.ring.take_overflow() {
        let step = runtime.translator.lose();
        runtime.publish(step, now);
    }
    true
}
