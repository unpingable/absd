//! Bounded installer diagnostics. Only BSP driver calls update these snapshots.
//! Detailed output goes to serial and the kernel log, outside the operator display.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct Snapshot {
    function: pci::Function,
    pub stage: &'static str,
    pub error: Option<XhciError>,
    pub owners: Option<(u32, u32)>,
    pub forced: bool,
    pub bar: Option<u64>,
    pub slots: u8,
    pub registers: Option<(u32, u32)>,
    pub pads: u32,
    pub size: u32,
    pub ac64: bool,
    pub port: u8,
    pub count: u8,
    pub ports: [u16; 256],
    pub class: Option<[u8; 3]>,
    pub nonboot: bool,
    pub hub: bool,
    pub child: u8,
}

// One boot, no IRQ or AP touches these. Never expose a borrow across
// callbacks, device waits or printing.
static mut ROWS: [Option<Snapshot>; 16] = [None; 16];
pub(super) fn begin(function: pci::Function) {
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(ROWS) };
    if rows.iter().flatten().any(|r| r.function == function) {
        return;
    }
    if let Some(row) = rows.iter_mut().find(|r| r.is_none()) {
        *row = Some(Snapshot {
            function,
            stage: "admission",
            error: None,
            owners: None,
            forced: false,
            bar: None,
            slots: 0,
            registers: None,
            pads: 0,
            size: 0,
            ac64: false,
            port: 0,
            count: 0,
            ports: [0; 256],
            class: None,
            nonboot: false,
            hub: false,
            child: 0,
        });
    }
}
pub(super) fn get(function: pci::Function) -> Option<Snapshot> {
    let rows = unsafe { &*core::ptr::addr_of!(ROWS) };
    rows.iter()
        .flatten()
        .find(|r| r.function == function)
        .copied()
}
pub(super) fn update(function: pci::Function, change: impl FnOnce(&mut Snapshot)) {
    if let Some(mut value) = get(function) {
        change(&mut value);
        let rows = unsafe { &mut *core::ptr::addr_of_mut!(ROWS) };
        if let Some(r) = rows.iter_mut().flatten().find(|r| r.function == function) {
            *r = value;
        }
    }
}
impl Controller {
    // Save reads here, before release. Reporting must never revisit MMIO.
    pub(super) fn capture_registers(&self) {
        update(self.function, |r| {
            r.registers = Some((self.status(), self.read32(self.operational(OP_USBCMD))));
        });
    }

    pub(super) fn capture_error(&self, error: XhciError) {
        if protected_installer()
            && !matches!(
                error,
                XhciError::OwnershipLost(_) | XhciError::Refused(Refusal::Contain(_))
            )
            && crate::contain::device_touch_allowed(self.function)
        {
            self.capture_registers();
        }
        update(self.function, |r| r.error = Some(error));
    }

    pub(super) fn stage(&self, stage: &'static str) {
        update(self.function, |r| r.stage = stage);
    }
    pub(super) fn observe_port(&self, port: u8, value: u32) {
        update(self.function, |r| {
            r.count = self.layout.max_ports;
            r.ports[port as usize] = ((value >> 5) & 15) as u16
                | (u16::from(rules::port_speed(value)) << 4)
                | (u16::from(value & rules::PORTSC_CCS != 0) << 8)
                | (u16::from(!rules::port_power_ready(
                    value,
                    self.layout.port_power_control,
                )) << 9);
        });
    }
}

pub fn details() {
    serial::record_only(write_details);
}

fn write_details() {
    pci::each(|function| {
        if pci::read32(function, 8) >> 8 != 0x0c0330 {
            return;
        }
        let (vendor, device) = pci::ids(function);
        let mut out = serial::Serial;
        let _ = write!(
            out,
            "xHCI {:02x}:{:02x}.{} {vendor:04x}:{device:04x} ",
            function.bus, function.device, function.function
        );
        let Some(r) = get(function) else {
            serial::write("no session\n");
            return;
        };
        if r.forced {
            serial::write("BIOS timeout, forced takeover attempted.\n  ");
        }
        if let Some((a, b)) = r.owners {
            let _ = write!(
                out,
                "BIOS/OS start>now {}{}>{}{} ",
                (a >> 16) & 1,
                (a >> 24) & 1,
                (b >> 16) & 1,
                (b >> 24) & 1
            );
        }
        if r.size != 0 || r.pads != 0 {
            let _ = write!(
                out,
                "DMA{} scratchpads={} PAGESIZE={:#x} ",
                if r.ac64 { 64 } else { 32 },
                r.pads,
                r.size
            );
        }
        if r.port != 0 && r.stage != "IN posted" {
            let _ = write!(out, "p{} ", r.port);
        }
        if r.child != 0 && r.stage != "IN posted" {
            let _ = write!(out, "hub.{} ", r.child);
        }
        serial::write(r.stage);
        if let Some(e) = r.error {
            match e {
                XhciError::Refused(reason) => {
                    let _ = write!(out, " {reason:?}");
                }
                XhciError::Timeout(what) => {
                    let _ = write!(out, " timeout {what}");
                }
                XhciError::Command { kind, code } => {
                    let _ = write!(out, " cmd={kind} cc={code}");
                }
                _ => {
                    let _ = write!(out, " {e:?}");
                }
            }
        }
        serial::write("\n");
        if let Some(bar) = r.bar {
            let _ = write!(out, "  BAR={bar:#x}");
            if let Some((status, command)) = r.registers {
                let _ = write!(
                    out,
                    " slots={} USBSTS={status:08x} USBCMD={command:08x}",
                    r.slots
                );
            }
            serial::write("\n");
        }
        if r.count != 0 {
            serial::write("  Ports +/- speed.link");
            for n in 1..=r.count {
                let v = r.ports[n as usize];
                let _ = write!(
                    out,
                    " {}{:x}.{:x}",
                    if v & 512 != 0 {
                        '!'
                    } else if v & 256 != 0 {
                        '+'
                    } else {
                        '-'
                    },
                    (v >> 4) & 15,
                    v & 15
                );
            }
            if r.hub {
                serial::write(" hub");
            }
            serial::write("\n");
        }
        show_devices(function);
    });
    let count = unsafe { READ }.into_iter().fold(0u32, u32::saturating_add);
    let _ = writeln!(serial::Serial, "USB console bytes read={count}");
}

use absd_kernel::usb_keyboard::Keyboard;

#[derive(Clone, Copy)]
struct Device {
    f: pci::Function,
    port: u8,
    child: u8,
    speed: u8,
    vendor: u16,
    product: u16,
    classes: [[u8; 3]; 8],
    count: usize,
}
#[derive(Clone, Copy)]
struct KeyboardCounters {
    f: pci::Function,
    port: u8,
    child: u8,
    slot: u8,
    k: Keyboard,
    length: u16,
    events: u32,
    decoded: u32,
    queued: u32,
    led: u32,
    pressed: bool,
}
// Same BSP-only snapshot discipline as ROWS. Keep non-keyboards after
// Disable Slot so the owner can identify what occupied each front port.
static mut DEVICES: [Option<Device>; 64] = [None; 64];
static mut COUNTERS: [Option<KeyboardCounters>; 64] = [None; 64];
static mut READ: [u32; INSTALLER_CONTROLLERS] = [0; INSTALLER_CONTROLLERS];
pub(super) fn reset_devices(f: pci::Function) {
    forget(f, 0, None);
}
pub(super) fn forget(f: pci::Function, port: u8, child: Option<u8>) {
    for t in unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) } {
        if t.is_some_and(|t| {
            t.f == f && (port == 0 || t.port == port && child.is_none_or(|c| t.child == c))
        }) {
            *t = None;
        }
    }
    for d in unsafe { &mut *core::ptr::addr_of_mut!(DEVICES) } {
        if d.is_some_and(|d| {
            d.f == f && (port == 0 || d.port == port && child.is_none_or(|c| d.child == c))
        }) {
            *d = None;
        }
    }
}
pub(super) fn device(f: pci::Function, port: u8, child: u8, speed: u8, desc: DeviceDescriptor) {
    forget(f, port, Some(child));
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(DEVICES) };
    if let Some(row) = rows.iter_mut().find(|d| d.is_none()) {
        let mut classes = [[0; 3]; 8];
        classes[0] = [desc.class, desc.subclass, desc.protocol];
        *row = Some(Device {
            f,
            port,
            child,
            speed,
            vendor: desc.vendor,
            product: desc.product,
            classes,
            count: 0,
        });
    }
}
pub(super) fn interface(f: pci::Function, port: u8, child: u8, class: [u8; 3]) {
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(DEVICES) };
    if let Some(d) = rows
        .iter_mut()
        .flatten()
        .find(|d| d.f == f && d.port == port && d.child == child)
    {
        if let Some(entry) = d.classes.get_mut(d.count) {
            *entry = class;
        }
        d.count += 1;
    }
}
pub(super) fn posted(f: pci::Function, port: u8, child: u8, slot: u8, k: Keyboard, length: u16) {
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) };
    if rows
        .iter()
        .flatten()
        .any(|t| t.f == f && t.slot == slot && t.k == k)
    {
        return;
    }
    if let Some(t) = rows.iter_mut().find(|t| t.is_none()) {
        *t = Some(KeyboardCounters {
            f,
            port,
            child,
            slot,
            k,
            length,
            events: 0,
            decoded: 0,
            queued: 0,
            led: 0,
            pressed: false,
        });
    }
}

fn change(f: pci::Function, slot: u8, k: Keyboard, op: impl FnOnce(&mut KeyboardCounters)) {
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) };
    if let Some(t) = rows
        .iter_mut()
        .flatten()
        .find(|t| t.f == f && t.slot == slot && t.k == k)
    {
        op(t);
    }
}
pub(super) fn event(f: pci::Function, slot: u8, k: Keyboard, decoded: Option<bool>, queued: usize) {
    change(f, slot, k, |t| {
        t.events = t.events.saturating_add(1);
        t.decoded = t.decoded.saturating_add(u32::from(decoded.is_some()));
        t.pressed |= decoded == Some(true);
        t.queued = t.queued.saturating_add(queued as u32);
    })
}
pub(super) fn led(f: pci::Function, slot: u8, k: Keyboard) {
    change(f, slot, k, |t| t.led = t.led.saturating_add(1))
}
pub fn consumed(mask: u8) {
    if mask != 0 {
        let i = mask.trailing_zeros() as usize;
        let counters = unsafe { &mut *core::ptr::addr_of_mut!(READ) };
        counters[i] = counters[i].saturating_add(1);
    }
}

fn show_devices(f: pci::Function) {
    for d in unsafe { &*core::ptr::addr_of!(DEVICES) }
        .iter()
        .flatten()
        .filter(|d| d.f == f)
        .copied()
    {
        let mut out = serial::Serial;
        let _ = write!(out, "  p{}", d.port);
        if d.child != 0 {
            let _ = write!(out, ".{}", d.child);
        }
        let _ = write!(
            out,
            " {} {:04x}:{:04x}",
            rules::speed_name(d.speed),
            d.vendor,
            d.product
        );
        for [a, b, c] in d.classes.iter().take(d.count.max(1)) {
            let _ = write!(out, " {a:02x}/{b:02x}/{c:02x}");
        }
        if d.count > d.classes.len() {
            serial::write(" ...");
        }
        if d.classes[0] == [224, 1, 1] {
            serial::write(" Bluetooth radio ignored");
        }
        serial::write("\n");
        for t in unsafe { &*core::ptr::addr_of!(COUNTERS) }
            .iter()
            .flatten()
            .filter(|t| t.f == f && t.port == d.port && t.child == d.child)
        {
            let e = t.k.endpoint;
            let _ = writeln!(
                out,
                "    if{} ep{:02x} DCI{} int{} max{} IN{} events={} decoded={} queued={} LED={}",
                t.k.interface,
                e.address,
                e.dci(),
                e.interval,
                e.packet,
                t.length,
                t.events,
                t.decoded,
                t.queued,
                t.led
            );
        }
    }
}

pub fn installer_usb_responded() -> bool {
    unsafe { &*core::ptr::addr_of!(COUNTERS) }
        .iter()
        .flatten()
        .any(|t| t.pressed)
}
