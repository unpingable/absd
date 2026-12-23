//! One boot-selected Ethernet controller. The planner discovers the driver
//! unless the operator has requested a specific family.
//! This is a closed three-controller dispatch, not a driver registry or new ABI.
use crate::{e1000, i219_device, rtl8125_device};
use absd_kernel::nic::NicInfo;
pub use absd_kernel::nic_link::Backend;
pub use e1000::{Identity, SendError};

static mut BACKEND: Option<Backend> = None;
static mut IDENTITY: Option<Identity> = None;
pub enum NicError {
    Absent,
    Legacy(e1000::NicError),
    I219(i219_device::Error),
    Rtl8125(rtl8125_device::ProbeError),
}

/// A legacy refusal prints in the 82540 driver's own form (`Map { .. }`,
/// as the startup qualification scripts match it); `Absent` and the I219
/// forms are unchanged.
impl core::fmt::Debug for NicError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            NicError::Absent => f.write_str("Absent"),
            NicError::Legacy(error) => core::fmt::Debug::fmt(error, f),
            NicError::I219(error) => f.debug_tuple("I219").field(error).finish(),
            NicError::Rtl8125(error) => f.debug_tuple("Rtl8125").field(error).finish(),
        }
    }
}

pub fn discover(
    info: *const u8,
    total_size: usize,
    selected: impl Fn(&[u8]) -> bool,
) -> Result<Backend, &'static str> {
    if !selected(b"net") && !selected(b"net-probe") {
        return Err("network not requested");
    }
    // A contained boot may have skipped ordinary quiescence. Collect
    // once on demand. A missing snapshot is not an empty PCI bus.
    let functions = crate::bind::collect(info, total_size).functions;
    if functions.len() != crate::bind::seen() {
        return Err("incomplete PCI census");
    }
    let explicit = absd_kernel::bind_plan::requested_network_backend(&selected)?.is_some();
    // An installed boot without a remapper has already granted one port. Its
    // driver is the backend, whatever other ports there are.
    let granted = crate::bind::network_port().filter(|_| !explicit);
    let sole = absd_kernel::bind_plan::network_backend(functions, selected);
    let backend = match granted
        .and_then(|port| functions.iter().find(|f| f.at == port.at))
        .and_then(absd_kernel::bind_plan::ethernet_backend)
    {
        Some(backend) => backend,
        None => sole?,
    };
    let family = match backend {
        Backend::Legacy => "82540EM",
        Backend::I219 => "I219",
        Backend::Rtl8125 => "RTL8125",
    };
    let reason = if explicit {
        "explicit family request"
    } else if sole.is_err() {
        "one of several Ethernet controllers"
    } else {
        "only supported Ethernet controller"
    };
    crate::serial::write_now(format_args!("NIC SELECT {family} reason={reason}\n"));
    Ok(backend)
}

/// Called once before probing, with AP device paths excluded by native probe.
pub fn select(backend: Backend) {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe {
        *core::ptr::addr_of_mut!(BACKEND) = Some(backend);
    }
}
fn selected_backend() -> Option<Backend> {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe { *core::ptr::addr_of!(BACKEND) }
}
// Before selection the legacy driver's empty state answers readiness
// queries. No probe or reported driver identity follows from that state.
fn backend() -> Backend {
    selected_backend().unwrap_or(Backend::Legacy)
}
/// Ring geometry for the probe report: (rx descriptors, tx descriptors,
/// buffer bytes). The 82540 and the I219 share e1000_ring's.
pub fn geometry() -> (usize, usize, usize) {
    match backend() {
        Backend::Rtl8125 => rtl8125_device::NIC_GEOMETRY,
        _ => (
            absd_kernel::e1000_ring::RX_DESCRIPTORS,
            absd_kernel::e1000_ring::TX_DESCRIPTORS,
            absd_kernel::e1000_ring::BUFFER_BYTES,
        ),
    }
}
pub fn probe() -> Result<Identity, NicError> {
    let result = match selected_backend().ok_or(NicError::Absent)? {
        Backend::I219 => i219_device::probe().map_err(|e| match e {
            i219_device::Error::Absent => NicError::Absent,
            e => NicError::I219(e),
        }),
        Backend::Rtl8125 => rtl8125_device::nic_probe().map_err(|e| match e {
            rtl8125_device::ProbeError::Absent => NicError::Absent,
            e => NicError::Rtl8125(e),
        }),
        Backend::Legacy => e1000::probe().map_err(|e| match e {
            e1000::NicError::Absent => NicError::Absent,
            e => NicError::Legacy(e),
        }),
    };
    if let Ok(identity) = result {
        unsafe { *core::ptr::addr_of_mut!(IDENTITY) = Some(identity) };
    }
    result
}

/// Live diagnostic snapshot, obtained only on the serialized BSP device path.
/// No device grant, reinitialization or fault-reset request is issued. The
/// existing driver information path may finish automatic fault containment
/// (including a bus-master fence); this is not caller device-control authority.
pub fn observation() -> [u8; absd_kernel::observation::BYTES] {
    crate::kernel_lock::assert_bsp_device_access();
    let before = crate::sched::now();
    let driver =
        u64::from(selected_backend().map_or(absd_kernel::nic::NIC_BACKEND_UNKNOWN, Backend::tag));
    let initialized = present();
    let identity = unsafe { *core::ptr::addr_of!(IDENTITY) }.map(|identity| {
        (
            u64::from(identity.pci.bus) << 8
                | u64::from(identity.pci.device) << 3
                | u64::from(identity.pci.function),
            identity.mac,
        )
    });
    let info = info();
    let mut record = absd_kernel::observation::nic_record(
        driver,
        initialized,
        identity,
        info,
        before,
        crate::sched::now(),
    );
    if matches!(selected_backend(), Some(Backend::Rtl8125)) && initialized {
        rtl8125_device::describe_stop(&mut record);
    }
    record
}

/// Read-only PCI Ethernet census. Physical jack mapping remains unknown.
pub fn candidate_observation(index: usize) -> Option<[u8; absd_kernel::observation::BYTES]> {
    crate::kernel_lock::assert_bsp_device_access();
    let selected = unsafe { *core::ptr::addr_of!(IDENTITY) }.map(|identity| identity.pci);
    let mut found = None;
    let mut count = 0;
    crate::pci::each(|function| {
        if crate::pci::read32(function, 8) >> 16 != 0x0200 {
            return;
        }
        if count == index {
            let ticks = crate::sched::now();
            let pci = u64::from(function.bus) << 8
                | u64::from(function.device) << 3
                | u64::from(function.function);
            let (vendor, device) = crate::pci::ids(function);
            let revision = (crate::pci::read32(function, 8) & 0xff) as u8;
            found = Some(absd_kernel::observation::candidate_record(
                index,
                pci,
                vendor,
                device,
                selected == Some(function),
                revision,
                ticks,
            ));
        }
        count += 1;
    });
    found
}

// Exit can run with interrupts masked. Use the boot PIT calibration
// for a ten millisecond TSC budget. Without calibration, sample once.
static DRAIN_CYCLES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn set_drain_clock(cycles_per_tick: u64) {
    DRAIN_CYCLES.store(
        cycles_per_tick
            .saturating_mul(10)
            .min(crate::TIMER_TSC_BOUND),
        core::sync::atomic::Ordering::Relaxed,
    );
}

/// After the last producer and before containment closes the ring.
pub fn drain_at_exit() {
    crate::contain::poll();
    let pending = match backend() {
        Backend::Legacy => e1000::tx_pending,
        Backend::I219 => i219_device::tx_pending,
        Backend::Rtl8125 => rtl8125_device::tx_pending,
    };
    if !absd_kernel::nic_link::try_drain(
        pending,
        crate::kernel_lock::cycles,
        DRAIN_CYCLES.load(core::sync::atomic::Ordering::Relaxed),
    ) {
        crate::serial::write("NIC exit drain expired. Abandoning held transmit descriptor.\n");
    }
}

pub fn present() -> bool {
    match backend() {
        Backend::I219 => i219_device::present(),
        Backend::Rtl8125 => rtl8125_device::nic_present(),
        Backend::Legacy => e1000::present(),
    }
}
pub fn info() -> Option<NicInfo> {
    crate::contain::poll();
    let selected = backend();
    let info = match selected {
        Backend::I219 => i219_device::info(),
        Backend::Rtl8125 => rtl8125_device::nic_info(),
        Backend::Legacy => e1000::info(),
    }
    .map(|info| selected.stamp(info));
    if let Some(info) = &info {
        note_link(info.flags & absd_kernel::nic::NIC_FLAG_LINK_UP != 0);
    }
    info
}
pub fn send(length: u64, fill: impl FnOnce(&mut [u8]) -> bool) -> Result<(), SendError> {
    crate::contain::poll();
    let result = match backend() {
        Backend::I219 => i219_device::send(length, fill),
        Backend::Rtl8125 => rtl8125_device::nic_send(length, fill),
        Backend::Legacy => e1000::send(length, fill),
    };
    crate::contain::poll();
    result
}
pub fn take_frame(deliver: impl FnOnce(&[u8]) -> bool) -> Result<Option<usize>, ()> {
    crate::contain::poll();
    let result = match backend() {
        Backend::I219 => i219_device::take_frame(deliver).map_err(|_| ()),
        Backend::Rtl8125 => rtl8125_device::nic_take_frame(deliver).map_err(|_| ()),
        Backend::Legacy => e1000::take_frame(deliver).map_err(|_| ()),
    };
    crate::contain::poll();
    result
}
/// `take_frame` for the scheduler pass (`wake_nic_receivers`). Only the
/// legacy e1000 throttles its register reads there; the other backends
/// poll as they do for a caller.
pub fn poll_frame(deliver: impl FnOnce(&[u8]) -> bool) -> Result<Option<usize>, ()> {
    crate::contain::poll();
    let result = match backend() {
        Backend::I219 => i219_device::take_frame(deliver).map_err(|_| ()),
        Backend::Rtl8125 => rtl8125_device::nic_take_frame(deliver).map_err(|_| ()),
        Backend::Legacy => e1000::poll_frame(deliver).map_err(|_| ()),
    };
    crate::contain::poll();
    result
}
pub fn link_up() -> bool {
    crate::contain::poll();
    let up = match backend() {
        Backend::I219 => i219_device::link_up(),
        Backend::Rtl8125 => rtl8125_device::nic_link_up(),
        Backend::Legacy => e1000::link_up(),
    };
    note_link(up);
    up
}

static LINK_SEEN: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(absd_kernel::nic_link::LINK_UNSEEN);

/// Reports link changes in plain text: on a machine with only a screen this
/// says whether the cable is in the port this boot drives.
fn note_link(up: bool) {
    use absd_kernel::nic_link::{LINK_DOWN, LINK_UP, link_line};
    use core::sync::atomic::Ordering::Relaxed;
    let state = if up { LINK_UP } else { LINK_DOWN };
    if let Some(line) = link_line(LINK_SEEN.swap(state, Relaxed), up) {
        crate::serial::write(line);
    }
}
/// The general disabled-state precedence for send and receive (docs/NETWORK.md).
pub fn disabled() -> bool {
    match backend() {
        Backend::I219 => i219_device::disabled(),
        Backend::Rtl8125 => rtl8125_device::nic_disabled(),
        Backend::Legacy => e1000::disabled(),
    }
}
#[cfg(feature = "fault-qualification")]
pub fn inject_rx_head_fault() -> Option<u32> {
    // This fixture is specific to QEMU e1000. Never write a native ring head.
    match backend() {
        Backend::Legacy => e1000::inject_rx_head_fault(),
        _ => None,
    }
}
/// Arms the transmit-hold qualification fixture (docs/NETWORK.md,
/// "Verification") and reports whether it was armed. Like the ring fault,
/// it is specific to QEMU e1000: refused under `net-i219` and
/// `net-rtl8125`, where it would be inert, so a native boot never reports
/// it armed.
#[cfg(feature = "fault-qualification")]
pub fn arm_tx_hold(mode: e1000::TxHold) -> bool {
    match backend() {
        Backend::Legacy => {
            e1000::arm_tx_hold(mode);
            true
        }
        _ => false,
    }
}
