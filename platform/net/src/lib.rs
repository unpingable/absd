//! Networking contracts for ABSD NIC owners and their clients.
//!
//! The kernel exchanges Ethernet frames with the NIC owner. The native
//! engine in absd-netstack serves the link, stream and datagram contracts.
//! Applications use grants, sessions and channels without owning the NIC.

#![no_std]

extern crate alloc;
pub mod appnet;
pub mod datagram;
pub mod dhcp;
pub mod dns;
#[cfg(any(target_os = "absd", test))]
pub mod frame_policy;
pub mod icmp;
pub mod ipv6;
pub mod router;
pub mod serve;
pub mod sntp;
pub mod stream;
#[cfg(test)]
extern crate std;

/// A TCP connection's state (RFC 9293 names), as either engine reports
/// it. The contract's own type: no engine's type crosses the public API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

/// IPv4 address used by the network contracts.
pub use core::net::Ipv4Addr as Ipv4Address;

/// Largest frame the NIC ABI carries: header plus a 1500-byte payload.
pub const FRAME_MAX: usize = 1514;
/// Longest single wait `wait` ever makes.
pub const MAX_WAIT_MS: u64 = 10;
/// Full-size segments budgeted per receive window. The kernel NIC rings hold 32 received
/// frames between two drains by this process (kernel docs/NETWORK.md):
/// four such windows can fill a ring, before any other traffic, and
/// nothing here bounds the sum over connections. On the e1000 an overrun
/// is counted loss that TCP repairs. The opt-in RTL8125 backend ends the
/// NIC for the boot when its ring runs out (kernel docs/RTL8125.md), so
/// a stack takes this burst only on a backend
/// [`NicBackend::rx_burst_frames`] admits, and [`RX_BURST_HELD`] on any
/// other. The socket buffers still bound what is held; the window never
/// exceeds the receive buffer's free space.
pub const RX_BURST_FRAMES: usize = 8;
/// The burst on a NIC whose ring must not be invited to run out, or whose
/// backend is not known. Every peer is held to stop-and-wait: one segment,
/// then this side's delayed ACK (about 120 KiB/s into an ideal reader).
pub const RX_BURST_HELD: usize = 1;

/// Which kernel driver serves the NIC: byte 56 of the `nic_info` record
/// (kernel abi/src/nic.rs `NIC_BACKEND_*`). The kernel reports the driver
/// and nothing more; what follows from it is decided here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NicBackend {
    /// Tag 0, which every kernel before the tag wrote, and any tag this
    /// build does not know.
    #[default]
    Unknown,
    E1000,
    I219,
    Rtl8125,
    VirtioNet,
}

impl NicBackend {
    pub const fn from_tag(tag: u8) -> Self {
        match tag {
            1 => Self::E1000,
            2 => Self::I219,
            3 => Self::Rtl8125,
            4 => Self::VirtioNet,
            _ => Self::Unknown,
        }
    }

    /// The backend's name in service log lines.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::E1000 => "e1000",
            Self::I219 => "i219",
            Self::Rtl8125 => "rtl8125",
            Self::VirtioNet => "virtio-net",
        }
    }

    /// The receive burst a stack over this backend advertises. A backend
    /// is admitted to [`RX_BURST_FRAMES`] by name, once its driver is known
    /// to keep the NIC through a receive overrun: the e1000 counts the
    /// loss and TCP repairs it; the aarch64 virtio-net driver posts one
    /// buffer at a time, so what the device cannot deliver is lost
    /// uncounted and the NIC stays up. Every other backend is held to
    /// [`RX_BURST_HELD`]. The RTL8125 loses the NIC for the boot. The I219
    /// driver reads as the e1000's does, but no overrun has been produced
    /// on an I219 (kernel docs/hardware/I219-NATIVE.md); it is admitted
    /// when one has been measured. An unknown backend may be an older
    /// kernel driving either.
    pub const fn rx_burst_frames(self) -> usize {
        match self {
            Self::E1000 | Self::VirtioNet => RX_BURST_FRAMES,
            Self::I219 | Self::Rtl8125 | Self::Unknown => RX_BURST_HELD,
        }
    }
}
/// Largest TCP receive buffer expressible by an unscaled window.
pub const TCP_RX_BUFFER_MAX: usize = u16::MAX as usize;

/// What the stack needs from a NIC. [`NicLink`] is the kernel's; tests use
/// an in-memory pair.
pub trait Link {
    fn mac(&self) -> [u8; 6];
    /// Sends one frame of 14..=1514 bytes. `Err(NIC_NO_CARRIER)` is the
    /// kernel's link outcome (no carrier; the NIC stays enabled); any other
    /// `Err` is a kernel refusal.
    fn send(&mut self, frame: &[u8]) -> Result<(), i64>;
    /// The next frame's length. `timeout_ms` 0 polls; otherwise waits at
    /// most that long. `Ok(None)` when nothing arrived.
    fn receive(
        &mut self,
        buffer: &mut [u8; FRAME_MAX],
        timeout_ms: u64,
    ) -> Result<Option<usize>, i64>;
    /// Milliseconds on a monotonic clock.
    fn now_ms(&self) -> u64;
    /// Waits out `ms` on the local clock. `Stack::wait` falls back to this
    /// only when `receive` could not block because the link failed
    /// immediately, so a dead link degrades the poll loop to the ordinary
    /// idle cadence instead of a spin.
    fn pause(&self, ms: u64);
    /// Whether the link has carrier right now. A link that cannot tell
    /// reports true; the in-memory pair always has carrier.
    fn link_up(&self) -> bool {
        true
    }
    /// The driver behind the link, fixed while the link lives. A stack
    /// reads it once, when it opens, to choose its receive burst
    /// ([`NicBackend::rx_burst_frames`]). A link that cannot tell is
    /// `Unknown` and held to one frame; a wrapping link forwards to the
    /// link it wraps.
    fn backend(&self) -> NicBackend {
        NicBackend::Unknown
    }
    /// The kernel handle that can report receive readiness, when one exists.
    fn readiness_handle(&self) -> Option<u64> {
        None
    }
    /// Whether the device has disabled itself for the rest of the boot
    /// (the kernel's fail-closed NIC: every call answers -5 from then on).
    /// Distinct from a link without carrier, which recovers by itself. A
    /// link that cannot tell reports false.
    fn disabled(&self) -> bool {
        false
    }
    /// Carrier, the disabled latch and the missed-frame counter from one
    /// `nic_info` call; `None` when the read was refused ("unknown": neither
    /// healthy nor disabled). The default has no counter.
    fn read(&self) -> Option<LinkReading> {
        Some(LinkReading {
            link_up: self.link_up(),
            disabled: self.disabled(),
            rx_missed: 0,
        })
    }
    /// Fills all requested bytes with platform entropy. A partial fill is an error. The
    /// default has no source and refuses, so a link without one cannot open
    /// a stack; a wrapping link forwards to the link it wraps. [`NicLink`]
    /// draws RDRAND (`absd_runtime::random_fill`); host test links fill a
    /// fixed pattern of their own.
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        let _ = bytes;
        Err(ENTROPY_UNAVAILABLE)
    }
}

/// [`Link::fill_entropy`]'s refusal without a source (ENOSYS, as
/// `absd_runtime::random_fill` without RDRAND).
pub const ENTROPY_UNAVAILABLE: i64 = -38;

/// The kernel NIC handle as a [`Link`]: `nic_send`, `nic_receive`, and the
/// tick clock (`absd_runtime::boot_millis`; one tick is about 1 ms, so a
/// `timeout_ms` is passed as that many ticks).
#[cfg(target_os = "absd")]
pub struct NicLink {
    handle: u64,
    mac: [u8; 6],
    backend: NicBackend,
    policy: Option<PrivateFilter>,
    router_probe: Option<router::Probe>,
}

#[cfg(target_os = "absd")]
#[derive(Clone)]
pub struct PrivateFilter {
    filter: alloc::rc::Rc<core::cell::RefCell<frame_policy::Filter>>,
}

#[cfg(target_os = "absd")]
impl PrivateFilter {
    pub fn counters(&self) -> frame_policy::Counters {
        self.filter.borrow().counters()
    }

    pub fn reconcile_ssh(&self, stack: &impl serve::Service) {
        self.filter
            .borrow_mut()
            .reconcile_ssh(absd_runtime::boot_millis(), |peer, port| {
                stack.tcp_transport(frame_policy::SSH_PORT, peer, port)
            });
    }
}

#[cfg(target_os = "absd")]
impl NicLink {
    /// The handle the startup record named (role 12).
    pub fn from_startup() -> Result<Self, NetError> {
        match absd_runtime::nic::handle() {
            0 => Err(NetError::NoNic),
            handle => Self::open(handle),
        }
    }

    /// Checks the NIC is not disabled and reads its MAC address. The link
    /// may be down: the kernel grants a present, initialized NIC whose
    /// link is down (`NIC LINK DOWN AT PROBE`), frames flow once carrier
    /// returns with nothing re-opened (shown on QEMU; whether a physical
    /// NIC completes transmit descriptors without carrier is an open
    /// per-device obligation, kernel docs/NETWORK.md), and
    /// [`Link::link_up`] reads the live flag. Only a disabled NIC
    /// (`Nic(-5)`) refuses to open.
    pub fn open(handle: u64) -> Result<Self, NetError> {
        let info = absd_runtime::nic::info(handle).map_err(NetError::Nic)?;
        let flags = u16::from_le_bytes([info[6], info[7]]);
        if flags & absd_runtime::nic::FLAG_DISABLED != 0 {
            return Err(NetError::Nic(-5));
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&info[..6]);
        Ok(Self {
            handle,
            mac,
            backend: backend_from_info(&info),
            policy: None,
            router_probe: None,
        })
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    /// Shares the router check with the console while retaining NIC custody.
    pub fn with_router_probe(mut self, probe: router::Probe) -> Self {
        self.router_probe = Some(probe);
        self
    }

    fn submit_frame(&mut self, frame: &[u8]) -> bool {
        matches!(self.transmit_frame(frame), Ok(true))
    }

    fn transmit_frame(&self, frame: &[u8]) -> Result<bool, i64> {
        let Some(policy) = &self.policy else {
            return absd_runtime::nic::send(self.handle, frame).map(|()| true);
        };
        let mut submitted = false;
        let transmit = || {
            absd_runtime::nic::send(self.handle, frame)?;
            submitted = true;
            Ok(())
        };
        policy
            .filter
            .borrow_mut()
            .send(absd_runtime::boot_millis(), frame, transmit)?;
        Ok(submitted)
    }

    /// Installs the profile before transferring the only NIC link to an engine.
    pub fn with_private_filter(mut self) -> (Self, PrivateFilter) {
        let policy = PrivateFilter {
            filter: alloc::rc::Rc::new(core::cell::RefCell::new(frame_policy::Filter::new(
                self.mac,
            ))),
        };
        self.policy = Some(policy.clone());
        (self, policy)
    }

    fn receive_frame(
        handle: u64,
        buffer: &mut [u8; FRAME_MAX],
        timeout_ms: u64,
    ) -> Result<Option<usize>, i64> {
        match absd_runtime::nic::receive(handle, buffer, timeout_ms) {
            Ok(length) => Ok(Some(length)),
            Err(absd_runtime::nic::ERROR_AGAIN | absd_runtime::nic::ERROR_TIMEOUT) => Ok(None),
            Err(code) => Err(code),
        }
    }
}

#[cfg(target_os = "absd")]
impl Link for NicLink {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn backend(&self) -> NicBackend {
        self.backend
    }

    fn readiness_handle(&self) -> Option<u64> {
        Some(self.handle)
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.transmit_frame(frame).map(|_| ())
    }

    fn receive(
        &mut self,
        buffer: &mut [u8; FRAME_MAX],
        timeout_ms: u64,
    ) -> Result<Option<usize>, i64> {
        let probe = self.router_probe.clone();
        if let Some(probe) = &probe {
            probe.poll(self, Self::submit_frame);
        }
        let handle = self.handle;
        let mut frames = 0;
        let mut receive = |buffer: &mut [u8; FRAME_MAX], timeout| {
            let received = Self::receive_frame(handle, buffer, timeout);
            frames += usize::from(matches!(received, Ok(Some(_))));
            received
        };
        let result = match &mut self.policy {
            None => receive(buffer, timeout_ms),
            Some(policy) => policy.filter.borrow_mut().read(
                buffer,
                timeout_ms,
                absd_runtime::boot_millis,
                receive,
            ),
        };
        if let Some(probe) = &probe {
            let discarded = frames > usize::from(matches!(result, Ok(Some(_))));
            let observed = result.map(|len| len.map(|len| &buffer[..len]));
            probe.received(self, observed, discarded);
        }
        result
    }

    fn now_ms(&self) -> u64 {
        absd_runtime::boot_millis()
    }

    fn pause(&self, ms: u64) {
        // One tick is about 1 ms (kernel `nic_receive` timeouts are passed
        // the same way), so the existing sleep syscall is the wait.
        absd_runtime::sleep_ticks(ms);
    }

    fn link_up(&self) -> bool {
        absd_runtime::nic::info(self.handle).is_ok_and(|info| {
            u16::from_le_bytes([info[6], info[7]]) & absd_runtime::nic::FLAG_LINK_UP != 0
        })
    }

    fn disabled(&self) -> bool {
        absd_runtime::nic::info(self.handle).is_ok_and(|info| {
            u16::from_le_bytes([info[6], info[7]]) & absd_runtime::nic::FLAG_DISABLED != 0
        })
    }

    fn read(&self) -> Option<LinkReading> {
        let reading = absd_runtime::nic::info(self.handle)
            .ok()
            .map(|info| reading_from_info(&info));
        if let Some(policy) = &self.policy {
            policy
                .filter
                .borrow_mut()
                .observe(reading.is_some_and(|reading| reading.link_up && !reading.disabled));
        }
        reading
    }

    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        absd_runtime::random_fill(bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// The process was given no NIC handle.
    NoNic,
    /// A kernel refusal (negative code) from a NIC call.
    Nic(i64),
    /// The configuration is unusable (address, prefix, or gateway).
    Config,
    /// No such listener or connection (never issued, or already released).
    Unknown,
    /// The port is already listened on.
    InUse,
    /// A bounded table (listeners, connections) is full.
    Exhausted,
    /// The peer finished sending and everything it sent has been read.
    Finished,
    /// The connection is closed or was reset; nothing more moves.
    Closed,
    /// The link has no entropy source, or it failed: the stack refuses to
    /// open rather than run with a guessable random seed.
    Entropy,
}

/// A static IPv4 configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    pub address: Ipv4Address,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Address>,
    /// Per-connection receive and send buffers, in bytes. A socket's
    /// receive buffer is at most [`TCP_RX_BUFFER_MAX`].
    pub rx_buffer: usize,
    pub tx_buffer: usize,
}

impl Config {
    /// QEMU's user network (`-netdev user`): 10.0.2.15/24, gateway 10.0.2.2.
    pub const fn qemu_user() -> Self {
        Self {
            address: Ipv4Address::new(10, 0, 2, 15),
            prefix_len: 24,
            gateway: Some(Ipv4Address::new(10, 0, 2, 2)),
            rx_buffer: 64 * 1024,
            tx_buffer: 64 * 1024,
        }
    }
}

/// Frame and connection counters since `open`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames taken from the link (diverted ones included).
    pub rx_frames: u64,
    /// Frames refused before device delivery because they exceed this Stack's IP MTU.
    pub rx_oversize: u64,
    /// Frames the stack or `raw_send` handed to the link.
    pub tx_frames: u64,
    /// Whole device emissions refused locally before Link::send.
    pub tx_oversize: u64,
    /// Failed Link calls or refused oversized device emissions. A kernel
    /// refusal is in `last_error`; a local MTU refusal leaves it unchanged.
    pub link_errors: u64,
    pub last_error: i64,
    /// Sends the kernel refused for lack of carrier ([`NIC_NO_CARRIER`]):
    /// the frame was not reported done and the NIC is not disabled. Also
    /// counted in `link_errors`.
    pub no_carrier: u64,
    /// The last send was refused for lack of carrier; the kernel may still
    /// hold a descriptor (kernel docs/NETWORK.md). Cleared by any other send
    /// result: an accepted send, or a refusal such as a disabled NIC's.
    pub tx_held: bool,
    /// Frames of the diverted EtherType queued for the application, and
    /// those dropped because the queue was full.
    pub raw_frames: u64,
    pub raw_dropped: u64,
    /// IPv4 UDP datagrams dequeued by `datagram_receive` because their
    /// source endpoint differs from the owner-issued grant. Saturates at
    /// u64::MAX. Stack-local across endpoint close/rebind; zero on open.
    /// Does not count malformed frames, queue overflow or other losses.
    pub udp_grant_dropped: u64,
    /// Checksum-validated IPv4 TCP frames actually discarded by the reserved
    /// server-port filter for a different peer tuple. A narrower subset of
    /// ingress drops; malformed/faulted/other-port drops are not counted.
    /// Saturates and survives close/rebind/fence; zero on a new Stack.
    pub tcp_server_peer_dropped: u64,
    /// Latest counted observation, including after the counter saturates.
    /// Inert local history, not peer authentication or replacement state.
    pub last_tcp_server_peer_refusal: Option<stream::server::PeerRefusal>,
    pub accepted: u64,
    pub connected: u64,
    /// Connections released after a close or abort.
    pub released: u64,
    /// Connections that ended in a reset or timeout rather than a close.
    pub reset: u64,
}

/// The kernel's `nic_send` link outcome (kernel abi `ERROR_NO_CARRIER`): the
/// frame was not reported done because the link has no carrier; the NIC is
/// not disabled, and later sends may be refused the same way, at once,
/// until carrier returns. TCP repairs the loss; nothing here retries.
pub const NIC_NO_CARRIER: i64 = -100;

/// The `nic_info` record (kernel abi/src/nic.rs `NicInfo::to_bytes`).
pub const INFO_BYTES: usize = 64;
const INFO_RX_MISSED: usize = 24;
const INFO_BACKEND: usize = 56;
const INFO_FLAG_LINK_UP: u16 = 1;
const INFO_FLAG_DISABLED: u16 = 1 << 1;
/// [`NetWatch::sample`]'s period: five reads a second idle, not one per
/// 10 ms loop pass (each read also drains the device's MPC register).
pub const NET_SAMPLE_MS: u64 = 200;

/// One `nic_info` reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkReading {
    pub link_up: bool,
    pub disabled: bool,
    /// Frames the device missed for lack of a descriptor, since boot.
    pub rx_missed: u64,
}

/// Decodes the flags and `rx_missed` of a `nic_info` record.
pub fn reading_from_info(info: &[u8; INFO_BYTES]) -> LinkReading {
    let flags = u16::from_le_bytes([info[6], info[7]]);
    let mut missed = [0u8; 8];
    missed.copy_from_slice(&info[INFO_RX_MISSED..INFO_RX_MISSED + 8]);
    LinkReading {
        link_up: flags & INFO_FLAG_LINK_UP != 0,
        disabled: flags & INFO_FLAG_DISABLED != 0,
        rx_missed: u64::from_le_bytes(missed),
    }
}

/// Decodes the backend tag of a `nic_info` record. A kernel from before the
/// tag left the byte zero, which is `Unknown`.
pub fn backend_from_info(info: &[u8; INFO_BYTES]) -> NicBackend {
    NicBackend::from_tag(info[INFO_BACKEND])
}

/// Carrier as last observed; `Unknown` when the read was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Up,
    Down,
    Unknown,
}

impl Carrier {
    pub fn word(self) -> &'static str {
        match self {
            Carrier::Up => "up",
            Carrier::Down => "down",
            Carrier::Unknown => "unknown",
        }
    }
}

/// A service's view of its NIC, reported on transitions only (record §4 A3,
/// §9 D3): a change of carrier or of the disabled latch; counters alone are
/// not one. Carrier up observes the device, never reachability. A send
/// refused for lack of carrier is a third input, reported on its own line
/// ([`NetWatch::tx_changed`]).
#[derive(Debug, Default)]
pub struct NetWatch {
    carrier: Option<Carrier>,
    disabled: Option<bool>,
    rx_missed: u64,
    next_ms: u64,
    tx_held: bool,
}

impl NetWatch {
    pub const fn new() -> Self {
        Self {
            carrier: None,
            disabled: None,
            rx_missed: 0,
            next_ms: 0,
            tx_held: false,
        }
    }

    /// Reads the NIC now; true on the first call and on every transition.
    pub fn observe<H: serve::Host + ?Sized>(&mut self, stack: &H) -> bool {
        self.next_ms = stack.now_ms().saturating_add(NET_SAMPLE_MS);
        let (carrier, disabled) = match stack.read_link() {
            Some(r) => {
                self.rx_missed = r.rx_missed;
                let carrier = if r.link_up {
                    Carrier::Up
                } else {
                    Carrier::Down
                };
                (carrier, Some(r.disabled))
            }
            None => (Carrier::Unknown, None),
        };
        let changed = self.carrier != Some(carrier) || self.disabled != disabled;
        (self.carrier, self.disabled) = (Some(carrier), disabled);
        changed
    }

    /// `observe` once `NET_SAMPLE_MS` has passed on the link's clock since
    /// the last reading; false, with no read, before then.
    pub fn sample<H: serve::Host + ?Sized>(&mut self, stack: &H) -> bool {
        self.sample_fresh(stack).unwrap_or(false)
    }

    /// `Some(changed)` means this call actually read the NIC, including a
    /// refused read represented as Unknown. `None` means cached state only.
    /// An owner may timestamp the former, never rejuvenate the latter.
    /// This preserves `sample`'s cadence and transition-only boolean.
    pub fn sample_fresh<H: serve::Host + ?Sized>(&mut self, stack: &H) -> Option<bool> {
        if self.carrier.is_some() && stack.now_ms() < self.next_ms {
            return None;
        }
        Some(self.observe(stack))
    }

    pub fn carrier(&self) -> Carrier {
        self.carrier.unwrap_or(Carrier::Unknown)
    }

    /// True only when the last reading succeeded and said disabled.
    pub fn disabled(&self) -> bool {
        self.disabled == Some(true)
    }

    /// Last reading's flag, without substituting false for a refused read.
    /// The caller still needs `sample_fresh` to bind a new sample interval.
    pub fn disabled_reading(&self) -> Option<bool> {
        self.disabled
    }

    /// `link=… disabled=0|1|unknown rx_missed=N link_errors=N` (`rx_missed`
    /// from the last successful reading, `link_errors` the stack's count).
    pub fn fields<H: serve::Host + ?Sized>(&self, stack: &H) -> alloc::string::String {
        let disabled = match self.disabled {
            Some(true) => "1",
            Some(false) => "0",
            None => "unknown",
        };
        alloc::format!(
            "link={} disabled={disabled} rx_missed={} link_errors={}",
            self.carrier().word(),
            self.rx_missed,
            stack.link_errors()
        )
    }

    /// True when the stack's transmit hold ([`Stats::tx_held`]) changed
    /// since the last call: a send refused for lack of carrier sets it, any
    /// other send result clears it. Reads no NIC state; nothing at
    /// readiness, since the hold starts clear. A hold set and cleared
    /// between two calls prints no line; `no_carrier` still counts it.
    pub fn tx_changed<H: serve::Host + ?Sized>(&mut self, stack: &H) -> bool {
        let held = stack.tx_held();
        let changed = held != self.tx_held;
        self.tx_held = held;
        changed
    }

    /// `held=0|1 no_carrier=N`.
    pub fn tx_fields<H: serve::Host + ?Sized>(&self, stack: &H) -> alloc::string::String {
        alloc::format!(
            "held={} no_carrier={}",
            u8::from(self.tx_held),
            stack.no_carrier()
        )
    }
}
