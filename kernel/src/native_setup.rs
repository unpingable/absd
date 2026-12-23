//! Attended personalization of the reserved hostname, network and local-login files.
//! Password input never enters the command editor or its redraw buffer.
use crate::console_input::Source;
use base64::{Engine, engine::general_purpose::STANDARD};
use core::fmt::{self, Write};
use core::net::Ipv4Addr;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const HOST: &[u8] = b"# ABSD hostname setup v1";
const NET: &[u8] = b"# ABSD network setup v1";
const LOGIN: &[u8] = b"# ABSD local setup v1";

#[derive(Default)]
pub(super) struct Slots {
    hostname: Option<u64>,
    network: Option<u64>,
    login: Option<u64>,
}

impl Slots {
    pub(super) fn observe(&mut self, lba: u64, run: &[u8]) -> Result<(), &'static str> {
        for (marker, len, slot) in [
            (HOST, 64, &mut self.hostname),
            (NET, 65, &mut self.network),
            (LOGIN, 87, &mut self.login),
        ] {
            if run.starts_with(marker)
                && run[marker.len()..len].iter().all(|b| *b == b' ')
                && slot.replace(lba).is_some()
            {
                return Err("duplicate-setup-file");
            }
        }
        Ok(())
    }

    pub(super) fn required(&self) -> Result<bool, &'static str> {
        match (self.hostname, self.network, self.login) {
            (Some(_), Some(_), Some(_)) => Ok(true),
            (None, None, None) => Ok(false),
            _ => Err("missing-setup-file"),
        }
    }
}

enum SerialEscape {
    Bare,
    Csi,
    Sequence,
}

/// The two fields are temporary, never part of the installed state.
/// A broken or overlong line stays rejected through its terminator.
pub struct PasswordEntry {
    first: [u8; 128],
    current: [u8; 128],
    first_len: usize,
    len: usize,
    invalid: bool,
    interrupted: bool,
    escape: Option<(SerialEscape, u64)>,
}

impl Default for PasswordEntry {
    fn default() -> Self {
        Self {
            first: [0; 128],
            current: [0; 128],
            first_len: 0,
            len: 0,
            invalid: false,
            interrupted: false,
            escape: None,
        }
    }
}

impl Drop for PasswordEntry {
    fn drop(&mut self) {
        self.first.zeroize();
        self.current.zeroize();
    }
}

impl PasswordEntry {
    pub fn prompt(&self) -> &'static str {
        if self.first_len == 0 {
            "Choose a password for the operator account (15 to 128 characters): "
        } else {
            "Type the password again: "
        }
    }

    /// Delay a serial Esc until a quiet interval distinguishes it from
    /// a terminal key. Always consume queued continuations before timing
    /// out. The parser belongs to this entry and never buffers text.
    pub fn poll_key(
        &mut self,
        key: Option<(Source, u8)>,
        after_cr: Option<Source>,
        now_ms: u64,
    ) -> Option<(Source, u8)> {
        use SerialEscape::{Bare, Csi, Sequence};
        use Source::Serial;
        let Some((source, byte)) = key else {
            let (state, last) = self.escape.as_ref()?;
            if now_ms.wrapping_sub(*last) < 100 {
                return None;
            }
            if matches!(state, Bare) {
                self.escape = None;
                return Some((Serial, 27));
            }
            // A truncated sequence must not turn into an empty response.
            self.interrupt();
            return None;
        };
        if source != Serial {
            if self.escape.is_some() {
                self.interrupt();
            }
            return key;
        }
        let next = match (self.escape.take(), byte) {
            (None, 0) if after_cr == Some(Serial) => return None,
            (None, 27) => Bare,
            (None, _) => return key,
            (Some((Bare, _)), b'[') => Csi,
            (Some((Bare, _)), b'O') => Sequence, // SS3
            (Some((Bare, _)), _) => return Some((Serial, 27)),
            (Some((Csi, _)), b'[') => Sequence, // Linux console F1-F5
            (Some(_), 0x20..=0x3f) => Sequence,
            (Some(_), 0x40..=0x7e) => return None,
            (Some(_), _) => {
                self.interrupt();
                return key;
            }
        };
        self.escape = Some((next, now_ms));
        None
    }

    pub fn interrupt(&mut self) {
        self.escape = None;
        self.interrupted = true;
    }

    pub fn cancelled_by(&self, byte: u8) -> bool {
        byte == 27
            || (matches!(byte, b'\r' | b'\n')
                && self.len == 0
                && !self.invalid
                && !self.interrupted)
    }

    pub fn masked_len(&self) -> usize {
        self.len
    }

    /// Return whether the whole pair was interrupted and the prompt changed.
    pub fn clear(&mut self) -> bool {
        self.escape = None;
        if self.interrupted {
            *self = Self::default();
            true
        } else {
            self.current.zeroize();
            self.len = 0;
            self.invalid = false;
            false
        }
    }

    pub fn edit(&mut self, byte: u8) -> super::Echo {
        use super::Echo;
        if self.invalid || self.interrupted {
            return Echo::None;
        }
        match byte {
            8 | 127 if self.len == 0 => Echo::None,
            8 | 127 => {
                self.len -= 1;
                self.current[self.len].zeroize();
                Echo::Erase
            }
            32..=126 if self.len < self.current.len() => {
                self.current[self.len] = byte;
                self.len += 1;
                Echo::Byte(b'*')
            }
            _ => {
                self.invalid = true;
                Echo::None
            }
        }
    }

    pub fn submit(
        &mut self,
        setup: &mut Setup,
        salt: impl FnOnce() -> [u8; 16],
    ) -> Result<bool, &'static str> {
        if self.interrupted {
            *self = Self::default();
            return Err(PASSWORD_INTERRUPTED);
        }
        if self.invalid
            || self.len < 15
            || !self.current[..self.len].iter().any(u8::is_ascii_graphic)
        {
            *self = Self::default();
            return Err(
                "Use 15 to 128 printable characters, including at least one non-space. Try again.",
            );
        }
        if self.first_len == 0 {
            self.first.copy_from_slice(&self.current);
            self.first_len = self.len;
            self.current.zeroize();
            self.len = 0;
            return Ok(false);
        }
        if !bool::from(self.first.ct_eq(&self.current)) {
            *self = Self::default();
            return Err("The passwords did not match. Try again.");
        }
        let mut record = [0; 48];
        record[..16].copy_from_slice(&salt());
        let (salt, hash) = record.split_at_mut(16);
        pbkdf2::pbkdf2_hmac::<sha2_10::Sha256>(&self.current[..self.len], salt, 600_000, hash);
        *self = Self::default();
        setup.password = Some(record);
        setup.parts = 0;
        Ok(true)
    }
}

pub const PASSWORD_INTERRUPTED: &str = "Password entry interrupted. Type it again.";

/// Public per-enrollment salt. Mix timing and the selected disk even if
/// firmware lacks RDRAND or the CPU supplies a stuck value.
pub fn password_salt(
    device: &super::Device<'_>,
    ticks: [u64; 4],
    rtc: i64,
    mut draw: impl FnMut() -> Option<u64>,
) -> [u8; 16] {
    use sha2_10::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"ABSD-LOCAL-2 salt");
    hash.update(device.route);
    hash.update(device.serial);
    hash.update(device.model);
    hash.update(device.sectors.to_le_bytes());
    hash.update(rtc.to_le_bytes());
    for sample in ticks {
        hash.update(sample.to_le_bytes());
        if let Some(word) = draw() {
            hash.update(word.to_le_bytes());
        }
    }
    hash.finalize()[..16].try_into().unwrap()
}

#[derive(Clone, Copy, Default)]
enum Network {
    #[default]
    Dhcp,
    Offline,
    Static(Ipv4Addr, u8),
}

#[derive(Default)]
pub struct Setup {
    hostname: Option<([u8; 63], usize)>,
    network: Network,
    gateway: Option<Ipv4Addr>,
    verifier: [[u8; 16]; 4],
    parts: usize,
    password: Option<[u8; 48]>,
}

impl Setup {
    /// Discard enrollment independently of the operator's network edits.
    pub fn cancel_password(&mut self, picking: bool) -> &'static str {
        *self = Self {
            hostname: self.hostname,
            network: self.network,
            gateway: self.gateway,
            ..Self::default()
        };
        if picking {
            "Type install to choose a disk again.\n"
        } else {
            "Type install to set the password again.\n"
        }
    }

    pub fn ready(&self) -> bool {
        self.password.is_some() || self.parts == 4
    }

    pub fn edit(&mut self, command: &[u8]) -> Result<(), &'static str> {
        let text = core::str::from_utf8(command).map_err(|_| "Use ASCII.")?;
        if let Some(name) = text.strip_prefix("hostname ") {
            // ConsoleLine fits 31 characters including the command and space.
            if name.len() > 22
                || name.split('.').any(|label| {
                    label.is_empty()
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(
                    "Use 1 to 22 letters or digits with optional internal hyphens and dots between labels.",
                );
            }
            let mut bytes = [0; 63];
            bytes[..name.len()].copy_from_slice(name.as_bytes());
            self.hostname = Some((bytes, name.len()));
        } else if text == "net dhcp" || text == "offline" {
            self.network = if text == "offline" {
                Network::Offline
            } else {
                Network::Dhcp
            };
            self.gateway = None;
        } else if let Some(value) = text.strip_prefix("net ") {
            let (addr, bits) = value.split_once('/').ok_or(
                "After net, enter your IP address, a slash, and the number of network bits (1 to 30) from your network settings. For example, many home networks use /24.",
            )?;
            let ip = addr
                .parse::<Ipv4Addr>()
                .map_err(|_| "Invalid IPv4 address.")?;
            let n = bits
                .parse::<u8>()
                .ok()
                .filter(|n| (1..=30).contains(n))
                .ok_or("The number of network bits must be 1 to 30.")?;
            if !usable(ip, n) {
                return Err(
                    "Choose an address for this computer, not a network or broadcast address.",
                );
            }
            self.network = Network::Static(ip, n);
            self.gateway = None;
        } else if let Some(value) = text.strip_prefix("gateway ") {
            let Network::Static(ip, n) = self.network else {
                return Err("Set the address first.");
            };
            let gw = value
                .parse::<Ipv4Addr>()
                .map_err(|_| "Invalid IPv4 gateway.")?;
            if !usable(gw, n) || gw == ip || (ip.to_bits() ^ gw.to_bits()) >> (32 - n) != 0 {
                return Err("Use the address of a router on this network.");
            }
            self.gateway = Some(gw);
        } else if let Some(value) = text.strip_prefix("part") {
            let (part, hex) = value
                .split_once(' ')
                .ok_or("Use part1 through part4 with 16 hex digits each.")?;
            if part == "1" {
                self.password = None;
                self.parts = 0;
            }
            if self.ready()
                || part.as_bytes() != [b'1' + self.parts as u8]
                || hex.len() != 16
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(
                    "Enter the next part in order using 16 digits or lowercase letters a to f.",
                );
            }
            self.verifier[self.parts].copy_from_slice(hex.as_bytes());
            self.parts += 1;
        } else {
            return Err("Unknown setup command.");
        }
        Ok(())
    }

    fn name(&self) -> &str {
        self.hostname.as_ref().map_or("absd", |(buf, len)| {
            core::str::from_utf8(&buf[..*len]).unwrap()
        })
    }

    pub fn describe(&self, mut out: impl Write) -> fmt::Result {
        writeln!(
            out,
            "Computer name: {}\nType hostname NAME to change it (up to 22 characters).",
            self.name()
        )?;
        if let Network::Static(ip, n) = self.network {
            write!(out, "Network: {ip}/{n}")?;
            if let Some(gw) = self.gateway {
                write!(out, ", gateway {gw}")?;
            }
            writeln!(out, ".")
        } else if matches!(self.network, Network::Offline) {
            writeln!(out, "Network: off. Type net dhcp for automatic setup.")
        } else {
            writeln!(
                out,
                "Network: automatic (DHCP). Type offline to turn it off. For a static address, type net followed by your IP address, a slash, and the number of network bits from your network settings. For example, many home networks use /24."
            )
        }
    }

    pub fn describe_login(&self, mut out: impl Write) -> fmt::Result {
        if self.password.is_some() {
            writeln!(out, "Operator password set.")
        } else if self.ready() {
            writeln!(out, "Check the four parts of your token verifier:")?;
            for part in &self.verifier {
                writeln!(out, "{}", core::str::from_utf8(part).unwrap())?;
            }
            Ok(())
        } else {
            writeln!(
                out,
                "Keep your token private. Enter part{} and 16 hex digits of its SHA-256 verifier.",
                self.parts + 1
            )
        }
    }
}

fn usable(ip: Ipv4Addr, n: u8) -> bool {
    let mask = u32::MAX >> n;
    let host = ip.to_bits() & mask;
    !matches!(ip.octets()[0], 0 | 127 | 224..=255) && host != 0 && host != mask
}

pub(super) struct Personalization {
    slots: Slots,
    hostname: [u8; 64],
    network: [u8; 65],
    login: [u8; 87],
}

struct Field<'a>(&'a mut [u8]);
impl Write for Field<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let (head, tail) = core::mem::take(&mut self.0)
            .split_at_mut_checked(s.len())
            .ok_or(fmt::Error)?;
        head.copy_from_slice(s.as_bytes());
        self.0 = tail;
        Ok(())
    }
}

impl Personalization {
    pub(super) fn new(slots: Slots, setup: &Setup) -> Result<Self, &'static str> {
        let required = slots.required()?;
        if required && !setup.ready() {
            return Err("local-enrollment-required");
        }
        let mut result = Self {
            slots,
            hostname: [b' '; 64],
            network: [b' '; 65],
            login: [b' '; 87],
        };
        result.hostname[63] = b'\n';
        Field(&mut result.hostname[..63])
            .write_str(setup.name())
            .map_err(|_| "hostname-field")?;
        let mut out = Field(&mut result.network);
        if let Network::Static(ip, n) = setup.network {
            writeln!(out, "address {ip}\nprefix {n}").map_err(|_| "network-field")?;
            if let Some(gw) = setup.gateway {
                writeln!(out, "gateway {gw}").map_err(|_| "network-field")?;
            }
        } else {
            out.write_str(if matches!(setup.network, Network::Offline) {
                "# Network off\n"
            } else {
                "mode dhcp\n"
            })
            .map_err(|_| "network-field")?;
        }
        let mut out = Field(&mut result.login);
        if let Some(record) = setup.password {
            out.write_str("ABSD-LOCAL-2 operator ")
                .map_err(|_| "login-field")?;
            STANDARD
                .encode_slice(record, &mut out.0[..64])
                .map_err(|_| "login-field")?;
            out.0[64] = b'\n';
        } else {
            out.write_str("ABSD-LOCAL-1 operator ")
                .map_err(|_| "login-field")?;
            for part in &setup.verifier {
                out.write_str(core::str::from_utf8(part).map_err(|_| "login-field")?)
                    .map_err(|_| "login-field")?;
            }
            out.write_char('\n').map_err(|_| "login-field")?;
        }
        Ok(result)
    }
    pub(super) fn field(&self, lba: u64) -> Option<&[u8]> {
        if self.slots.hostname == Some(lba) {
            Some(&self.hostname)
        } else if self.slots.network == Some(lba) {
            Some(&self.network)
        } else if self.slots.login == Some(lba) {
            Some(&self.login)
        } else {
            None
        }
    }
}
